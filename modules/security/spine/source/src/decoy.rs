//! Decoys: a few files in Documents and Pictures that nobody has a reason to
//! change. Ransomware takes every document and picture it finds, so sooner or
//! later it takes one of these, and then it is seen at work, whatever it is
//! called and whether or not a scanner knows it.
//!
//!   changed                              CRITICAL
//!   two of them gone within a minute     CRITICAL
//!   one of them deleted or moved         MEDIUM (it may have been the user)
//!
//! Reading, copying or opening them is no event at all. In FIX, a CRITICAL one
//! also freezes the program (freeze.rs); otherwise SPINE only reports.
//!
//! They are real files that open normally, because some ransomware skips what
//! does not look like a user's file. `spine decoys` (a service of the user's
//! session) puts them there and never overwrites anything; the gate watches.

use crate::allow;
use crate::freeze::{self, Outcome, Stopped};
use crate::gate::{program_of, uid_of};
use crate::util::{printable, uname};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::CString;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, Write};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// Two files gone within this time are no accident.
const TOGETHER: Duration = Duration::from_secs(60);
/// How often missing decoys and silent changes are looked for.
const ROUND: Duration = Duration::from_secs(5);
const DAY: u64 = 86_400;
/// A decoy is far smaller; anything above is a file of somebody else.
const LARGEST: u64 = 16 << 20;

/// One decoy: the original (Nix store) and where it lies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoy {
    pub original: PathBuf,
    pub path: PathBuf,
}

/// "/nix/store/...-decoys/documents:/home/me/Documents" -> one decoy per file.
pub fn parse(arg: &str) -> Result<Vec<Decoy>, String> {
    let (from, to) = arg.split_once(':').ok_or_else(|| format!("not <originals>:<folder>: {arg}"))?;
    let list = fs::read_dir(from).map_err(|e| format!("{from}: {e}"))?;
    let mut all: Vec<Decoy> = list
        .flatten()
        .map(|f| Decoy { original: f.path(), path: Path::new(to).join(f.file_name()) })
        .collect();
    all.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(all)
}

/// `spine decoys <originals>:<folder>...`: puts missing decoys in place. Runs as
/// the user, so they belong to the user like every other file there.
pub fn place(args: &[String]) -> i32 {
    let mut code = 0;
    for a in args {
        match parse(a) {
            Ok(list) => {
                for d in list {
                    if let Err(e) = put(&d) {
                        eprintln!("spine decoys: {}: {e}", d.path.display());
                        code = 1;
                    }
                }
            }
            Err(e) => {
                eprintln!("spine decoys: {e}");
                code = 1;
            }
        }
    }
    code
}

fn put(d: &Decoy) -> io::Result<()> {
    let Some(folder) = d.path.parent().filter(|f| f.is_dir()) else { return Ok(()) };
    if fs::symlink_metadata(&d.path).is_ok() {
        return Ok(()); // whatever is there stays
    }
    let name = d.path.file_name().unwrap_or_default().to_string_lossy();
    let part = folder.join(format!(".{name}.part"));
    let _ = fs::remove_file(&part); // left by a power cut
    let made = (|| {
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o644).open(&part)?;
        f.write_all(&fs::read(&d.original)?)?;
        // Five files from the same second would look odd: 1 to 13 months old.
        let days = 30 + name.bytes().fold(7u64, |h, b| h * 31 % 1009 + u64::from(b)) % 360;
        let then = SystemTime::now() - Duration::from_secs(days * DAY + days * 311);
        f.set_times(FileTimes::new().set_modified(then).set_accessed(then))?;
        f.sync_all()?;
        // Appears complete, and fails if the name was taken meanwhile.
        fs::hard_link(&part, &d.path)
    })();
    let _ = fs::remove_file(&part);
    made
}

/// Which decoys were seen intact, by SHA-256. An update can make the originals
/// anew with other bytes (a newer image or zip library); a decoy from before is
/// then still recognised.
struct Record {
    file: PathBuf,
    sums: BTreeMap<String, String>,
}

impl Record {
    fn read(file: &Path) -> Record {
        let sums = fs::read(file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Record { file: file.to_path_buf(), sums }
    }

    fn intact(&mut self, d: &Decoy) -> io::Result<bool> {
        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let f = OpenOptions::new().read(true).custom_flags(flags).open(&d.path)?;
        let m = f.metadata()?;
        if !m.is_file() || m.size() > LARGEST {
            return Ok(false);
        }
        let (sum, name) = (allow::sha256(&f)?, d.path.to_string_lossy().into_owned());
        if self.sums.get(&name) == Some(&sum) {
            return Ok(true);
        }
        if sum != allow::sha256(&File::open(&d.original)?)? {
            return Ok(false);
        }
        self.sums.insert(name, sum);
        let tmp = self.file.with_extension("tmp");
        let text = serde_json::to_string(&self.sums)?;
        if let Err(e) = fs::write(&tmp, text).and_then(|()| fs::rename(&tmp, &self.file)) {
            eprintln!("spine gate: cannot write {}: {e}", self.file.display());
        }
        Ok(true)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Changed,
    Gone,
}

/// Something happened to a decoy.
#[derive(Debug)]
pub struct Alarm {
    pub grade: &'static str,
    pub title: String,
    pub detail: String,
    /// The same alarm is not repeated for a while.
    pub key: String,
    /// What was frozen because of it.
    pub frozen: Vec<Stopped>,
}

/// Remembers what disappeared lately, to tell a mistake from an attack.
#[derive(Default)]
struct Memory {
    gone: Vec<(Instant, PathBuf)>,
}

impl Memory {
    fn weigh(&mut self, now: Instant, what: What, path: &Path) -> &'static str {
        if what == What::Changed {
            return "critical";
        }
        self.gone.retain(|(t, p)| now.duration_since(*t) < TOGETHER && p != path);
        self.gone.push((now, path.to_path_buf()));
        if self.gone.len() > 1 { "critical" } else { "medium" }
    }
}

/// Who did it, as far as it is still running.
struct Program {
    pid: i32,
    name: String,
    file: String,
    command: String,
    user: String,
    /// The script behind it: "rm" itself is only a tool.
    script: Option<(i32, String)>,
}

/// Programs that run scripts. Only these are named as the one behind a tool:
/// freezing a file manager's parent would freeze the whole session.
const INTERPRETERS: [&str; 9] = ["sh", "bash", "dash", "zsh", "fish", "python", "perl", "node", "ruby"];

fn parent_script(pid: i32) -> Option<(i32, String)> {
    let status = freeze::proc_file(pid, "status")?;
    let parent: i32 = status.lines().find_map(|l| l.strip_prefix("PPid:")?.trim().parse().ok())?;
    let name = program_of(parent);
    let plain = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    (parent > 1 && INTERPRETERS.contains(&plain)).then_some((parent, name))
}

impl Program {
    fn of(pid: i32) -> Option<Program> {
        if pid <= 0 {
            return None;
        }
        let command: String = freeze::proc_file(pid, "cmdline")?.trim_end_matches('\0').replace('\0', " ").chars().take(200).collect();
        Some(Program {
            pid,
            name: program_of(pid),
            file: fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
            command,
            script: parent_script(pid),
            user: uname(Some(&uid_of(pid).to_string())),
        })
    }
}

fn alarm(grade: &'static str, what: What, path: &Path, by: Option<&Program>, ice: Option<Outcome>) -> Alarm {
    let title = match (what, grade) {
        (What::Changed, _) => "Something is rewriting your files (a decoy was changed)",
        (What::Gone, "critical") => "Something is removing your files (several decoys are gone)",
        (What::Gone, _) => "A decoy file was deleted or moved",
    };
    let mut detail = format!("{}\n", path.display());
    match by {
        Some(p) => {
            detail += &format!("by {} (process {}, user {})\n{}\n{}\n", p.name, p.pid, p.user, p.file, p.command);
            let mut freeze = p.pid.to_string();
            if let Some((pid, name)) = &p.script {
                detail += &format!("started by {name} (process {pid})\n");
                freeze += &format!(" {pid}");
            }
            if grade == "critical" && ice.is_none() {
                detail += &format!("Not you? Freeze it, nothing gets lost: sudo kill -STOP {freeze}");
            }
        }
        None => detail += "SPINE could not see which program it was; it may still be running\n",
    }
    let mut frozen = Vec::new();
    match ice {
        Some(Outcome::Frozen(list)) => {
            detail += &format!("FROZEN, nothing gets lost: {}\n", freeze::names(&list));
            detail += "Go on: sudo SPINE THAW {id}\nEnd it: sudo SPINE END {id}";
            frozen = list;
        }
        Some(Outcome::Not(why)) => detail += &format!("NOT frozen: {why}"),
        Some(Outcome::Already) | None => {}
    }
    if grade != "critical" {
        detail += "Was it you? Then all is well. It comes back at the next login";
    }
    let detail = detail.lines().filter(|l| !l.is_empty()).map(printable).collect::<Vec<_>>().join("\n");
    let who = by.map_or("?", |p| p.name.as_str());
    Alarm { grade, title: title.into(), detail, key: format!("decoy|{grade}|{what:?}|{who}"), frozen }
}

/// One watched decoy. Each has its own fanotify group, so an event needs no
/// decoding to know which file it is about. fanotify and not inotify, because it
/// says which process did it.
struct Watched {
    decoy: Decoy,
    fan: OwnedFd,
    /// Writing through a memory mapping causes no event, but changes this.
    stamp: Stamp,
}

/// Inode, size and time of the last change.
type Stamp = (u64, u64, i64, i64);

fn stamp(p: &Path) -> io::Result<Stamp> {
    let m = fs::symlink_metadata(p)?;
    Ok((m.ino(), m.size(), m.mtime(), m.mtime_nsec()))
}

impl Watched {
    fn new(decoy: Decoy) -> io::Result<Watched> {
        let kind = libc::FAN_CLASS_NOTIF | libc::FAN_REPORT_FID | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
        // SAFETY: plain system call; the result is checked before use.
        let fd = unsafe { libc::fanotify_init(kind, libc::O_RDONLY as libc::c_uint) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just created, owned by nobody else.
        let fan = unsafe { OwnedFd::from_raw_fd(fd) };
        let stamp = stamp(&decoy.path)?;
        let c = CString::new(decoy.path.as_os_str().as_bytes())?;
        let flags = libc::FAN_MARK_ADD | libc::FAN_MARK_DONT_FOLLOW;
        let mask = libc::FAN_MODIFY | libc::FAN_DELETE_SELF | libc::FAN_MOVE_SELF;
        // SAFETY: valid descriptor and NUL-terminated path.
        if unsafe { libc::fanotify_mark(fan.as_raw_fd(), flags, mask, libc::AT_FDCWD, c.as_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Watched { decoy, fan, stamp })
    }

    /// What happened and which process did it. A change says more than what
    /// followed it.
    fn events(&self) -> Option<(What, i32)> {
        let mut buf = [0u64; 512]; // aligned for fanotify_event_metadata
        // SAFETY: reads at most the size of the buffer.
        let n = unsafe { libc::read(self.fan.as_raw_fd(), buf.as_mut_ptr().cast(), mem::size_of_val(&buf)) };
        let n = usize::try_from(n).ok()?;
        let head = mem::size_of::<libc::fanotify_event_metadata>();
        let (mut at, mut seen) = (0, None);
        while at + head <= n {
            // SAFETY: the kernel writes whole events; bounds checked.
            let m: libc::fanotify_event_metadata =
                unsafe { buf.as_ptr().cast::<u8>().add(at).cast::<libc::fanotify_event_metadata>().read_unaligned() };
            if m.mask & libc::FAN_MODIFY != 0 {
                return Some((What::Changed, m.pid));
            }
            if m.mask & (libc::FAN_DELETE_SELF | libc::FAN_MOVE_SELF) != 0 {
                seen = seen.or(Some((What::Gone, m.pid)));
            }
            at += (m.event_len as usize).max(head);
        }
        seen
    }

    /// Looks at the file itself: catches what caused no event.
    fn silent_change(&self) -> Option<What> {
        match stamp(&self.decoy.path) {
            Ok(s) if s == self.stamp => None,
            Ok(_) => Some(What::Changed),
            Err(_) => Some(What::Gone),
        }
    }
}

/// What the gate wants to hear.
pub trait Listener {
    /// Freezes the program and its family. None = not wanted in this mode.
    /// `owner`: whose files the decoys are.
    fn freeze(&self, pid: i32, owner: u32) -> Option<Outcome>;
    fn alarm(&self, a: Alarm);
    /// How many of them are watched, and the ones that are not the original.
    fn state(&self, watched: usize, spoiled: &BTreeSet<PathBuf>);
}

/// Never returns. `record`: where the sums of intact decoys are kept.
pub fn watch(all: &[Decoy], record: &Path, out: &impl Listener) -> ! {
    let mut record = Record::read(record);
    let mut judged: HashMap<PathBuf, Stamp> = HashMap::new(); // not ours; asked once
    let mut watched: Vec<Watched> = Vec::new();
    let mut spoiled = BTreeSet::new();
    let mut told = BTreeSet::new(); // changed under our eyes: the alarm said it
    let mut memory = Memory::default();
    loop {
        for d in all {
            if watched.iter().any(|w| w.decoy == *d) {
                continue;
            }
            let now = stamp(&d.path).ok();
            if now.is_some() && judged.get(&d.path) == now.as_ref() {
                continue;
            }
            judged.remove(&d.path);
            match record.intact(d) {
                Ok(true) => match Watched::new(d.clone()) {
                    Ok(w) => {
                        spoiled.remove(&d.path);
                        told.remove(&d.path);
                        watched.push(w);
                    }
                    Err(e) => eprintln!("spine gate: cannot watch {}: {e}", d.path.display()),
                },
                Ok(false) => {
                    judged.extend(now.map(|s| (d.path.clone(), s)));
                    if !told.contains(&d.path) {
                        spoiled.insert(d.path.clone());
                    }
                }
                Err(_) => {
                    spoiled.remove(&d.path); // not there (yet)
                }
            }
        }
        out.state(watched.len(), &spoiled);

        let mut fds: Vec<libc::pollfd> =
            watched.iter().map(|w| libc::pollfd { fd: w.fan.as_raw_fd(), events: libc::POLLIN, revents: 0 }).collect();
        // SAFETY: a valid array of that length.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ROUND.as_millis() as libc::c_int) };
        watched.retain(|w| {
            let (what, pid) = match (w.events(), w.silent_change()) {
                (Some(e), _) => e,
                (None, Some(what)) => (what, 0),
                (None, None) => return true,
            };
            if what == What::Changed {
                told.insert(w.decoy.path.clone());
            }
            let grade = memory.weigh(Instant::now(), what, &w.decoy.path);
            // First of all: every moment is another file.
            let owner = w.decoy.path.parent().and_then(|p| fs::metadata(p).ok()).map_or(0, |m| m.uid());
            let ice = if grade == "critical" && pid > 0 { out.freeze(pid, owner) } else { None };
            if matches!(ice, Some(Outcome::Already)) {
                return false; // what it did before it stood still
            }
            let by = Program::of(pid);
            out.alarm(alarm(grade, what, &w.decoy.path, by.as_ref(), ice));
            false // has done its duty; watched again once the original is back
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;

    fn setup(tag: &str) -> (PathBuf, String) {
        let dir = Paths::temp(tag).state.parent().unwrap().to_path_buf();
        fs::create_dir_all(dir.join("orig")).unwrap();
        fs::create_dir_all(dir.join("home")).unwrap();
        fs::write(dir.join("orig/b.pdf"), "pdf").unwrap();
        fs::write(dir.join("orig/a.docx"), "docx").unwrap();
        let arg = format!("{}:{}", dir.join("orig").display(), dir.join("home").display());
        (dir, arg)
    }

    #[test]
    fn puts_missing_decoys_and_touches_nothing_else() {
        let (dir, arg) = setup("decoys");
        fs::write(dir.join("home/b.pdf"), "the user's own").unwrap();
        assert_eq!(place(&[arg.clone()]), 0);
        assert_eq!(fs::read(dir.join("home/a.docx")).unwrap(), b"docx");
        assert_eq!(fs::read(dir.join("home/b.pdf")).unwrap(), b"the user's own");
        assert_eq!(fs::read_dir(dir.join("home")).unwrap().count(), 2, "nothing left over");
        let age = fs::metadata(dir.join("home/a.docx")).unwrap().modified().unwrap().elapsed().unwrap();
        assert!((30..400).contains(&(age.as_secs() / DAY)));

        let all = parse(&arg).unwrap();
        assert_eq!(all.len(), 2);
        let mut r = Record::read(&dir.join("record"));
        assert!(r.intact(&all[0]).unwrap() && !r.intact(&all[1]).unwrap());
        // The originals are made anew: the decoy from before still counts, also
        // after a restart. A changed one does not.
        fs::write(dir.join("orig/a.docx"), "made by a newer library").unwrap();
        assert!(Record::read(&dir.join("record")).intact(&all[0]).unwrap());
        assert!(!Record::read(&dir.join("none")).intact(&all[0]).unwrap());
        fs::write(dir.join("home/a.docx"), "encrypted").unwrap();
        assert!(!r.intact(&all[0]).unwrap());
        // No such folder: nothing to do, and none is made.
        assert_eq!(place(&[format!("{}:{}", dir.join("orig").display(), dir.join("nope").display())]), 0);
        assert!(!dir.join("nope").exists());
        assert_eq!(place(&["rubbish".into()]), 1);
    }

    #[test]
    fn a_link_is_not_a_decoy() {
        let (dir, arg) = setup("decoylink");
        std::os::unix::fs::symlink(dir.join("orig/a.docx"), dir.join("home/a.docx")).unwrap();
        assert!(Record::read(&dir.join("record")).intact(&parse(&arg).unwrap()[0]).is_err());
    }

    #[test]
    fn one_missing_file_is_a_question_two_are_an_attack() {
        let (t, mut m) = (Instant::now(), Memory::default());
        let at = |s| t + Duration::from_secs(s);
        let (a, b) = (Path::new("/a"), Path::new("/b"));
        assert_eq!(m.weigh(t, What::Gone, a), "medium");
        assert_eq!(m.weigh(at(1), What::Gone, a), "medium"); // the same one again
        assert_eq!(m.weigh(at(90), What::Gone, b), "medium"); // much later
        assert_eq!(m.weigh(at(100), What::Gone, a), "critical");
        assert_eq!(m.weigh(at(500), What::Changed, a), "critical");
    }

    #[test]
    fn says_who_did_it_and_what_to_do() {
        let me = Program::of(std::process::id() as i32).unwrap();
        let a = alarm("critical", What::Changed, Path::new("/d/a\n.pdf"), Some(&me), None);
        assert!(a.detail.contains(&format!("sudo kill -STOP {}", me.pid)), "{}", a.detail);
        let a = alarm("medium", What::Gone, Path::new("/d/a.pdf"), None, None);
        assert!(!a.detail.contains("STOP") && a.detail.contains("could not see"));
        assert!(Program::of(0).is_none());

        // Frozen by SPINE: no advice to do it by hand, but how to undo it.
        let list = vec![Stopped { pid: me.pid, start: 1, name: "x".into() }];
        let a = alarm("critical", What::Changed, Path::new("/d/a.pdf"), Some(&me), Some(Outcome::Frozen(list.clone())));
        assert!(a.detail.contains("THAW {id}") && !a.detail.contains("kill -STOP") && a.frozen == list, "{}", a.detail);
        let a = alarm("critical", What::Changed, Path::new("/d/a.pdf"), Some(&me), Some(Outcome::Not("it is a test")));
        assert!(a.detail.ends_with("NOT frozen: it is a test") && a.frozen.is_empty(), "{}", a.detail);

        // A script that uses tools: the script is what has to be stopped.
        let mut sh = std::process::Command::new("sh").args(["-c", "sleep 5 & echo $!; wait"])
            .stdout(std::process::Stdio::piped()).spawn().unwrap();
        let mut line = String::new();
        io::BufRead::read_line(&mut io::BufReader::new(sh.stdout.take().unwrap()), &mut line).unwrap();
        let tool: i32 = line.trim().parse().unwrap();
        let p = Program::of(tool).unwrap();
        assert_eq!(p.script.as_ref().map(|s| s.0), Some(sh.id() as i32));
        let a = alarm("critical", What::Gone, Path::new("/d/a.pdf"), Some(&p), None);
        assert!(a.detail.contains(&format!("kill -STOP {tool} {}", sh.id())), "{}", a.detail);
        // SAFETY: both were started right here.
        unsafe { libc::kill(tool, libc::SIGKILL) };
        let _ = sh.wait();
    }
}
