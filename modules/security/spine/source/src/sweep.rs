//! Reads the whole computer, file by file, and says what may open.
//!
//!   spine panic-scan   started by PANIC (panic.nix). PANIC itself only holds; this
//!                      service reads, and writes down which programs have nothing to
//!                      hide (`scan` in /run/spine/panic). If it ends, nothing opens.
//!   spine scan-all     once a week, in the background: the same without programs
//!
//! Two rows are read at the same time:
//!
//!   programs   what stands still and is needed: the ones named first (Firefox), then
//!              whatever has the least left to read. A program opens when every file
//!              that belongs to it was read and nothing was found: what it runs and has
//!              open, the folders it works in, and its packages from the Nix store.
//!              Half of the readers look after the others: nobody waits for Firefox.
//!   danger     where something would hide: what runs right now, what starts by itself,
//!              then every other file, the newest first. "New" goes by the time of the
//!              last change (ctime), which a program cannot choose.
//!
//! The programs go first wherever the two meet; how hard both may push is up to pace.rs.
//!
//! Nothing is left out for its size, kind or place. What was found clean before and has
//! not changed since is not read again (memory.rs), except in the first part of
//! "danger" and what is newer than a week.

use crate::allow;
use crate::event::{Hub, Recorded, Threat};
use crate::freeze::{self, package, proc_file, Proc};
use crate::gate::{self, Config, KEEP_BIG};
use crate::grade;
use crate::look;
use crate::memory::{Memory, Print};
use crate::pace::{Pace, Slots, Turn};
use crate::panic::{mounts, own_view, ticket};
use crate::paths::Paths;
use crate::scan::{self, CLOSED_FROM, PIECE};
use crate::store;
use crate::uses::Uses;
use crate::util;
use crate::who::{self, named_files, Rules};
use crate::witness::{path_of, Verdict, Witness};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// The weekly reading never does more at the same time.
const WEEKLY: usize = 5;
/// Up to here a file is no hindrance: some readers never take a bigger one.
const SHORT: u64 = 8 << 20;
/// So much of what a program used the last time is read before it opens, folder by folder.
/// The rest has its turn when it really is used.
const EXPECTED: u64 = 1 << 30;
/// Big files of programs have readers of their own, which are gone for as long as such a
/// file takes. On 26 Dec 2026 the others did that as well: three packages of a game kept
/// them, and one small file that a program still needed waited for minutes.
const BIG_READERS: usize = 12;
/// The pieces of one file already fill all slots.
const BIG_AT_ONCE: usize = 2;
/// So many days a small file stays clean without another look.
const KEEP_SMALL: u32 = 7;
const WEEK: i64 = 7 * 86_400;
/// SPINE's own lists of malware and its quarantine: of course they look like malware.
/// The Nix store is not read but checked: every package against its own fingerprint.
const NOT_READ: [&str; 10] = [
    "/proc", "/sys", "/dev", "/run", "/nix/store", "/var/lib/clamav", "/var/lib/urlhaus", "/var/lib/spine", "/var/lib/spine-yara",
    "/var/lib/fangfrisch",
];
/// Below a home: whatever lies here starts by itself, or is started by something that
/// does.
pub const STARTS: [&str; 30] = [
    ".profile", ".bash_profile", ".bash_login", ".bashrc", ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".bash_logout", ".xprofile", ".xinitrc", ".pam_environment",
    ".ssh", ".local/bin", "bin", ".config/autostart", ".config/autostart-scripts", ".config/systemd", ".config/environment.d", ".config/plasma-workspace",
    ".config/zsh", ".config/fish", ".config/kitty", ".local/share/plasma", ".local/share/kwin", ".config/hypr", ".local/share/applications", ".local/share/systemd", ".local/share/dbus-1",
];
/// Below a home: what nearly every program with a window uses, and the desktop writes to
/// all the time. Read early, so that nobody has to stop for it later.
const SHARED: [&str; 16] = [
    ".cache/fontconfig", ".cache/mesa_shader_cache", ".cache/mesa_shader_cache_db", ".cache/nvidia", ".cache/dconf", ".cache/gstreamer-1.0", ".config/dconf", ".config/fontconfig",
    ".config/gtk-3.0", ".config/gtk-4.0", ".config/pulse", ".config/ibus", ".local/share/mime", ".local/share/fonts", ".local/share/glib-2.0", ".icons",
];

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Bad,
    Odd,
    /// Data in which the address of a malware site or the text of a fraudster is
    /// mentioned: a block list, the history of a browser. Reported, but no reason to
    /// keep a program shut.
    Mention,
    Closed,
    Failed,
    /// A program with a borrowed name.
    Poses,
}

/// Why a file does not count as clean.
#[derive(Clone, Debug)]
struct Problem {
    kind: Kind,
    path: PathBuf,
    what: String,
    /// Number in the book THREATS, 0 = none.
    id: u64,
    grade: &'static str,
    print: Option<Print>,
    sha256: String,
    size: u64,
}

#[derive(Clone, Debug)]
enum Answer {
    Clean,
    Not(Arc<Problem>),
}

#[derive(Clone, Debug)]
enum Task {
    File { path: PathBuf, size: u64, fresh: bool, rest: bool },
    Packages(Vec<PathBuf>),
}

#[derive(Default, PartialEq, Eq, Clone, Copy, Debug)]
enum State {
    #[default]
    Reading,
    Open,
    Held,
}

#[derive(Default)]
struct Program {
    procs: BTreeSet<(i32, u64)>,
    /// What its processes run, see `panic::ticket`; and those that may go on.
    tickets: BTreeSet<String>,
    open: BTreeSet<String>,
    areas: BTreeSet<PathBuf>,
    /// Folders it used the last time (uses.rs). They are read before it opens, but what
    /// lies there says nothing about it until it really uses them.
    expected: BTreeSet<PathBuf>,
    files: BTreeSet<PathBuf>,
    packages: BTreeSet<PathBuf>,
    queue: VecDeque<Task>,
    /// Files above PIECE.
    large: VecDeque<Task>,
    /// Taken by a reader and not finished; and how many of them are large.
    out: usize,
    out_large: usize,
    left: u64,
    bytes: u64,
    count: usize,
    rounds: usize,
    /// Somebody new, or a decision of the user: look again.
    new: bool,
    /// It was open, and uses a folder now that nobody has read: it stops until then.
    again: bool,
    /// Which one that was.
    because: String,
    state: State,
    problems: Vec<Arc<Problem>>,
    /// Processes whose own file is gone: nobody can read what they are.
    ghosts: Vec<((i32, u64), Arc<Problem>)>,
}

impl Program {
    /// Nothing left to hand out, and nobody still reads for it.
    fn idle(&self) -> bool {
        self.queue.is_empty() && self.large.is_empty() && self.out == 0
    }
}

/// What belongs to a process.
#[derive(Default)]
struct Belongings {
    ticket: String,
    areas: BTreeSet<PathBuf>,
    files: BTreeSet<PathBuf>,
    packages: BTreeSet<PathBuf>,
    ghost: Option<String>,
    /// Its order itself is suspicious: there is no file to blame.
    order: Option<String>,
}

/// A file somewhere: its folder is a number, or a million paths would be too much.
struct Item {
    folder: u32,
    name: OsString,
    time: i64,
    size: u64,
}

/// A part of the disk as the screen shows it: a game, ~/.cache/x, /var/lib.
#[derive(Default)]
struct Region {
    path: PathBuf,
    bytes: u64,
    left: u64,
    files: usize,
}

#[derive(Default)]
struct Rest {
    folders: Vec<PathBuf>,
    /// For every folder, where it is in `regions`.
    region: Vec<u32>,
    regions: Vec<Region>,
    /// Newest last: taken from the end.
    items: Vec<Item>,
    packages: Vec<PathBuf>,
    listed: bool,
    all: usize,
    bytes: u64,
    left: u64,
}

#[derive(Default)]
struct Plan {
    programs: BTreeMap<String, Program>,
    danger: VecDeque<Task>,
    rest: Rest,
}

/// Whom a reader looks after.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Job {
    /// The program that is wanted first, then the one with the least left. If there is
    /// none it waits: a reader that takes something else meanwhile stands in the row for
    /// a slot, and is not there when a program comes.
    First,
    /// The same, always for the one with the least left.
    Smallest,
    /// The big files of programs, and nothing else.
    Large,
    /// Everything else, but no big files: something always goes on beside them.
    Short,
    /// Everything else. Programs only when there is nothing else.
    Danger,
}

/// Bytes of a file that is not finished, on the account of a program until it is; of
/// a big one that is for no program, on its own.
struct Doing<'a> {
    sweep: &'a Sweep,
    account: Option<String>,
    bytes: AtomicU64,
}

impl Drop for Doing<'_> {
    fn drop(&mut self) {
        let mut all = held(&self.sweep.doing);
        let Some(name) = &self.account else { return };
        let left = all.get(name).map_or(0, |n| n.saturating_sub(self.bytes.load(Relaxed)));
        if left > 0 { all.insert(name.clone(), left) } else { all.remove(name) };
    }
}

struct Sweep {
    paths: Paths,
    hub: Hub,
    witnesses: Vec<Box<dyn Witness>>,
    slots: Slots,
    pace: Pace,
    small: Memory,
    big: Memory,
    /// Big ones that were read, and nobody can look into.
    sealed: Memory,
    uses: Uses,
    accepted: Memory,
    rules: Mutex<(Option<(u64, i64, i64)>, Arc<Rules>)>,
    /// Days a small file is remembered; 0 = read all of them again.
    keep_small: u32,
    first: Vec<String>,
    plan: Mutex<Plan>,
    answers: Mutex<HashMap<Print, Answer>>,
    /// Read clean at least once: files that change all the time.
    once: Mutex<HashSet<PathBuf>>,
    packages: Mutex<HashMap<PathBuf, Option<Arc<Problem>>>>,
    busy: Mutex<BTreeMap<Print, PathBuf>>,
    /// Being read already when these programs came to need them.
    wanted: Mutex<HashMap<Print, BTreeSet<String>>>,
    /// Programs that are next to open: their big files go before those of others.
    lead: Mutex<Vec<String>>,
    disks: Mutex<HashMap<u64, u64>>,
    tries: Mutex<HashMap<PathBuf, u32>>,
    /// Bytes read of files that are not finished, for every program.
    doing: Mutex<HashMap<String, u64>>,
    /// Files with their size that were read before their turn in `Rest` came, and how
    /// much that is together.
    ahead: Mutex<(HashMap<Print, u64>, u64)>,
    found: Mutex<Vec<Arc<Problem>>>,
    closed: AtomicU64,
    up: AtomicBool,
    stop: AtomicBool,
    working: AtomicU64,
    read: AtomicU64,
    /// How much was read, and when, for the last half minute.
    lately: Mutex<VecDeque<(Instant, u64)>>,
    files: AtomicU64,
    known: AtomicU64,
}

/// The parts of a home a file belongs to: "~/.config/x/y/z" -> "~/.config/x",
/// "~/Games/A/b/c" -> "~/Games/A". None = nothing but the file itself.
fn area(home: &Path, file: &Path) -> Option<PathBuf> {
    let rest: Vec<&std::ffi::OsStr> = file.strip_prefix(home).ok()?.iter().collect();
    let first = rest.first()?.to_string_lossy().into_owned();
    let deep = match (first.as_str(), rest.get(1).and_then(|r| r.to_str())) {
        (".config" | ".cache", _) => 2,
        (".local", Some("share" | "state" | "lib")) | (".var", Some("app")) => 3,
        (f, _) if f.starts_with('.') => 1,
        _ => 2,
    };
    (rest.len() > deep).then(|| home.join(rest[..deep].iter().collect::<PathBuf>()))
}

/// The part of the disk a folder belongs to.
fn region(homes: &[PathBuf], folder: &Path) -> PathBuf {
    if let Some(h) = homes.iter().find(|h| folder.starts_with(h)) {
        return area(h, &folder.join("x")).unwrap_or_else(|| folder.into());
    }
    let deep = if folder.starts_with("/var") { 4 } else { 3 }; // "/" counts
    folder.iter().take(deep).collect()
}

/// Folders with another name than their program.
const ELSEWHERE: [(&str, &[&str]); 1] = [("firefox", &[".config/mozilla", ".cache/mozilla", ".mozilla"])];

/// Homes of people.
fn homes() -> Vec<PathBuf> {
    let list = fs::read_dir("/home").into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir());
    list.chain([PathBuf::from("/root")]).collect()
}

/// Files of a process as the kernel names them: mapped into its memory, or open.
pub fn files_of(p: &Proc) -> BTreeSet<PathBuf> {
    let maps = proc_file(p.pid, "maps").unwrap_or_default();
    let mut all: BTreeSet<PathBuf> = maps.lines().filter_map(|l| l.find('/').map(|i| PathBuf::from(l[i..].replace("\\012", "\n")))).collect();
    for fd in fs::read_dir(format!("/proc/{}/fd", p.pid)).into_iter().flatten().flatten() {
        if let (Ok(m), Ok(to)) = (fs::metadata(fd.path()), fs::read_link(fd.path())) {
            if m.is_file() && to.is_absolute() {
                all.insert(to);
            }
        }
    }
    // /dev/shm is a folder like every other one: a library can lie there.
    let odd = |f: &str| ["/dev", "/proc", "/sys", "/memfd:", "/SYSV"].iter().any(|n| f.starts_with(n)) && !f.starts_with("/dev/shm/");
    all.into_iter().filter(|f| !odd(&f.to_string_lossy())).collect()
}

/// Files outside the Nix store whose code this process has in its memory.
fn code_of(p: &Proc) -> BTreeSet<PathBuf> {
    let maps = proc_file(p.pid, "maps").unwrap_or_default();
    let code = maps.lines().filter(|l| l.split(' ').nth(1).is_some_and(|r| r.contains('x'))).filter_map(|l| l.find('/').map(|i| PathBuf::from(&l[i..])));
    let all: BTreeSet<PathBuf> = code.filter(|f| package(f).is_none()).collect();
    all.into_iter().filter(|f| fs::symlink_metadata(f).is_ok_and(|m| regular(&m))).collect()
}

/// "app-path=/var/lib/flatpak/app/x/files" in the file every Flatpak has at its root.
fn flatpak(info: &str) -> Vec<PathBuf> {
    info.lines().filter_map(|l| l.strip_prefix("app-path=").or_else(|| l.strip_prefix("runtime-path="))).map(PathBuf::from).collect()
}

fn regular(m: &Metadata) -> bool {
    m.is_file() && m.size() > 0
}

/// Every file below, without following links. `skip` = folders to leave out.
fn walk(top: &Path, skip: &dyn Fn(&Path) -> bool, found: &mut dyn FnMut(PathBuf, &Metadata)) {
    match fs::symlink_metadata(top) {
        Ok(m) if regular(&m) => return found(top.into(), &m),
        Ok(m) if m.is_dir() => {}
        _ => return,
    }
    let mut todo = vec![top.to_path_buf()];
    while let Some(dir) = todo.pop() {
        if skip(&dir) {
            continue;
        }
        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
            match e.metadata() {
                Ok(m) if m.is_dir() => todo.push(e.path()),
                Ok(m) if regular(&m) => found(e.path(), &m),
                _ => {}
            }
        }
    }
}

/// Mounted folders without a disk behind them: other computers, views of a program.
fn no_disks() -> Vec<PathBuf> {
    let text = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let one = |l: &str| {
        let (left, right) = l.split_once(" - ")?;
        let mut right = right.split_whitespace();
        let (kind, source) = (right.next()?, right.next()?);
        let real = source.starts_with("/dev/") || matches!(kind, "tmpfs" | "zfs" | "overlay");
        (!real).then(|| PathBuf::from(left.split_whitespace().nth(4).unwrap_or("").replace("\\040", " ")))
    };
    text.lines().filter_map(one).filter(|p| p != Path::new("/")).collect()
}

/// Did they only recognise an address or a text? In a program that is another matter.
fn only_words(says: &[(String, String)]) -> bool {
    says.iter().all(|(who, name)| who == "URLhaus" || grade::of_signature(name).1 == grade::PHISHING)
}

impl Sweep {
    fn new(paths: Paths, cfg: &Config, first: Vec<String>, keep_small: u32, pace: Pace) -> Sweep {
        let (urls, _, witnesses) = gate::team(cfg);
        if let Some(Err(e)) = urls.as_ref().map(|u| u.refresh(false)) {
            eprintln!("spine: the list of malware addresses cannot be read: {e}");
        }
        Sweep {
            hub: Hub::new(paths.clone()),
            witnesses,
            slots: Slots::new(pace.full()),
            pace,
            small: Memory::new(&paths.clean),
            big: Memory::new(&paths.clean_big),
            sealed: Memory::new(&paths.closed_big),
            uses: Uses::load(&paths.uses),
            accepted: Memory::new(&paths.accepted),
            rules: Mutex::default(),
            keep_small,
            first,
            plan: Mutex::default(),
            answers: Mutex::default(),
            once: Mutex::default(),
            packages: Mutex::default(),
            busy: Mutex::default(),
            wanted: Mutex::default(),
            lead: Mutex::default(),
            disks: Mutex::default(),
            tries: Mutex::default(),
            doing: Mutex::default(),
            ahead: Mutex::default(),
            found: Mutex::default(),
            closed: AtomicU64::new(0),
            up: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            working: AtomicU64::new(0),
            read: AtomicU64::new(0),
            lately: Mutex::default(),
            files: AtomicU64::new(0),
            known: AtomicU64::new(0),
            paths,
        }
    }

    /// The fingerprint without opening the file.
    fn print(&self, path: &Path, m: &Metadata) -> Option<Print> {
        let mut disks = held(&self.disks);
        let disk = match disks.get(&m.dev()) {
            Some(d) => *d,
            None => {
                let d = Print::disk(&File::open(path).ok()?, m);
                disks.insert(m.dev(), d);
                d
            }
        };
        Some(Print::on(disk, m))
    }

    /// Known from this run, or (`fresh`: not) from an earlier one.
    fn answer(&self, p: &Print, m: &Metadata, fresh: bool) -> Option<Answer> {
        if let Some(a) = held(&self.answers).get(p) {
            return Some(a.clone());
        }
        let new = util::now() as i64 - m.ctime() < WEEK;
        let kept = match m.size() > PIECE {
            true => self.big.has(p, KEEP_BIG),
            false => self.small.has(p, self.keep_small),
        };
        // Big ones never twice within a month: a game keeps its data open as well.
        (kept && (m.size() > PIECE || (!fresh && !new))).then_some(Answer::Clean)
    }

    /// Is this problem settled? The file is gone, or the user has decided.
    fn settled(&self, p: &Problem) -> bool {
        let accepted = || p.print.is_some_and(|x| self.accepted.has(&x, u32::MAX));
        let gone = fs::symlink_metadata(&p.path).is_err();
        let changed = || {
            let now = fs::symlink_metadata(&p.path).ok().and_then(|m| self.print(&p.path, &m));
            p.print.is_some() && now != p.print
        };
        match p.kind {
            Kind::Poses => accepted(),
            Kind::Closed | Kind::Failed => gone || accepted() || changed(),
            Kind::Bad | Kind::Odd | Kind::Mention => p.print.is_some() && (gone || changed() || (!p.sha256.is_empty() && allow::read(&self.paths.allowed).contains(&p.sha256))),
        }
    }

    // ---- reading

    /// Reads one file, unless its answer is known. False = it has to be read again.
    /// `rest`: it comes from the long list.
    fn look_at(&self, path: &Path, fresh: bool, rest: bool, program: Option<&str>) -> bool {
        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
        // Without touching the time of the last reading, if that is allowed.
        let open = |more| OpenOptions::new().read(true).custom_flags(flags | more).open(path);
        let file = match open(libc::O_NOATIME).or_else(|_| open(0)) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
            Err(e) => {
                if let Some((m, p)) = fs::symlink_metadata(path).ok().filter(regular).and_then(|m| Some((self.print(path, &m)?, m)).map(|(p, m)| (m, p))) {
                    self.set(p, self.problem(Kind::Failed, path, e.to_string(), Some(p), m.size()));
                }
                return true;
            }
        };
        let Some(m) = file.metadata().ok().filter(regular) else { return true };
        let print = Print::of(&file, &m);
        if self.answer(&print, &m, fresh).is_some() {
            self.known.fetch_add(1, Relaxed);
            if rest {
                self.in_time(&print);
            } else {
                held(&self.once).insert(path.into());
            }
            return true;
        }
        if held(&self.busy).insert(print, path.into()).is_some() {
            // Somebody else reads it. For a program that must not take its time.
            if let Some(p) = program {
                held(&self.wanted).entry(print).or_default().insert(p.into());
            }
            return true;
        }
        // Read not long ago, and nobody could look into it: that has not changed.
        if m.size() > PIECE && self.sealed.has(&print, KEEP_BIG) {
            self.set(print, self.problem(Kind::Closed, path, scan::why_closed(&file, m.size()).into(), Some(print), m.size()));
            self.known.fetch_add(1, Relaxed);
            held(&self.busy).remove(&print);
            held(&self.wanted).remove(&print);
            if rest {
                self.in_time(&print);
            }
            return true;
        }
        let account = program.map(str::to_string).or_else(|| (m.size() > PIECE).then(|| path.display().to_string()));
        let (whole, here) = (Instant::now(), Doing { sweep: self, account, bytes: AtomicU64::new(0) });
        let on = |n: u64| {
            self.read.fetch_add(n, Relaxed);
            here.bytes.fetch_add(n, Relaxed);
            if let Some(a) = &here.account {
                *held(&self.doing).entry(a.clone()).or_default() += n;
            }
            let same = file.metadata().is_ok_and(|now| Print::of(&file, &now) == print);
            same && !self.stop.load(Relaxed)
        };
        let turn = || {
            let wanted = held(&self.wanted).get(&print).cloned().unwrap_or_default();
            let mut of = program.into_iter().chain(wanted.iter().map(String::as_str)).peekable();
            match of.peek().is_some() {
                false => Turn::Rest,
                true if m.size() <= PIECE => Turn::Program,
                true => {
                    let lead = held(&self.lead);
                    if of.any(|p| lead.iter().any(|l| l == p)) { Turn::Piece } else { Turn::Later }
                }
            }
        };
        let verdict = scan::examine(&file, &self.witnesses, &self.slots, &turn, &on);
        let same = file.metadata().is_ok_and(|now| Print::of(&file, &now) == print);
        held(&self.busy).remove(&print);
        held(&self.wanted).remove(&print);
        self.files.fetch_add(1, Relaxed);
        if self.stop.load(Relaxed) {
            return true;
        }
        if !rest && same && !matches!(verdict, Verdict::Unknown(_)) {
            let mut a = held(&self.ahead);
            if a.0.insert(print, m.size()).is_none() {
                a.1 += m.size();
            }
        }
        match verdict {
            Verdict::Clean if same => {
                held(&self.answers).insert(print, Answer::Clean);
                held(&self.once).insert(path.into());
                if m.size() > PIECE { &self.big } else { &self.small }.add(print);
            }
            // Written to while it was read. Logs always are: three times is enough.
            Verdict::Clean => return held(&self.once).contains(path) || self.tried(path) >= 3 && held(&self.once).insert(path.into()),
            Verdict::Closed(why) => {
                if m.size() < CLOSED_FROM {
                    // Caches, keys, a letter with a password: told by number only.
                    self.closed.fetch_add(1, Relaxed);
                    held(&self.answers).insert(print, Answer::Clean);
                } else {
                    if same && m.size() > PIECE {
                        self.sealed.add(print);
                    }
                    let why = why.split_once(": ").map_or(why.clone(), |(_, w)| w.to_string());
                    self.set(print, self.problem(Kind::Closed, path, why, Some(print), m.size()));
                }
            }
            Verdict::Bad { says, grade, kind } => {
                self.record(&file, print, &m, says, grade, kind, false);
                self.found_in(path);
            }
            Verdict::Odd { says, grade, kind } => {
                self.record(&file, print, &m, says, grade, kind, true);
                self.found_in(path);
            }
            Verdict::Unknown(why) => {
                // Three times, and then it is no hiccup. A scanner that is away does
                // not count: then everybody waits.
                if !same || !self.witnesses.iter().all(|w| w.ready()) {
                    return false;
                }
                let n = self.tried(path);
                eprintln!("spine: no verdict about {} after {:.0?} (try {n}): {why}", path.display(), whole.elapsed());
                if n < 3 {
                    return false;
                }
                self.set(print, self.problem(Kind::Failed, path, why, Some(print), m.size()));
            }
        }
        true
    }

    /// Malware turned up in this file. Programs that are open and use its folder are judged
    /// again: it was clean when they opened, or lies there only since then.
    fn found_in(&self, path: &Path) {
        for p in held(&self.plan).programs.values_mut().filter(|p| !p.open.is_empty()) {
            p.new |= p.files.contains(path) || p.areas.iter().any(|a| path.starts_with(a));
        }
    }

    /// The turn of this one has come, and it was read already.
    fn in_time(&self, print: &Print) {
        let mut a = held(&self.ahead);
        if let Some(size) = a.0.remove(print) {
            a.1 -= size;
        }
    }

    fn tried(&self, path: &Path) -> u32 {
        let mut t = held(&self.tries);
        let n = t.entry(path.into()).or_default();
        *n += 1;
        *n
    }

    fn problem(&self, kind: Kind, path: &Path, what: String, print: Option<Print>, size: u64) -> Problem {
        Problem { kind, path: path.into(), what, id: 0, grade: "low", print, sha256: String::new(), size }
    }

    fn set(&self, print: Print, p: Problem) {
        let p = Arc::new(p);
        held(&self.found).push(Arc::clone(&p));
        held(&self.answers).insert(print, Answer::Not(p));
    }

    #[allow(clippy::too_many_arguments)]
    fn record(&self, file: &File, print: Print, m: &Metadata, says: Vec<(String, String)>, grade: &'static str, kind: String, odd: bool) {
        let sha256 = allow::sha256(file).unwrap_or_default();
        if allow::read(&self.paths.allowed).contains(&sha256) {
            held(&self.answers).insert(print, Answer::Clean);
            return;
        }
        // The path the user knows, not the one through /proc.
        let path = PathBuf::from(path_of(file));
        let t = Threat {
            path: Some(path.to_string_lossy().into_owned()),
            says: says.clone(),
            grade,
            kind: kind.clone(),
            held: false,
            odd,
            sha256: Some(sha256.clone()),
            at: util::now(),
        };
        let says_only = !odd && only_words(&says) && !scan::is_program(file);
        let id = match if says_only { self.hub.mention(&t) } else { self.hub.threat(&t) } {
            Ok(Recorded::New(i) | Recorded::NowHeld(i) | Recorded::Known(i)) => i,
            Ok(Recorded::Dropped) => 0,
            Err(e) => {
                eprintln!("spine: cannot record a threat: {e}");
                0
            }
        };
        let what = format!("{kind} ({})", says.first().map_or("", |(_, n)| n));
        let kind = match odd {
            true => Kind::Odd,
            false if says_only => Kind::Mention,
            false => Kind::Bad,
        };
        let p = Problem { id, grade, sha256, ..self.problem(kind, &path, what, Some(print), m.size()) };
        self.set(print, p);
    }

    /// Is every package still what Nix has built? Nix is asked for all fingerprints
    /// together, and one by one only if it does not know one of them.
    fn check_packages(&self, list: &[PathBuf], turn: Turn) {
        let known = |p: &PathBuf| held(&self.packages).contains_key(p);
        let todo: Vec<&PathBuf> = list.iter().filter(|p| !known(p)).collect();
        if todo.is_empty() {
            return;
        }
        let all: Vec<Result<String, String>> = match store::written_down(&todo) {
            Ok(all) => all.into_iter().map(Ok).collect(),
            Err(_) => todo.iter().map(|p| self.written_down(p)).collect(),
        };
        let go_on = || !self.stop.load(Relaxed);
        for (p, right) in todo.into_iter().zip(all) {
            // The other row may have been here in the meantime.
            if known(p) {
                continue;
            }
            let same = right.and_then(|right| {
                let _slot = self.slots.take(&|| turn);
                let now = store::fingerprint(p, &go_on).map_err(|e| e.to_string())?;
                if now == right { Ok(()) } else { Err(format!("its fingerprint is {now}, and Nix has built {right}")) }
            });
            if !go_on() {
                return;
            }
            let problem = match same {
                Ok(()) => None,
                Err(why) => {
                    let what = format!("this package in the Nix store is not the original: {why}");
                    self.hub.emit("high", "system", "A package in the Nix store is not the original", &format!("{}\n{why}", p.display()), Some((&p.to_string_lossy(), 86_400)));
                    let x = Arc::new(self.problem(Kind::Bad, p, what, None, 0));
                    held(&self.found).push(Arc::clone(&x));
                    Some(x)
                }
            };
            held(&self.packages).insert(p.clone(), problem);
        }
    }

    /// One package. The service of Nix may be starting just now: three times.
    fn written_down(&self, p: &PathBuf) -> Result<String, String> {
        let ask = || store::written_down(&[p]).map(|mut l| l.remove(0));
        (0..2).fold(ask(), |said, _| said.or_else(|_| {
            thread::sleep(Duration::from_secs(1));
            ask()
        }))
    }

    // ---- what is next

    /// The next piece of work, and the program it is for.
    fn next(&self, job: Job) -> Option<(Task, Option<String>)> {
        let mut plan = held(&self.plan);
        let rest = matches!(job, Job::Danger | Job::Short);
        for danger in [true, false] {
            if danger && !rest {
                continue;
            }
            if danger {
                let short = |size: u64| job == Job::Danger || size <= SHORT;
                if plan.danger.front().is_some_and(|t| if let Task::File { size, .. } = t { short(*size) } else { true }) {
                    return plan.danger.pop_front().map(|t| (t, None));
                }
                let r = &mut plan.rest;
                if let Some(i) = r.items.pop_if(|i| short(i.size)) {
                    r.left -= i.size;
                    if let Some(g) = r.region.get(i.folder as usize).and_then(|g| r.regions.get_mut(*g as usize)) {
                        (g.left, g.files) = (g.left.saturating_sub(i.size), g.files.saturating_sub(1));
                    }
                    let path = r.folders[i.folder as usize].join(&i.name);
                    return Some((Task::File { path, size: i.size, fresh: false, rest: true }, None));
                }
                if !r.packages.is_empty() {
                    let from = r.packages.len().saturating_sub(16);
                    return Some((Task::Packages(r.packages.split_off(from)), None));
                }
            } else {
                let has = |p: &Program| if job == Job::Large { !p.large.is_empty() && p.out_large < BIG_AT_ONCE } else { !p.queue.is_empty() };
                let rank = |n: &String| if job == Job::Smallest { 0 } else { self.place(n) };
                let best = plan.programs.iter().filter(|(_, p)| has(p)).min_by_key(|(n, p)| (rank(n), p.left, (*n).clone())).map(|(n, _)| n.clone());
                if let Some((name, p)) = best.and_then(|n| plan.programs.get_mut(&n).map(|p| (n, p))) {
                    if let Some(t) = if job == Job::Large { p.large.pop_front() } else { p.queue.pop_front() } {
                        p.out += 1;
                        p.out_large += usize::from(job == Job::Large);
                        return Some((t, Some(name)));
                    }
                }
            }
        }
        None
    }

    /// Where it stands in the list of those that are wanted first.
    fn place(&self, name: &str) -> usize {
        self.first.iter().position(|f| name.to_lowercase().contains(&f.to_lowercase())).unwrap_or(usize::MAX)
    }

    /// Who opens next: the one that is wanted first, and the one with the least left.
    fn leaders(&self) -> Vec<String> {
        let plan = held(&self.plan);
        let reads: Vec<(&String, &Program)> = plan.programs.iter().filter(|(_, p)| p.state == State::Reading && !p.idle()).collect();
        let first = reads.iter().min_by_key(|(n, p)| (self.place(n), p.left)).map(|(n, _)| (*n).clone());
        let least = reads.iter().min_by_key(|(_, p)| p.left).map(|(n, _)| (*n).clone());
        first.into_iter().chain(least).collect()
    }

    fn work(&self, job: Job) {
        while !self.stop.load(Relaxed) {
            if !self.up.load(Relaxed) {
                thread::sleep(Duration::from_secs(1));
                continue;
            }
            // Counted before it is taken: nobody may think that all is done.
            self.working.fetch_add(1, Relaxed);
            let next = self.next(job);
            let idle = next.is_none();
            if let Some((task, program)) = next {
                let size = match &task {
                    Task::File { path, fresh, size, rest } => {
                        if !self.look_at(path, *fresh, *rest, program.as_deref()) && program.is_none() {
                            // To the end of the row; a program asks again by itself.
                            thread::sleep(Duration::from_millis(500));
                            held(&self.plan).danger.push_back(task.clone());
                        }
                        *size
                    }
                    Task::Packages(list) => {
                        self.check_packages(list, if program.is_some() { Turn::Program } else { Turn::Rest });
                        0
                    }
                };
                let mut plan = held(&self.plan);
                if let Some(p) = program.and_then(|n| plan.programs.get_mut(&n)) {
                    p.out -= 1;
                    p.out_large -= usize::from(job == Job::Large);
                    p.left = p.left.saturating_sub(size);
                }
            }
            self.working.fetch_sub(1, Relaxed);
            if idle {
                thread::sleep(Duration::from_millis(300));
            }
        }
    }

    // ---- programs

    fn belongings(&self, program: &str, p: &Proc) -> Belongings {
        let mut b = Belongings { ticket: ticket(program, p), ..Belongings::default() };
        let exe = p.exe().unwrap_or_default();
        let link = exe.to_string_lossy().into_owned();
        if package(&exe).is_none() {
            b.ghost = if link.starts_with("/memfd:") {
                Some("runs from memory, there is no file".into())
            } else if link.ends_with(" (deleted)") {
                Some("its own file was deleted while it ran (an update? then start it again after PANIC)".into())
            } else {
                None
            };
        }
        // A program with a view of its own (Flatpak) names files as it sees them.
        let root = PathBuf::from(format!("/proc/{}/root", p.pid));
        let own = own_view(p.pid);
        if own {
            b.areas.extend(flatpak(&fs::read_to_string(root.join(".flatpak-info")).unwrap_or_default()));
        }
        let homes: Vec<PathBuf> = homes().into_iter().filter(|h| fs::metadata(h).is_ok_and(|m| p.uids.contains(&m.uid()))).collect();
        let cwd = fs::read_link(format!("/proc/{}/cwd", p.pid)).unwrap_or_default();
        for f in files_of(p).into_iter().chain([exe.clone(), cwd.join(".")]).chain(named_files(p)) {
            if let Some(p) = package(&f) {
                b.packages.insert(p);
                continue;
            }
            b.areas.extend(homes.iter().filter_map(|h| area(h, &f)));
            let seen = if own && !homes.iter().any(|h| f.starts_with(h)) { root.join(f.strip_prefix("/").unwrap_or(&f)) } else { f };
            if fs::symlink_metadata(&seen).is_ok_and(|m| m.is_file()) {
                b.files.insert(seen);
            }
        }
        // A program that somebody has put into his home loads its libraries one after the
        // other, and would have to stop for every one of them.
        if let (None, Some(dir)) = (package(&exe), exe.parent()) {
            let beside = fs::read_dir(dir).into_iter().flatten().flatten().take(5000).map(|e| e.path());
            b.files.extend(beside.filter(|f| f.file_name().is_some_and(|n| n.to_string_lossy().contains(".so")) && fs::symlink_metadata(f).is_ok_and(|m| m.is_file())));
        }
        // What it is made to load, and a service that its user has made himself: neither
        // is open yet when it is stopped at its first step.
        let rules = self.rules();
        let unit = proc_file(p.pid, "cgroup").and_then(|c| Some(c.lines().next()?.rsplit('/').next()?.to_string())).unwrap_or_default();
        let made = p.uids.first().map_or_else(Vec::new, |u| who::own_unit(&rules, &unit, *u));
        for f in who::foreign_code(&rules, &who::environ(p.pid), who::runs_others(p)).into_iter().chain(made) {
            // Checked against the fingerprint of Nix, like every other package.
            if let Some(p) = package(&f) {
                b.packages.insert(p);
                continue;
            }
            match fs::metadata(&f) {
                Ok(m) if m.is_dir() => drop(b.areas.insert(f)),
                Ok(m) if m.is_file() => drop(b.files.insert(f)),
                _ => {}
            }
        }
        if who::runs_others(p) {
            b.order = look::order(&p.args().join("\n")).map(|what| format!("its order {what}"));
        }
        // The folders that carry its name.
        let name = exe.file_name().map(|n| n.to_string_lossy().trim_start_matches('.').trim_end_matches("-wrapped").to_string());
        for n in name.into_iter().chain([program.to_string()]).filter(|n| !n.is_empty() && !n.contains('/')) {
            let places = [format!(".config/{n}"), format!(".cache/{n}"), format!(".local/share/{n}"), format!(".local/state/{n}"), format!(".var/app/{n}"), format!(".{n}")];
            b.areas.extend(homes.iter().flat_map(|h| places.iter().map(|p| h.join(p))).filter(|p| p.is_dir()));
            let known = ELSEWHERE.iter().filter(|(name, _)| *name == n).flat_map(|(_, all)| all.iter());
            b.areas.extend(known.flat_map(|p| homes.iter().map(move |h| h.join(p))).filter(|p| p.is_dir()));
        }
        b
    }

    /// What PANIC knows about THORNS; read again only when it is new.
    fn rules(&self) -> Arc<Rules> {
        let file = self.paths.panic.join("rules");
        let stamp = fs::metadata(&file).ok().map(|m| (m.ino(), m.mtime(), m.mtime_nsec()));
        let mut r = held(&self.rules);
        if stamp != r.0 {
            *r = (stamp, Arc::new(Rules::load(&file).unwrap_or_default()));
        }
        Arc::clone(&r.1)
    }

    /// Everything in this folder was read, and is as it was then.
    ///
    /// Or, in the folders nearly all programs share, it was read during this PANIC, found
    /// clean, and only changed since: the caches of the graphics card change every second.
    /// Whoever writes there is part of the desktop, or was read himself. Such a file is read
    /// once more, but nobody stops for it. Where it is about code (`strict`), there is no
    /// such exception.
    fn all_known(&self, folder: &Path, strict: bool) -> bool {
        let known = std::cell::Cell::new(true);
        let mut later = Vec::new();
        let shared = !strict && homes().iter().any(|h| folder.strip_prefix(h).is_ok_and(|r| SHARED.iter().any(|s| r == Path::new(s))));
        // The first one is enough: then nothing more is listed.
        walk(folder, &|_| !known.get(), &mut |f, m| {
            let Some(print) = self.print(&f, m).filter(|_| known.get()) else { return };
            match self.answer(&print, m, false) {
                Some(Answer::Clean) => {}
                // Something is wrong with this one: then it is a question for the program, too.
                Some(Answer::Not(p)) => known.set(p.kind == Kind::Mention || self.settled(&p)),
                None if shared && held(&self.once).contains(&f) => later.push(Task::File { path: f, size: m.size(), fresh: false, rest: false }),
                None => known.set(false),
            }
        });
        if known.get() {
            // Before everything else: a program is using it.
            let mut plan = held(&self.plan);
            later.into_iter().for_each(|t| plan.danger.push_front(t));
        }
        known.get()
    }

    /// A program that is stopped the moment it starts has nothing open yet, so nobody
    /// can see which folders it is going to use. Once it is open and uses one that was
    /// not read, it stops again until that is done.
    fn further(&self) {
        type Open = (String, BTreeSet<(i32, u64)>, BTreeSet<String>, BTreeSet<PathBuf>, BTreeSet<PathBuf>);
        let open: Vec<Open> =
            held(&self.plan).programs.iter().filter(|(_, p)| !p.open.is_empty()).map(|(n, p)| (n.clone(), p.procs.clone(), p.tickets.clone(), p.areas.clone(), p.files.clone())).collect();
        let homes = homes();
        for (name, procs, tickets, areas, files) in open {
            let live: Vec<Proc> = procs.iter().filter_map(|(pid, start)| Proc::read(*pid).filter(|p| p.start == *start)).collect();
            // The script that starts Firefox becomes Firefox: from then on it is that one's
            // business. PANIC stops everything whose ticket it does not know, so nobody gets
            // away like this.
            let live: Vec<Proc> = live.into_iter().filter(|p| tickets.contains(&ticket(&name, p))).collect();
            let more: BTreeSet<PathBuf> = live.iter().flat_map(|p| self.belongings(&name, p).areas).filter(|a| !areas.contains(a)).collect();
            // And code it has loaded from somewhere else since it opened.
            let code: BTreeSet<PathBuf> = live.iter().filter(|p| !own_view(p.pid)).flat_map(code_of).filter(|f| !files.contains(f)).collect();
            if more.is_empty() && code.is_empty() {
                continue;
            }
            self.uses.add(&name, &homes, &more);
            let unknown: Vec<&PathBuf> = more.iter().map(|a| (a, false)).chain(code.iter().map(|a| (a, true))).filter(|(a, strict)| !self.all_known(a, *strict)).map(|(a, _)| a).collect();
            let because = unknown.iter().take(3).map(|a| a.display().to_string()).collect::<Vec<_>>().join(", ");
            let known = unknown.is_empty();
            if let Some(p) = held(&self.plan).programs.get_mut(&name) {
                p.areas.extend(more);
                p.files.extend(code);
                if !known {
                    p.open.clear();
                    (p.new, p.again, p.because) = (true, true, because);
                }
            }
        }
    }

    /// Who stands still, as PANIC has written it down: {"firefox": [[pid, start, false],
    /// ...]}; true = it only has the name of a part of the desktop.
    fn standing(&self) -> BTreeMap<String, Vec<((i32, u64), bool)>> {
        let v: Value = fs::read(self.paths.panic.join("programs")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
        let procs = |l: &Value| l.as_array().into_iter().flatten().filter_map(|x| Some(((x[0].as_i64()? as i32, x[1].as_u64()?), x[2] == true))).collect();
        v.as_object().into_iter().flatten().map(|(n, l)| (n.clone(), procs(l))).collect()
    }

    fn programs(&self, round: u64) {
        self.further();
        for (name, procs) in self.standing() {
            let (seen, tickets) = held(&self.plan).programs.get(&name).map(|p| (p.procs.clone(), p.tickets.clone())).unwrap_or_default();
            for (id, pretends) in procs {
                let Some(proc) = Proc::read(id.0).filter(|p| p.start == id.1) else { continue };
                // The same process can become another program, or its script a new one.
                if seen.contains(&id) && (proc.state != 'T' || tickets.contains(&ticket(&name, &proc))) {
                    continue;
                }
                let b = self.belongings(&name, &proc);
                // And what it used the last time.
                let homes: Vec<PathBuf> = homes().into_iter().filter(|h| fs::metadata(h).is_ok_and(|m| proc.uids.contains(&m.uid()))).collect();
                self.uses.add(&name, &homes, &b.areas);
                let expected = self.uses.of(&name, &homes);
                let exe = proc.exe().unwrap_or_default();
                let ghost = match b.ghost {
                    Some(why) => Some((id, Arc::new(self.problem(Kind::Bad, &exe, why, None, 0)))),
                    None if pretends => {
                        // The file that runs, not the one its path names here.
                        let own = PathBuf::from(format!("/proc/{}/exe", id.0));
                        let print = fs::metadata(&own).ok().and_then(|m| self.print(&own, &m));
                        let why = "has the name of a part of the desktop, but does not come from THORNS";
                        Some((id, Arc::new(self.problem(Kind::Poses, &exe, why.into(), print, 0))))
                    }
                    None => b.order.map(|why| (id, Arc::new(self.problem(Kind::Bad, &exe, why, None, 0)))),
                };
                let mut plan = held(&self.plan);
                let p = plan.programs.entry(name.clone()).or_default();
                // The same as one that may go on already: nothing new to read. If it uses
                // a folder the others do not, `further` has to see that.
                let same = p.open.contains(&b.ticket) && ghost.is_none();
                p.procs.insert(id);
                p.tickets.insert(b.ticket);
                p.ghosts.extend(ghost);
                if !same {
                    p.new = true;
                    p.areas.extend(b.areas);
                    p.expected.extend(expected);
                    p.files.extend(b.files);
                    p.packages.extend(b.packages);
                }
            }
        }
        let names: Vec<String> = held(&self.plan).programs.keys().cloned().collect();
        for n in names {
            self.judge(&n, round);
        }
        *held(&self.lead) = self.leaders();
    }

    /// Is there anything left to read for this program? If not: may it open?
    fn judge(&self, name: &str, round: u64) {
        let (areas, expected, files, packages, rounds) = {
            let mut plan = held(&self.plan);
            let Some(p) = plan.programs.get_mut(name) else { return };
            if p.state == State::Held && !p.new && round % 5 == 0 {
                p.ghosts.retain(|((pid, start), _)| Proc::read(*pid).is_some_and(|q| q.start == *start && !q.dead()));
                let ghosts: Vec<_> = p.ghosts.iter().map(|(_, g)| Arc::clone(g)).collect();
                p.new = p.problems.iter().any(|x| if x.print.is_none() { !ghosts.iter().any(|g| Arc::ptr_eq(g, x)) } else { self.settled(x) });
            }
            if !p.idle() || !(p.new || p.state == State::Reading) {
                return;
            }
            p.rounds = if p.new { 0 } else { p.rounds + 1 };
            p.new = false;
            (p.areas.clone(), p.expected.clone(), p.files.clone(), p.packages.clone(), p.rounds)
        };
        let (mut queue, mut large, mut problems) = (VecDeque::new(), VecDeque::new(), Vec::new());
        let (mut count, mut bytes, mut left) = (0usize, 0u64, 0u64);
        let mut seen: HashSet<Print> = HashSet::new();
        let mut one = |path: PathBuf, m: &Metadata, fresh: bool| {
            let Some(print) = self.print(&path, m) else { return };
            if !seen.insert(print) {
                return;
            }
            count += 1;
            bytes += m.size();
            match self.answer(&print, m, fresh) {
                Some(Answer::Clean) => {}
                Some(Answer::Not(p)) if p.kind == Kind::Mention || self.settled(&p) => {}
                Some(Answer::Not(p)) => problems.push(p),
                // Written to all the time, and clean when it was read.
                None if rounds > 5 && held(&self.once).contains(&path) => {}
                None => {
                    left += m.size();
                    let row = if m.size() > PIECE { &mut large } else { &mut queue };
                    row.push_back(Task::File { path, size: m.size(), fresh, rest: false });
                }
            }
        };
        for f in files {
            if let Ok(m) = fs::symlink_metadata(&f) {
                if regular(&m) {
                    one(f, &m, true);
                }
            }
        }
        for a in &areas {
            walk(a, &|_| false, &mut |f, m| one(f, m, false));
        }
        // Somebody could have put anything there: no question because of it, and no waiting
        // for more than a little.
        let mut more = EXPECTED;
        for a in expected.difference(&areas) {
            let (mut size, mut all) = (0, Vec::new());
            walk(a, &|_| false, &mut |f, m| {
                size += m.size();
                if size <= more && self.print(&f, m).is_some_and(|p| self.answer(&p, m, false).is_none()) && !(rounds > 5 && held(&self.once).contains(&f)) {
                    all.push((f, m.size()));
                }
            });
            if size <= more {
                more -= size;
                bytes += size;
                left += all.iter().map(|(_, size)| size).sum::<u64>();
                queue.extend(all.into_iter().filter(|(_, size)| *size <= PIECE).map(|(path, size)| Task::File { path, size, fresh: false, rest: false }));
            }
        }
        {
            let known = held(&self.packages);
            problems.extend(packages.iter().filter_map(|p| known.get(p).cloned().flatten()));
            let todo: Vec<PathBuf> = packages.iter().filter(|p| !known.contains_key(*p)).cloned().collect();
            todo.chunks(16).for_each(|c| queue.push_front(Task::Packages(c.to_vec())));
        }
        let mut plan = held(&self.plan);
        let Some(p) = plan.programs.get_mut(name) else { return };
        problems.extend(p.ghosts.iter().map(|(_, g)| Arc::clone(g)).filter(|g| !self.settled(g)));
        (p.count, p.bytes, p.left) = (count, bytes, left);
        p.state = match (queue.is_empty() && large.is_empty(), problems.is_empty()) {
            (false, _) => State::Reading,
            (_, true) => State::Open,
            _ => State::Held,
        };
        // The small ones among the big first: another program may need one of them.
        large.make_contiguous().sort_by_key(|t| if let Task::File { size, .. } = t { *size } else { 0 });
        (p.queue, p.large) = (queue, large);
        p.again &= p.state == State::Reading;
        match p.state {
            State::Open => p.open = p.tickets.clone(),
            // Malware: nothing of it goes on, not even what did before.
            _ if problems.iter().any(|x| matches!(x.kind, Kind::Bad | Kind::Odd)) => p.open.clear(),
            _ => {}
        }
        p.problems = problems;
    }

    // ---- everything else

    /// Where something would hide, before anything else is listed.
    fn danger(&self) {
        let mut files: BTreeSet<PathBuf> = BTreeSet::new();
        let mut packages = BTreeSet::new();
        for p in freeze::everybody() {
            let own = own_view(p.pid);
            for f in files_of(&p).into_iter().chain(p.exe()).chain(named_files(&p)) {
                match package(&f) {
                    Some(k) => drop(packages.insert(k)),
                    None if own => drop(files.insert(PathBuf::from(format!("/proc/{}/root{}", p.pid, f.display())))),
                    None => drop(files.insert(f)),
                }
            }
        }
        for home in homes() {
            for s in STARTS.iter().chain(&SHARED) {
                walk(&home.join(s), &|_| false, &mut |f, _| _ = files.insert(f));
            }
        }
        let size = |f: &PathBuf| fs::symlink_metadata(f).ok().filter(regular).map(|m| m.size());
        let tasks = files.into_iter().filter_map(|f| size(&f).map(|size| Task::File { path: f, size, fresh: true, rest: false }));
        let packages: Vec<PathBuf> = packages.into_iter().collect();
        let mut all: Vec<Task> = tasks.collect();
        // Small ones first: a game that runs must not stand in front of a script.
        all.sort_by_key(|t| if let Task::File { size, .. } = t { *size } else { 0 });
        let mut plan = held(&self.plan);
        plan.danger = all.into();
        plan.danger.extend(packages.chunks(16).map(|c| Task::Packages(c.to_vec())));
    }

    /// Every file of this computer, the newest last.
    fn list(&self, packages: bool) {
        let away = no_disks();
        let homes = homes();
        let mut numbers: HashMap<PathBuf, u32> = HashMap::new();
        let skip = |d: &Path| NOT_READ.iter().any(|n| d == Path::new(n)) || away.iter().any(|a| d == a);
        let mut r = Rest { listed: true, ..Rest::default() };
        let drives = mounts().into_iter().map(|(_, at)| PathBuf::from(at)).filter(|at| at.starts_with("/run/media"));
        for top in [PathBuf::from("/")].into_iter().chain(drives) {
            walk(&top, &skip, &mut |f, m| {
                let (Some(folder), Some(name)) = (f.parent(), f.file_name()) else { return };
                if r.folders.last().is_none_or(|l| l != folder) {
                    r.folders.push(folder.into());
                    let path = region(&homes, folder);
                    let next = r.regions.len() as u32;
                    let g = *numbers.entry(path.clone()).or_insert(next);
                    if g == next {
                        r.regions.push(Region { path, ..Region::default() });
                    }
                    r.region.push(g);
                }
                let made = m.created().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
                let print = self.print(&f, m);
                let known = print.is_some_and(|p| self.answer(&p, m, false).is_some());
                if let (true, Some(p)) = (known, print) {
                    self.in_time(&p); // counted as nothing from the beginning
                }
                let size = if known { 0 } else { m.size() };
                r.items.push(Item { folder: r.folders.len() as u32 - 1, name: name.into(), time: m.ctime().max(made), size });
                r.left += size;
                r.bytes += m.size();
                if let Some(g) = r.region.last().and_then(|g| r.regions.get_mut(*g as usize)) {
                    (g.left, g.bytes, g.files) = (g.left + size, g.bytes + m.size(), g.files + 1);
                }
            });
        }
        r.items.sort_by_key(|i| i.time);
        r.all = r.items.len();
        if packages {
            let out = Command::new("nix-store").args(["-qR", "/run/current-system"]).stdin(Stdio::null()).stderr(Stdio::null()).output();
            r.packages = out.map(|o| String::from_utf8_lossy(&o.stdout).lines().map(PathBuf::from).collect()).unwrap_or_default();
        }
        held(&self.plan).rest = r;
        util::give_back_memory();
    }

    fn done(&self) -> bool {
        let plan = held(&self.plan);
        let r = &plan.rest;
        let programs = plan.programs.values().all(|p| p.state != State::Reading && !p.new);
        programs && r.listed && r.items.is_empty() && r.packages.is_empty() && plan.danger.is_empty() && self.working.load(Relaxed) == 0
    }

    /// Everything there is to tell, for PANIC and for the screen.
    fn state(&self, since: Instant) -> Value {
        let done = self.done();
        let busy: Vec<PathBuf> = held(&self.busy).values().cloned().collect();
        let now: Vec<String> = busy.iter().take(3).map(|p| p.display().to_string()).collect();
        let plan = held(&self.plan);
        let r = &plan.rest;
        let read = self.read.load(Relaxed);
        let speed = self.speed(since, read);
        let (ahead, more) = { let a = held(&self.ahead); (a.0.len(), a.1) };
        let left = r.left.saturating_sub(more);
        let (jobs, boost, why) = self.pace.told();
        let line = |p: &Problem| {
            let kind = match p.kind {
                Kind::Bad => "bad",
                Kind::Odd => "odd",
                Kind::Mention => "mention",
                Kind::Closed => "closed",
                Kind::Failed => "failed",
                Kind::Poses => "poses",
            };
            json!([kind, p.id, p.grade, p.path.display().to_string(), p.what, p.size, p.print.map_or(String::new(), Print::to_text)])
        };
        let doing = held(&self.doing).clone();
        let word = |s| match s {
            State::Reading => "reading",
            State::Open => "open",
            State::Held => "held",
        };
        let programs: Vec<Value> = plan
            .programs
            .iter()
            .map(|(n, p)| {
                let left = p.left.saturating_sub(doing.get(n).copied().unwrap_or(0));
                let live = p.procs.iter().any(|(pid, start)| Proc::read(*pid).is_some_and(|q| q.start == *start && !q.dead()));
                json!({"name": n, "live": live, "again": p.again, "because": p.because, "busy": p.out > 0, "to_do": p.queue.len() + p.large.len(), "state": word(if p.new { State::Reading } else { p.state }), "files": p.count, "bytes": p.bytes, "left": left, "open": p.open,
                    "problems": p.problems.iter().map(|x| line(x)).collect::<Vec<_>>()})
            })
            .collect();
        // Where the reading of everything else is, and where it goes on.
        let homes = homes();
        let mut folders: Vec<(usize, bool)> = Vec::new();
        let here = busy.iter().filter_map(|f| f.parent()).map(|f| region(&homes, f));
        let here: Vec<usize> = here.filter_map(|p| r.regions.iter().position(|g| g.path == p)).collect();
        let next = r.items.iter().rev().take(5000).filter_map(|i| r.region.get(i.folder as usize)).map(|g| *g as usize);
        for (g, now) in here.into_iter().map(|g| (g, true)).chain(next.map(|g| (g, false))) {
            if folders.len() < 12 && !folders.iter().any(|(f, _)| *f == g) {
                folders.push((g, now));
            }
        }
        let folders: Vec<Value> = folders
            .into_iter()
            .map(|(g, now)| {
                let g = &r.regions[g];
                // Taken from the row, but a big one is far from finished.
                let mine = busy.iter().filter(|f| now && region(&homes, f.parent().unwrap_or(f)) == g.path);
                let big: Vec<u64> = mine.filter_map(|f| Some(fs::symlink_metadata(f).ok()?.size().saturating_sub(*doing.get(f.to_string_lossy().as_ref())?))).collect();
                json!({"path": g.path.display().to_string(), "busy": now, "bytes": g.bytes, "left": g.left + big.iter().sum::<u64>(), "files": g.files + big.len()})
            })
            .collect();
        let found: Vec<Value> = held(&self.found).iter().filter(|p| !self.settled(p)).take(200).map(|p| line(p)).collect();
        json!({
            "up": self.up.load(Relaxed),
            "listed": r.listed,
            "files": (r.all - r.items.len() + ahead).min(r.all),
            "of": r.all,
            "bytes": r.bytes,
            "left": left,
            "read": read,
            "read_files": self.files.load(Relaxed),
            "known": self.known.load(Relaxed),
            "small_closed": self.closed.load(Relaxed),
            "seconds": if speed > 1000.0 { (left as f64 / speed) as u64 } else { 0 },
            "speed": speed as u64,
            "jobs": jobs,
            "boost": boost,
            "why": why,
            "now": now,
            "programs": programs,
            "folders": folders,
            "found": found,
            "done": done,
        })
    }

    /// Bytes a second over the last half minute; over all of it, a slow beginning would
    /// spoil the forecast for an hour.
    fn speed(&self, since: Instant, read: u64) -> f64 {
        let mut l = held(&self.lately);
        l.push_back((Instant::now(), read));
        while l.len() > 1 && l[1].0.elapsed() >= Duration::from_secs(30) {
            l.pop_front();
        }
        let (at, was) = if l.len() > 5 { l[0] } else { (since, 0) };
        read.saturating_sub(was) as f64 / at.elapsed().as_secs_f64().max(1.0)
    }

    fn save(&self) {
        if let Err(e) = self.uses.save() {
            eprintln!("spine: which folders programs use cannot be remembered: {e}");
        }
        for m in [&self.small, &self.big, &self.sealed] {
            if let Err(e) = m.save() {
                eprintln!("spine: what was read cannot be remembered: {e}");
            }
        }
    }

    /// `go_on`: false = stop now. `each`: told the state about once a second.
    fn run(&self, programs: bool, go_on: &(dyn Fn() -> bool + Sync), each: &dyn Fn(&Value)) {
        let since = Instant::now();
        thread::scope(|s| {
            // Enough readers to fill every slot with programs alone, and enough next to
            // them to fill what is left over: a big file fills all of it.
            let n = self.pace.full();
            for i in 0..n.max(2) {
                s.spawn(move || self.work(if !programs { Job::Danger } else if i % 2 == 0 { Job::First } else { Job::Smallest }));
            }
            for _ in 0..if programs { BIG_READERS } else { 0 } {
                s.spawn(|| self.work(Job::Large));
            }
            for _ in 0..if programs { n.max(2) } else { 0 } {
                s.spawn(|| self.work(Job::Short));
            }
            for _ in 0..(n / 2).max(2) {
                s.spawn(|| self.work(Job::Danger));
            }
            s.spawn(|| self.pace.watch_hands(&self.stop));
            s.spawn(|| {
                if programs {
                    self.danger();
                }
                self.list(programs);
            });
            for round in 0u64.. {
                self.slots.set(self.pace.tick());
                if round % 5 == 0 {
                    self.up.store(self.witnesses.iter().all(|w| w.ready()), Relaxed);
                    self.accepted.refresh();
                }
                if programs {
                    self.programs(round);
                }
                let state = self.state(since);
                each(&state);
                if round % 30 == 29 {
                    self.save();
                }
                if !go_on() || (!programs && state["done"] == true) {
                    break;
                }
                thread::sleep(Duration::from_secs(1));
            }
            self.stop.store(true, Relaxed);
            self.save();
            // Nobody waits for a scanner that has just been asked about a big file: the
            // next PANIC could begin at any moment, and needs this service.
            // Is it on again already? Then systemd has to start this once more.
            if programs {
                std::process::exit(i32::from(go_on()));
            }
        });
    }
}

fn write(paths: &Paths, v: &Value) {
    let tmp = paths.panic.join("scan.tmp");
    // The folder goes away when PANIC ends.
    let _ = fs::write(&tmp, v.to_string()).and_then(|()| fs::rename(&tmp, paths.panic.join("scan")));
}

/// `--first <name>` and `--threads <what ClamAV can do at the same time>`, everything
/// else as for the gate.
fn setup(args: &[String]) -> Result<(Config, Vec<String>, usize), String> {
    let (own, rest): (Vec<&[String]>, Vec<&[String]>) = args.chunks(2).partition(|c| matches!(c[0].as_str(), "--first" | "--threads"));
    let of = |name: &str| own.iter().filter(|c| c[0] == name).filter_map(|c| c.get(1).cloned()).collect::<Vec<_>>();
    let threads = of("--threads").pop().map_or(Ok(6), |n| n.parse().map_err(|_| "--threads needs a number"))?;
    Ok((gate::parse_args(&rest.concat())?, of("--first"), threads))
}

/// `spine panic-scan`
pub fn panic_scan(args: &[String]) -> i32 {
    let (cfg, first, threads) = match setup(args) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("spine panic-scan: {e}");
            return 2;
        }
    };
    let paths = Paths::system();
    // PANIC itself comes first; this is started together with it.
    while paths.panic_on.exists() && !paths.panic.join("on").exists() {
        thread::sleep(Duration::from_millis(200));
    }
    util::return_big_buffers();
    let pace = Pace::new(threads, usize::MAX, true, paths.panic.join("boost-off"));
    let s = Sweep::new(paths.clone(), &cfg, first, KEEP_SMALL, pace);
    let told = AtomicBool::new(false);
    s.run(true, &|| paths.panic_on.exists(), &|v| {
        write(&paths, v);
        if v["done"] == true && !told.swap(true, Relaxed) {
            let n = v["found"].as_array().map_or(0, Vec::len);
            s.hub.emit("info", "action", &format!("PANIC has read everything: {} files, {n} need a decision", v["of"]), "", None);
        }
    });
    0
}

/// `spine scan-all`
pub fn scan_all(args: &[String]) -> i32 {
    let (cfg, first, threads) = match setup(args) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("spine scan-all: {e}");
            return 2;
        }
    };
    let paths = Paths::system();
    util::return_big_buffers();
    // Light while somebody uses the computer. There is no command for this one.
    let pace = Pace::new(threads, WEEKLY, false, PathBuf::from("/nonexistent"));
    let s = Sweep::new(paths.clone(), &cfg, first, 0, pace);
    let last = Mutex::new(Value::Null);
    // PANIC reads the same files, and it is in a hurry.
    s.run(false, &|| !paths.panic_on.exists(), &|v| *held(&last) = v.clone());
    let v = held(&last).clone();
    for m in [&s.small, &s.big, &s.sealed] {
        if let Err(e) = m.tidy(KEEP_BIG) {
            eprintln!("spine scan-all: {e}");
        }
    }
    println!(
        "{} of {} files, {} read now, {} known from before, {} need a decision",
        v["files"], v["of"], v["read_files"], v["known"], v["found"].as_array().map_or(0, Vec::len)
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_has_its_folders() {
        let h = Path::new("/home/me");
        let of = |f: &str| area(h, Path::new(f)).map(|p| p.strip_prefix(h).unwrap().to_string_lossy().into_owned());
        assert_eq!(of("/home/me/.config/mozilla/firefox/x/places.sqlite").as_deref(), Some(".config/mozilla"));
        assert_eq!(of("/home/me/.mozilla/firefox/x").as_deref(), Some(".mozilla"));
        assert_eq!(of("/home/me/.local/share/lutris/pga.db").as_deref(), Some(".local/share/lutris"));
        assert_eq!(of("/home/me/.var/app/net.lutris.Lutris/x/y").as_deref(), Some(".var/app/net.lutris.Lutris"));
        assert_eq!(of("/home/me/OYUNLAR/RDR2/a/RDR2.exe").as_deref(), Some("OYUNLAR/RDR2"));
        // Never a whole home, or Downloads because of one file in it.
        for f in ["/home/me/x", "/home/me/Downloads/a.zip", "/home/me/.bashrc", "/home/me/.config/kdeglobals", "/tmp/x", "/home/me", "/home/me/."] {
            assert_eq!(of(f), None, "{f}");
        }
    }

    #[test]
    fn the_disk_has_parts() {
        let homes = [PathBuf::from("/home/me")];
        let of = |f: &str| region(&homes, Path::new(f)).display().to_string();
        for (folder, part) in [
            ("/home/me/GAMES/RDR2/x/y", "/home/me/GAMES/RDR2"), ("/home/me/GAMES", "/home/me/GAMES"), ("/home/me", "/home/me"), ("/home/me/.cache/mozilla/firefox/x", "/home/me/.cache/mozilla"),
            ("/var/lib/flatpak/app/x", "/var/lib/flatpak"), ("/etc/ssh/x", "/etc/ssh"), ("/", "/"), ("/run/media/me/STICK/a", "/run/media"),
        ] {
            assert_eq!(of(folder), part, "{folder}");
        }
    }

    #[test]
    fn an_open_program_stops_for_a_folder_nobody_has_read() {
        let paths = Paths::temp("further");
        let cfg = gate::parse_args(&["--folder".into(), "/a".into()]).unwrap();
        let pace = Pace::new(4, 2, true, paths.panic.join("boost-off"));
        let folder = paths.quarantine.join("profile");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("a"), "x").unwrap();
        let s = Sweep::new(paths, &cfg, Vec::new(), 7, pace);
        assert!(!s.all_known(&folder, false));
        let m = fs::symlink_metadata(folder.join("a")).unwrap();
        let print = s.print(&folder.join("a"), &m).unwrap();
        held(&s.answers).insert(print, Answer::Clean);
        assert!(s.all_known(&folder, false));
        // A cache that was read, and is written to all the time; code is another matter.
        fs::write(folder.join("a"), "changed").unwrap();
        assert!(!s.all_known(&folder, false));
        held(&s.once).insert(folder.join("a"));
        assert!(!s.all_known(&folder, true) && !s.all_known(&folder, false), "it is none of the folders all programs share");
        let print = s.print(&folder.join("a"), &fs::symlink_metadata(folder.join("a")).unwrap()).unwrap();
        held(&s.answers).insert(print, Answer::Not(Arc::new(s.problem(Kind::Mention, &folder.join("a"), "x".into(), Some(print), 7))));
        assert!(s.all_known(&folder, false));
        held(&s.answers).insert(print, Answer::Not(Arc::new(s.problem(Kind::Closed, &folder.join("a"), "x".into(), Some(print), 7))));
        assert!(!s.all_known(&folder, false), "known, but nobody can look into it");
    }

    /// Found by an independent review: one packed file in a folder that many programs had
    /// used once kept all of them shut.
    #[test]
    fn what_lies_in_an_expected_folder_keeps_nobody_shut() {
        let paths = Paths::temp("expected");
        let cfg = gate::parse_args(&["--folder".into(), "/a".into()]).unwrap();
        let s = Sweep::new(paths.clone(), &cfg, Vec::new(), 7, Pace::new(4, 2, true, paths.panic.join("boost-off")));
        let (small, huge) = (paths.quarantine.join("a"), paths.quarantine.join("b"));
        for d in [&small, &huge] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(small.join("x"), "x").unwrap();
        File::create(huge.join("y")).unwrap().set_len(EXPECTED + 1).unwrap();
        {
            let mut plan = held(&s.plan);
            let p = plan.programs.entry("kate".into()).or_default();
            (p.new, p.expected, p.tickets) = (true, [small.clone(), huge].into(), ["t".to_string()].into());
        }
        s.judge("kate", 0);
        assert_eq!(held(&s.plan).programs["kate"].queue.len(), 1, "the small one is read before, the huge one is not waited for");
        let print = s.print(&small.join("x"), &fs::symlink_metadata(small.join("x")).unwrap()).unwrap();
        held(&s.answers).insert(print, Answer::Not(Arc::new(s.problem(Kind::Bad, &small.join("x"), "x".into(), Some(print), 1))));
        held(&s.plan).programs.get_mut("kate").unwrap().queue.clear();
        s.judge("kate", 1);
        assert_eq!(held(&s.plan).programs["kate"].state, State::Open);
        assert!(!s.all_known(&small, false), "but it stops as soon as it really uses it");
        // It uses it, and the file turns out to be bad only now.
        held(&s.plan).programs.get_mut("kate").unwrap().areas.insert(small.clone());
        s.found_in(&paths.quarantine.join("elsewhere"));
        assert!(!held(&s.plan).programs["kate"].new);
        s.found_in(&small.join("x"));
        assert!(held(&s.plan).programs["kate"].new);
        s.judge("kate", 2);
        let plan = held(&s.plan);
        assert!(plan.programs["kate"].state == State::Held && plan.programs["kate"].open.is_empty());
    }

    #[test]
    fn what_nobody_can_look_into_is_read_once() {
        let paths = Paths::temp("sealed");
        let cfg = gate::parse_args(&["--folder".into(), "/a".into()]).unwrap();
        let s = Sweep::new(paths.clone(), &cfg, Vec::new(), 7, Pace::new(4, 2, true, paths.panic.join("boost-off")));
        let f = File::create(&paths.state).unwrap();
        f.set_len(PIECE + 1).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&f, b"ArC\x01", 0).unwrap();
        let m = fs::symlink_metadata(&paths.state).unwrap();
        let print = s.print(&paths.state, &m).unwrap();
        s.sealed.add(print);
        assert!(s.answer(&print, &m, false).is_none(), "it does not count as clean");
        assert!(s.look_at(&paths.state, false, false, Some("game")));
        let Some(Answer::Not(p)) = s.answer(&print, &m, false) else { panic!() };
        assert_eq!((p.kind, p.what.as_str(), s.read.load(Relaxed)), (Kind::Closed, "packed with FreeArc", 0));
        assert!(!s.settled(&p) && held(&s.busy).is_empty());
    }

    #[test]
    fn knows_what_a_process_has_open() {
        let p = Paths::temp("files-of");
        fs::write(&p.state, "x").unwrap();
        let f = File::open(&p.state).unwrap();
        let all = files_of(&Proc::read(std::process::id() as i32).unwrap());
        assert!(all.contains(&fs::canonicalize(&p.state).unwrap()) && all.contains(&std::env::current_exe().unwrap()), "{all:?}");
        drop(f);
        assert_eq!(flatpak("[Instance]\napp-path=/var/lib/flatpak/app/x/files\nruntime-path=/r\n"), [PathBuf::from("/var/lib/flatpak/app/x/files"), "/r".into()]);
    }

    #[test]
    fn walks_everything_but_links() {
        let p = Paths::temp("walk");
        let top = &p.quarantine;
        fs::create_dir_all(top.join("a/b")).unwrap();
        fs::create_dir_all(top.join("not")).unwrap();
        for f in ["a/b/1", "a/2", "not/3", "4"] {
            fs::write(top.join(f), "x").unwrap();
        }
        fs::write(top.join("empty"), "").unwrap();
        std::os::unix::fs::symlink("/etc", top.join("link")).unwrap();
        let mut all = BTreeSet::new();
        walk(top, &|d| d.ends_with("not"), &mut |f, _| _ = all.insert(f.strip_prefix(top).unwrap().to_path_buf()));
        assert_eq!(all, ["a/b/1", "a/2", "4"].map(PathBuf::from).into());
        let mut one = Vec::new();
        walk(&top.join("4"), &|_| false, &mut |f, _| one.push(f));
        assert_eq!(one, [top.join("4")]);
    }

    #[test]
    fn nobody_waits_for_firefox_and_games_wait_for_all() {
        let paths = Paths::temp("lanes");
        let cfg = gate::parse_args(&["--folder".into(), "/a".into()]).unwrap();
        let pace = Pace::new(16, 8, true, paths.panic.join("boost-off"));
        let s = Sweep::new(paths, &cfg, vec!["firefox".into()], 7, pace);
        let file = |path: &str, size| Task::File { path: path.into(), size, fresh: false, rest: false };
        {
            let mut plan = held(&s.plan);
            for (name, size) in [("firefox", 3 << 30), ("obex", 1000)] {
                let p = plan.programs.entry(name.into()).or_default();
                (p.left, p.queue) = (size, (0..2).map(|i| file(&format!("/{name}/{i}"), size / 2)).collect());
            }
            plan.danger = [file("/huge", 30 << 30), file("/script", 100)].into();
        }
        let who = |job| s.next(job).map(|(t, p)| (p.unwrap_or_default(), if let Task::File { path, .. } = t { path } else { "".into() }));
        assert_eq!(who(Job::Smallest).unwrap().0, "obex");
        assert_eq!(who(Job::First).unwrap().0, "firefox");
        assert_eq!(who(Job::Smallest).unwrap().0, "obex");
        assert_eq!(who(Job::Smallest).unwrap().0, "firefox");
        // The programs are done. Their readers stay there for the next one.
        assert_eq!([Job::First, Job::Smallest, Job::Large].map(who), [None, None, None]);
        assert_eq!(who(Job::Short), None, "it never takes the huge one");
        assert_eq!(who(Job::Danger).unwrap().1, Path::new("/huge"));
        assert_eq!(who(Job::Short).unwrap().1, Path::new("/script"));
        assert_eq!(who(Job::Danger), None);
    }

    /// 26 Dec 2026: qBittorrent had three packages of a game open, 18.6 GB.
    #[test]
    fn huge_files_keep_no_reader_from_a_small_one() {
        let paths = Paths::temp("large");
        let cfg = gate::parse_args(&["--folder".into(), "/a".into()]).unwrap();
        let pace = Pace::new(16, 8, true, paths.panic.join("boost-off"));
        let s = Sweep::new(paths, &cfg, vec!["firefox".into()], 7, pace);
        let file = |path: &str, size| Task::File { path: path.into(), size, fresh: false, rest: false };
        {
            let mut plan = held(&s.plan);
            let q = plan.programs.entry("qbittorrent".into()).or_default();
            (q.left, q.large) = (19 << 30, (0..3).map(|i| file(&format!("/fg/{i}"), 6 << 30)).collect());
        }
        let who = |job| s.next(job).and_then(|(_, p)| p);
        // The readers of small files never touch them, and one program gets two readers.
        assert_eq!([Job::First, Job::Smallest, Job::Danger].map(who), [None, None, None]);
        assert_eq!([Job::Large; 3].map(who), [Some("qbittorrent".into()), Some("qbittorrent".into()), None]);
        assert_eq!(s.leaders(), ["qbittorrent"; 2]);
        {
            let mut plan = held(&s.plan);
            let f = plan.programs.entry("firefox".into()).or_default();
            (f.left, f.queue, f.large) = (1 << 30, [file("/profile", 100)].into(), [file("/storage", 500 << 20)].into());
        }
        assert_eq!([Job::First, Job::Large].map(who), [Some("firefox".into()), Some("firefox".into())]);
        assert_eq!(s.leaders(), ["firefox"; 2]);
    }

    #[test]
    fn words_are_not_a_virus() {
        let said = |all: &[(&str, &str)]| only_words(&all.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>());
        assert!(said(&[("URLhaus", "http://x/y")]) && said(&[("ClamAV", "Porcupine.Phishing.52261.UNOFFICIAL"), ("URLhaus", "x")]));
        assert!(!said(&[("ClamAV", "Win.Trojan.X-1")]) && !said(&[("URLhaus", "x"), ("YARA", "MALWARE_Win_X")]));
    }

    #[test]
    fn reads_its_own_arguments() {
        let args = |a: &[&str]| setup(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let (_, first, threads) = args(&["--mounts", "/x", "--threads", "16", "--first", "firefox"]).unwrap();
        assert_eq!((first, threads), (vec!["firefox".to_string()], 16));
        assert!(args(&["--threads", "many"]).is_err());
    }
}
