//! PANIC asks the kernel to tell it about every new program BEFORE its first step.
//!
//! To look once a second for new programs is not enough: one that needs a hundredth of a
//! second, and is started again and again by a service or a timer, has always ended when
//! somebody looks (tried on 26 Dec 2026: it ran 24 times in 6 seconds, unseen). So this
//! service asks the kernel (fanotify) and stops it in the middle of its start: the
//! program is there, and nothing of it has run. The PANIC service, which knows who may go
//! on, is told and decides (panic.rs, `release`).
//!
//! What somebody types is not stopped here, or his shell would say "suspended" and take
//! the terminal back. That goes for programs of THORNS without a window (who.rs).
//!
//! While it thinks, nothing on this computer can be started, not even by root. So it is a
//! service of its own that does nothing else: it reads no file, waits for nobody and never
//! says no. (In the gate, 20,000 files in Downloads could use up its open files, and then
//! the kernel says no to every program there is.) If it ends, the kernel lets everything
//! pass, and PANIC still looks once a second; if it hangs, systemd ends it. If PANIC ends,
//! what stands still is in its list.

use crate::freeze::{self, Proc};
use crate::gate::tell_systemd;
use crate::panic::{hz, is_a_users, ticks};
use crate::paths::Paths;
use crate::util::printable;
use crate::who::{chain_of, is_typed, Rules};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type Id = (i32, u64);
/// Typed, and it runs what stands behind it: not stopped, but looked at right away.
const TYPED: &str = " typed";
const SOON: Duration = Duration::from_millis(3);
/// So long after its first file the others are still a part of the same start.
const A_START: Duration = Duration::from_secs(2);

// ---- the list of what was stopped: two services write it, a script reads it

fn list(paths: &Paths) -> PathBuf {
    paths.panic.join("stopped")
}

/// Held until it is dropped. Never of a folder that is gone: then PANIC is over.
fn lock(paths: &Paths) -> io::Result<File> {
    let f = OpenOptions::new().create(true).truncate(false).write(true).open(paths.panic.join("stopped.lock"))?;
    // SAFETY: plain system call on a descriptor we own.
    match unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } {
        0 => Ok(f),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Before it is stopped: who is not in the list would stand still for ever.
pub fn write_down(paths: &Paths, pid: i32, start: u64, name: &str) -> io::Result<()> {
    let _lock = lock(paths)?;
    let mut f = OpenOptions::new().create(true).append(true).open(list(paths))?;
    f.write_all(format!("{pid} {start} {}\n", printable(name)).as_bytes())
}

/// Leaves out who has ended: in a PANIC of days the list would grow and grow.
pub fn tidy(paths: &Paths) {
    let short = || -> io::Result<()> {
        let _lock = lock(paths)?;
        let text = fs::read_to_string(list(paths))?;
        if text.lines().count() < 2000 {
            return Ok(());
        }
        let id = |l: &str| Some((l.split(' ').next()?.parse::<i32>().ok()?, l.split(' ').nth(1)?.parse::<u64>().ok()?));
        let mut seen: HashSet<Id> = HashSet::new();
        let there = |l: &&str| id(l).is_some_and(|i| Proc::read(i.0).is_some_and(|p| p.start == i.1) && seen.insert(i));
        let left: String = text.lines().filter(there).map(|l| format!("{l}\n")).collect();
        let tmp = paths.panic.join("stopped.tmp");
        fs::write(&tmp, left)?;
        fs::rename(tmp, list(paths))
    };
    if let Err(e) = short() {
        eprintln!("spine panic: the list of what is stopped stays long: {e}");
    }
}

// ---- the side of PANIC

/// Where it hears who was caught.
pub struct Ear {
    socket: UnixDatagram,
    /// Were still on their way to their new program when somebody looked, and how long to
    /// wait before the next look: one of them can wait for a file that is being read.
    later: RefCell<Vec<Id>>,
    pause: Cell<Duration>,
    typed: Cell<bool>,
}

fn ear(paths: &Paths) -> PathBuf {
    paths.panic.join("caught")
}

impl Ear {
    pub fn new(paths: &Paths) -> io::Result<Ear> {
        let _ = fs::remove_file(ear(paths));
        Ok(Ear { socket: UnixDatagram::bind(ear(paths))?, later: RefCell::default(), pause: Cell::new(SOON), typed: Cell::new(false) })
    }

    /// Who was caught? None = it is time for the big look.
    pub fn wait(&self, until: Instant) -> Option<Vec<Id>> {
        let mut new = mem::take(&mut *self.later.borrow_mut());
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.later.replace(new);
            return None;
        }
        let old = new.len();
        let mut buf = [0u8; 64];
        let mut time = if new.is_empty() { left } else { self.pause.get().min(left) }.max(Duration::from_millis(1));
        while new.len() < 500 && self.socket.set_read_timeout(Some(time)).is_ok() {
            let Ok(n) = self.socket.recv(&mut buf) else { break };
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            // Not stopped, so not one of those: PANIC would think it is in the list.
            if text.ends_with(TYPED) {
                self.typed.set(true);
                break;
            }
            new.extend(text.split_once(' ').and_then(|(p, s)| Some((p.parse().ok()?, s.parse().ok()?))));
            // The rest of a crowd, but nobody has to wait for that.
            time = Duration::from_micros(200);
        }
        self.pause.set(if new.len() > old { SOON } else { (self.pause.get() * 2).min(Duration::from_millis(200)) });
        if new.is_empty() && !self.typed.get() { None } else { Some(new) }
    }

    /// Was one of them typed? Then its order has to be looked at.
    pub fn somebody_typed(&self) -> bool {
        self.typed.replace(false)
    }

    pub fn again(&self, who: impl Iterator<Item = Id>) {
        self.later.borrow_mut().extend(who);
    }
}

// ---- the service

struct Catch {
    fan: OwnedFd,
    paths: Paths,
    rules: Rules,
    stamp: Option<(u64, i64, i64)>,
    /// File systems that are watched, by their number.
    disks: HashSet<u64>,
    /// In the list already.
    noted: HashSet<Id>,
    told: UnixDatagram,
    /// The start of a program is up to three files: a script, its interpreter and the
    /// loader. Who began a moment ago?
    begun: HashMap<Id, Instant>,
    /// PANIC did not hear it: it is just starting again.
    unheard: Vec<Id>,
}

/// `spine panic-catch`, as long as PANIC is on.
pub fn run() -> i32 {
    match watch(&Paths::system()) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("spine catch: new programs are only looked for once a second: {e}");
            1
        }
    }
}

fn watch(paths: &Paths) -> io::Result<()> {
    // SAFETY: plain system call; the result is checked before use.
    let fd = unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_UNLIMITED_QUEUE | libc::FAN_UNLIMITED_MARKS,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut c = Catch {
        // SAFETY: just created, owned by nobody else.
        fan: unsafe { OwnedFd::from_raw_fd(fd) },
        paths: paths.clone(),
        rules: Rules::default(),
        stamp: None,
        disks: HashSet::new(),
        noted: HashSet::new(),
        told: UnixDatagram::unbound()?,
        unheard: Vec::new(),
        begun: HashMap::new(),
    };
    c.told.set_nonblocking(true)?;
    let mut last: Option<Instant> = None;
    let mut buf = [0u64; 1024]; // aligned for fanotify_event_metadata
    let size = mem::size_of::<libc::fanotify_event_metadata>();
    loop {
        if !paths.panic_on.exists() {
            return Ok(());
        }
        if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
            last = Some(Instant::now());
            c.watch_all();
            c.learn();
            let again = mem::take(&mut c.unheard);
            again.into_iter().for_each(|id| c.tell(id));
            tell_systemd("READY=1\nWATCHDOG=1");
        }
        let mut p = libc::pollfd { fd: c.fan.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut p, 1, 1000) } <= 0 {
            continue;
        }
        // SAFETY: reads at most the size of the buffer.
        let n = unsafe { libc::read(c.fan.as_raw_fd(), buf.as_mut_ptr().cast(), mem::size_of_val(&buf)) };
        if n < 0 {
            continue; // the file could not be opened for us; the kernel has answered itself
        }
        let mut at = 0;
        while at + size <= n as usize {
            // SAFETY: the kernel writes whole events; bounds checked.
            let m: libc::fanotify_event_metadata =
                unsafe { buf.as_ptr().cast::<u8>().add(at).cast::<libc::fanotify_event_metadata>().read_unaligned() };
            if m.vers != libc::FANOTIFY_METADATA_VERSION || (m.event_len as usize) < size {
                return Err(io::Error::other("the kernel speaks another fanotify version"));
            }
            if m.fd >= 0 {
                // SAFETY: the kernel gave us this new descriptor with the event.
                let file = unsafe { File::from_raw_fd(m.fd) };
                if m.pid != std::process::id() as i32 {
                    c.stop(m.pid, &file);
                }
                let r = libc::fanotify_response { fd: m.fd, response: libc::FAN_ALLOW };
                // SAFETY: writes one plain C struct to a descriptor we own.
                unsafe { libc::write(c.fan.as_raw_fd(), (&raw const r).cast(), mem::size_of_val(&r)) };
            }
            at += m.event_len as usize;
        }
    }
}

impl Catch {
    /// Every file system a program can be started from, also one that came later (a
    /// drive, the memory folders of somebody who logs in).
    fn watch_all(&mut self) {
        let text = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        for (kind, at) in text.lines().filter_map(mount_line) {
            let none = ["proc", "sysfs", "cgroup2", "devpts", "bpf", "tracefs", "debugfs", "securityfs", "pstore", "efivarfs", "mqueue", "configfs", "fusectl", "autofs", "hugetlbfs", "binfmt_misc", "nsfs", "devtmpfs", "nfs", "nfs4", "cifs", "smb3", "9p", "ceph"];
            // Folders that a program makes up itself, or another computer, can hang whoever
            // looks into them.
            if none.contains(&kind) || kind.starts_with("fuse") {
                continue;
            }
            let Ok(m) = fs::metadata(&at) else { continue };
            if self.disks.contains(&m.dev()) {
                continue;
            }
            let Ok(c) = CString::new(at.as_os_str().as_bytes()) else { continue };
            // SAFETY: valid descriptor and NUL-terminated path.
            let r = unsafe { libc::fanotify_mark(self.fan.as_raw_fd(), libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM, libc::FAN_OPEN_EXEC_PERM, libc::AT_FDCWD, c.as_ptr()) };
            if r < 0 {
                eprintln!("spine catch: programs that start from {} are only looked for once a second: {}", at.display(), io::Error::last_os_error());
            }
            self.disks.insert(m.dev());
        }
    }

    /// What PANIC knows about THORNS.
    fn learn(&mut self) {
        let file = self.paths.panic.join("rules");
        let stamp = fs::metadata(&file).ok().map(|m| (m.ino(), m.mtime(), m.mtime_nsec()));
        if stamp.is_some() && stamp != self.stamp {
            match Rules::load(&file) {
                Ok(r) => (self.rules, self.stamp) = (r, stamp),
                Err(e) => eprintln!("spine catch: {}: {e}", file.display()),
            }
        }
        self.begun.retain(|_, t| t.elapsed() <= A_START);
        if self.noted.len() > 5000 {
            self.noted.retain(|(pid, start)| Proc::read(*pid).is_some_and(|p| p.start == *start));
        }
    }

    /// In this order: write it down, stop it, tell PANIC. If one fails the program runs,
    /// and PANIC finds it within a second.
    fn stop(&mut self, pid: i32, file: &File) {
        if !self.paths.panic_on.exists() || !self.paths.panic.exists() {
            return;
        }
        let Some(p) = Proc::read(pid).filter(is_a_users) else { return };
        let path = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap_or_default();
        // Becomes a program of root in this moment: sudo, without which nobody could end
        // PANIC, and the check of the password at the lock screen.
        if file.metadata().is_ok_and(|m| m.uid() == 0 && m.mode() & 0o4000 != 0) {
            return;
        }
        let id = (pid, p.start);
        let first = self.begun.insert(id, Instant::now()).is_none_or(|t| t.elapsed() > A_START);
        if self.typed(pid, &path, first) {
            if self.told.send_to(format!("{pid} {}{TYPED}", p.start).as_bytes(), ear(&self.paths)).is_err() {
                eprintln!("spine catch: PANIC does not hear that {} was typed", path.display());
            }
            return;
        }
        if !self.noted.contains(&id) {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if write_down(&self.paths, pid, p.start, &name).is_err() {
                return;
            }
            self.noted.insert(id);
        }
        let Ok(fd) = freeze::hold(pid) else { return };
        if !Proc::read(pid).is_some_and(|q| q.start == p.start) || freeze::signal(&fd, libc::SIGSTOP).is_err() {
            return;
        }
        // Over in this very moment? Then the script has read the list already.
        if !self.paths.panic_on.exists() {
            let _ = freeze::signal(&fd, libc::SIGCONT);
            return;
        }
        self.tell(id);
    }

    fn tell(&mut self, id: Id) {
        if self.told.send_to(format!("{} {}", id.0, id.1).as_bytes(), ear(&self.paths)).is_err() {
            self.unheard.push(id);
        }
    }

    /// `path`: what it wants to become. A window waits like one from the menu, and so does
    /// the loader itself (`first`): nobody types that but to run something else.
    fn typed(&self, pid: i32, path: &Path, first: bool) -> bool {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let name = name.strip_prefix('.').and_then(|n| n.strip_suffix("-wrapped")).unwrap_or(&name);
        let loader = first && name.starts_with("ld-");
        self.rules.began > 0 && !loader && self.rules.has(path) && !self.rules.is_app(name) && is_typed(&chain_of(pid), &self.rules, ticks(), hz())
    }
}

/// (kind, folder) of one line of mountinfo.
fn mount_line(l: &str) -> Option<(&str, PathBuf)> {
    let (left, right) = l.split_once(" - ")?;
    let at = left.split_whitespace().nth(4)?;
    let at = [("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")].iter().fold(at.to_string(), |s, (a, b)| s.replace(a, b));
    Some((right.split_whitespace().next()?, PathBuf::from(at)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hears_who_was_caught() {
        let p = Paths::temp("ear");
        fs::create_dir_all(&p.panic).unwrap();
        let ear_ = Ear::new(&p).unwrap();
        let gate = UnixDatagram::unbound().unwrap();
        let say = |t: &str| gate.send_to(t.as_bytes(), ear(&p)).unwrap();
        let soon = || Instant::now() + Duration::from_millis(40);
        assert!(ear_.wait(soon()).is_none());
        say("12 345");
        say("13 346");
        say("rubbish");
        assert_eq!(ear_.wait(soon()).unwrap(), [(12, 345), (13, 346)]);
        // One is still on its way: asked again, without a new message.
        ear_.again([(12, 345)].into_iter());
        assert_eq!(ear_.wait(soon()).unwrap(), [(12, 345)]);
        // Time for the big look: it is not forgotten.
        ear_.again([(12, 345)].into_iter());
        assert!(ear_.wait(Instant::now()).is_none());
        assert_eq!(ear_.wait(soon()).unwrap(), [(12, 345)]);
        // 26 Dec 2026: what was only typed was taken for stopped, and later, when it was
        // stopped, nobody wrote it down: it stood still for ever.
        say(&format!("14 347{TYPED}"));
        assert!(ear_.wait(soon()).unwrap().is_empty() && ear_.somebody_typed() && !ear_.somebody_typed());
    }

    #[test]
    fn the_list_stays_complete_and_short() {
        let p = Paths::temp("list");
        assert!(write_down(&p, 1, 1, "x").is_err(), "PANIC is over");
        fs::create_dir_all(&p.panic).unwrap();
        let me = Proc::read(std::process::id() as i32).unwrap();
        write_down(&p, me.pid, me.start, "a\nb").unwrap();
        (0..2100).for_each(|i| write_down(&p, me.pid, me.start + 1 + i, "gone").unwrap());
        write_down(&p, me.pid, me.start, "again").unwrap();
        assert_eq!(fs::read_to_string(list(&p)).unwrap().lines().count(), 2102);
        tidy(&p);
        assert_eq!(fs::read_to_string(list(&p)).unwrap(), format!("{} {} a?b\n", me.pid, me.start));
    }

    #[test]
    fn finds_every_file_system() {
        let l = "90 40 8:17 / /run/media/me/MY\\040USB rw,nosuid shared:5 - exfat /dev/sdb1 rw";
        assert_eq!(mount_line(l), Some(("exfat", PathBuf::from("/run/media/me/MY USB"))));
        assert_eq!(mount_line("x"), None);
        let all = fs::read_to_string("/proc/self/mountinfo").unwrap();
        assert!(all.lines().filter_map(mount_line).any(|(_, at)| at == Path::new("/")));
    }
}
