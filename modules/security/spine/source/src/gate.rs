//! `spine gate`: stands at the door of the risky folders (Downloads, Desktop,
//! USB). When a program opens a file there, the kernel waits for this service's
//! answer (fanotify permission events).
//!
//!   HOLD   a file a witness calls malware is not opened ("Operation not
//!          permitted"); everything else opens as usual, also what is only
//!          suspicious (that is just reported)
//!   WATCH  everything opens at once; files are looked at in the background
//!
//! ClamAV has a blocking mode of its own (OnAccessPrevention). Measured on
//! 23 Dec 2026 with ClamAV 1.5.5: reading a clean 20 MB file went from 0.005 s
//! to 4 s, because every single read() scans the whole file again and all scans
//! share one lock. Here a file is examined once, when it is opened, and the
//! answer is remembered until the file changes. Whoever opens it during that
//! scan waits for the same one.
//!
//! Size is no excuse. A big file (above --max-mb) is read in the background as soon
//! as nobody writes to it any more, and the answer is kept on the disk. Whoever
//! opens it before that: a program has to wait, any other file opens at once and is
//! shut again if something turns up.
//!
//! The gate must never freeze the computer. In every doubt the file OPENS:
//!   - scanner starting, stopped or broken: answer at once, look later
//!   - scan slower than DEADLINE: open, finish the scan in the background
//!   - three slow files in a row: stop waiting for a minute
//!   - this process hangs: systemd's watchdog kills it, and the kernel lets
//!     every waiting program continue as soon as the gate is gone
//!
//! In PANIC it is the other way round: in every doubt the file stays SHUT, and all
//! visible folders of the home are guarded, not just the risky ones. Whoever touches
//! a file has it looked at next.
//!
//! Locks (lock.rs) are something else: one file that somebody has shut by name. They hold
//! in every mode and everywhere, not only in the guarded folders.
//!
//! Not stopped: root opening a file (the scanners run as root), except when
//! root would EXECUTE it; a file somewhere else.

use crate::allow;
use crate::decoy::{self, Alarm, Decoy};
use crate::event::{str_of, u64_of, Hub, Recorded, Threat};
use crate::fix;
use crate::freeze::{self, Outcome, Record, Stopped};
use crate::lock::{self, Lock};
use crate::look::Look;
use crate::memory::{Memory, Print};
use crate::mode::{self, Mode};
use crate::pace::{Slots, Turn};
use crate::paths::Paths;
use crate::scan;
use crate::urls::Urls;
use crate::util;
use crate::witness::{judge, path_of, ClamAv, Key, Opinion, Verdict, Witness};
use crate::yara::Yara;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// The longest a program waits for one file.
const DEADLINE: Duration = Duration::from_secs(8);
/// The same for a big program.
const BIG_DEADLINE: Duration = Duration::from_secs(120);
/// A big file is read when nobody has written to it for this long.
const QUIET: Duration = Duration::from_secs(60);
/// ... and twice as long every time it was changed in the middle of it, up to an hour.
fn pause(broken_off: u32) -> Duration {
    QUIET * (1 << broken_off.min(6)).min(60)
}

/// So many days a big file stays clean without another look.
pub const KEEP_BIG: u32 = 30;
/// After three files in a row that missed it nobody waits for this long.
const REST: Duration = Duration::from_secs(60);
/// Clean answers are forgotten after this, even if the signatures look the same.
const FORGET: Duration = Duration::from_secs(6 * 3600);
const WORKERS: usize = 4;
/// About 5 MB of memory when full.
const CACHE_MAX: usize = 50_000;
const BACKLOG_MAX: usize = 20_000;

const PERM: u64 = libc::FAN_OPEN_PERM | libc::FAN_OPEN_EXEC_PERM;
const MASK: u64 = PERM | libc::FAN_CLOSE_WRITE;

pub struct Config {
    pub socket: PathBuf,
    pub folders: Vec<PathBuf>,
    /// Every file system mounted below this folder is covered (USB drives).
    pub mounts: Option<PathBuf>,
    /// Above that a file is "big".
    pub max_bytes: u64,
    pub scanner_user: String,
    /// List of malware addresses (URLhaus); it may be missing.
    pub urls: Option<PathBuf>,
    /// Socket of the YARA engine, and what is known about its rules (.json).
    pub yara: Option<PathBuf>,
    pub yara_info: Option<PathBuf>,
    pub decoys: Vec<Decoy>,
}

pub fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut c = Config {
        socket: "/run/clamav/clamd.ctl".into(),
        folders: Vec::new(),
        mounts: None,
        max_bytes: 25 << 20,
        scanner_user: "clamav".into(),
        urls: None,
        yara: None,
        yara_info: None,
        decoys: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
        match a.as_str() {
            "--clamd" => c.socket = v.into(),
            "--folder" => c.folders.push(v.into()),
            "--mounts" => c.mounts = Some(v.into()),
            "--max-mb" => {
                let mb: u64 = v.parse().map_err(|_| format!("--max-mb: not a number: {v}"))?;
                c.max_bytes = mb << 20;
            }
            "--urls" => c.urls = Some(v.into()),
            "--yara" => c.yara = Some(v.into()),
            "--yara-info" => c.yara_info = Some(v.into()),
            "--decoys" => c.decoys.extend(decoy::parse(v)?),
            "--scanner-user" => c.scanner_user = v.clone(),
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if c.folders.is_empty() && c.mounts.is_none() {
        return Err("nothing to guard: give --folder or --mounts".into());
    }
    Ok(c)
}

/// A file somebody said something about.
struct BadFile {
    sha256: Option<String>,
    path: String,
    says: Vec<(String, String)>,
    grade: &'static str,
    kind: String,
    /// Only suspicious: it is reported once and then opens like a clean one.
    odd: bool,
}

#[derive(Clone)]
enum Known {
    Clean,
    /// Nobody can look into it: only PANIC cares.
    Closed(Print),
    Bad(Arc<BadFile>),
}

struct Job {
    /// The waiting program, or None for a look in the background.
    wait: Option<u64>,
    file: File,
    key: Key,
    pid: i32,
    big: bool,
}

/// Programs that wait first, background files after them.
#[derive(Default)]
struct Queue {
    urgent: VecDeque<Job>,
    later: VecDeque<Job>,
}

/// A file that is being examined right now. Whoever opens it meanwhile joins
/// the same scan, and its time counts from the start of that scan.
struct Busy {
    since: Instant,
    waiters: Vec<u64>,
}

struct Waiting {
    /// Kept open until the answer: the kernel finds the question by this number.
    fd: OwnedFd,
    key: Key,
    until: Instant,
    exec: bool,
    uid: u32,
    pid: i32,
}

enum Report {
    Threat(Arc<BadFile>, bool),
    Blocked { bad: Arc<BadFile>, program: String },
    /// Somebody wanted to open a file that is locked.
    Shut { lock: Arc<Lock>, program: String },
    Flaw(&'static str, &'static str, String, &'static str),
    /// The scanner answers: flaws with this title are over ("" = all the gate
    /// reported before it was started).
    Solved(&'static str, u64),
    Decoy(Alarm),
}

const SCANNER_DOWN: &str = "Virus scanner is not answering: nothing can be blocked";
/// Everything the gate itself can report as a flaw.
const FLAWS: [&str; 7] = [
    SCANNER_DOWN,
    "Virus scanner too slow: HOLD paused for a minute",
    "SPINE cannot guard a folder",
    "SPINE cannot guard a drive",
    "SPINE cannot read the URLhaus list",
    "YARA does not work: the other witnesses go on without it",
    "A decoy file is not the original",
];

struct Gate {
    fan: OwnedFd,
    paths: Paths,
    max_bytes: u64,
    /// PANIC is on: what has not been looked at stays shut.
    strict: bool,
    /// Big files: what was found clean, how many pieces at a time, and those that
    /// wait until nobody writes to them any more, by disk and number.
    big: Memory,
    /// Big ones that were read, and nobody can look into.
    sealed: Memory,
    /// For big files nobody waits for: one piece at a time.
    behind: Slots,
    /// How often a big file changed while it was being read: a download that takes days
    /// must not be read from the beginning every minute.
    broken_off: Mutex<HashMap<(u64, u64), u32>>,
    /// All the others, for PANIC: what the weekly reading knows does not have to wait.
    small: Memory,
    slots: Slots,
    large: Mutex<HashMap<(u64, u64), (File, Instant)>>,
    accepted: Memory,
    scanner_uid: Option<u32>,
    witnesses: Vec<Box<dyn Witness>>,
    urls: Option<Arc<Urls>>,
    yara: Option<Arc<Yara>>,
    known: Mutex<HashMap<Key, Known>>,
    busy: Mutex<HashMap<Key, Busy>>,
    queue: Mutex<Queue>,
    bell: Condvar,
    waiting: Mutex<HashMap<u64, Waiting>>,
    allowed: Mutex<(Option<(i64, i64)>, BTreeSet<String>)>,
    /// Files that nobody may open, whatever the mode (lock.rs).
    locked: Mutex<HashMap<lock::Id, Arc<Lock>>>,
    /// Unlocked, but moved away before: their mark goes when somebody opens them.
    released: Mutex<HashSet<lock::Id>>,
    next: AtomicU64,
    hold: AtomicBool,
    scanner_up: AtomicBool,
    slow_in_a_row: AtomicU64,
    rest_until: Mutex<Option<Instant>>,
    loops: AtomicU64,
    scanned: AtomicU64,
    blocked: AtomicU64,
    slow: AtomicU64,
    /// Decoys: how many are watched, and is it in the book that one is spoiled?
    decoys: Mutex<(usize, bool)>,
    /// What was frozen last.
    frozen: Mutex<Vec<Stopped>>,
    decoys_all: usize,
    reports: Mutex<mpsc::Sender<Report>>,
}

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Gate {
    fn ready(&self) -> bool {
        self.scanner_up.load(Relaxed) && held(&self.rest_until).map_or(true, |t| Instant::now() >= t)
    }

    fn report(&self, r: Report) {
        let _ = held(&self.reports).send(r);
    }

    /// Answers the kernel. Closing the file afterwards is the caller's job.
    fn answer(&self, fd: RawFd, allow: bool) {
        let r = libc::fanotify_response { fd, response: if allow { libc::FAN_ALLOW } else { libc::FAN_DENY } };
        // SAFETY: writes one plain C struct to a descriptor we own.
        let n = unsafe { libc::write(self.fan.as_raw_fd(), (&raw const r).cast(), mem::size_of_val(&r)) };
        if n < 0 {
            eprintln!("spine gate: cannot answer the kernel: {}", io::Error::last_os_error());
        }
    }

    fn is_allowed(&self, bad: &BadFile) -> bool {
        bad.sha256.as_ref().is_some_and(|sum| self.allows(sum))
    }

    fn allows(&self, sum: &str) -> bool {
        let stamp = fs::metadata(&self.paths.allowed).ok().map(|m| (m.ctime(), m.ctime_nsec()));
        let mut a = held(&self.allowed);
        if a.0 != stamp {
            *a = (stamp, allow::read(&self.paths.allowed));
        }
        a.1.contains(sum)
    }

    /// Would HOLD refuse this program? Root may read (scanners, CSCAN, cleanup)
    /// but nobody may run it.
    fn refuses(&self, bad: &BadFile, uid: u32, exec: bool) -> bool {
        if !self.hold.load(Relaxed) || self.is_allowed(bad) {
            return false;
        }
        exec || !self.exempt(uid)
    }

    fn exempt(&self, uid: u32) -> bool {
        uid == 0 || Some(uid) == self.scanner_uid
    }

    /// The answer for a waiting program. `None` = nobody knows.
    fn shut(&self, known: &Option<Known>, uid: u32, exec: bool) -> bool {
        match known {
            Some(Known::Bad(b)) => self.refuses(b, uid, exec),
            Some(Known::Closed(p)) => self.strict && !self.exempt(uid) && !self.accepted.has(p, u32::MAX),
            Some(Known::Clean) => false,
            None => self.strict && !self.exempt(uid),
        }
    }

    /// Big files: does the memory on the disk know it? Until 0.6.7 only the clean ones were
    /// written down: the packed 18.6 GB of a game were read again after every start.
    fn remembered(&self, file: &File, m: &fs::Metadata) -> Option<Known> {
        let print = Print::of(file, m);
        if self.big.has(&print, KEEP_BIG) {
            return Some(Known::Clean);
        }
        self.sealed.has(&print, KEEP_BIG).then_some(Known::Closed(print))
    }

    fn look_later(&self, file: File) {
        if let Ok(m) = file.metadata() {
            // Opened again and again is no reason to wait again and again: only writing
            // is, and that is seen by its time.
            held(&self.large).entry((m.dev(), m.ino())).or_insert_with(|| (file, Instant::now()));
        }
    }

    /// Reads big files, one after the other, once they are complete.
    fn read_large(&self) -> ! {
        loop {
            thread::sleep(Duration::from_secs(5));
            self.accepted.refresh();
            if !self.scanner_up.load(Relaxed) {
                continue;
            }
            let quiet = |(f, since): &(File, Instant), pause: Duration| {
                let old = f.metadata().ok().and_then(|m| m.modified().ok()?.elapsed().ok()).is_none_or(|t| t >= pause);
                since.elapsed() >= if self.strict { Duration::ZERO } else { QUIET } && old
            };
            let next = {
                let (mut all, broken) = (held(&self.large), held(&self.broken_off));
                let id = all.iter().find(|(id, x)| quiet(x, pause(broken.get(id).copied().unwrap_or(0)))).map(|(id, _)| *id);
                id.and_then(|id| all.remove(&id))
            };
            let Some((file, _)) = next else { continue };
            let Ok(m) = file.metadata() else { continue };
            // Deleted meanwhile, or read by the big scan.
            self.big.refresh();
            self.sealed.refresh();
            if m.nlink() > 0 && self.remembered(&file, &m).is_none() {
                self.process(Job { wait: None, file, key: Key::of(&m), pid: 0, big: true });
            }
        }
    }

    fn enqueue(&self, job: Job) {
        let mut q = held(&self.queue);
        if job.wait.is_some() {
            q.urgent.push_back(job);
        } else if q.later.len() < BACKLOG_MAX {
            q.later.push_back(job);
        }
        drop(q);
        // All of them: the one that is kept free for waiting programs would
        // leave a background file lying there.
        self.bell.notify_all();
    }

    /// One kernel event. Runs in the main loop, so it must not wait for
    /// anything: no scanning, no log writing, no opening of guarded files.
    fn event(&self, m: &libc::fanotify_event_metadata) {
        if m.fd < 0 {
            return;
        }
        // SAFETY: the kernel gave us this new descriptor with the event.
        let file = unsafe { File::from_raw_fd(m.fd) };
        let asks = m.mask & PERM != 0;
        let exec = m.mask & libc::FAN_OPEN_EXEC_PERM != 0;
        let ours = m.pid == std::process::id() as i32;
        let meta = file.metadata().ok().filter(|x| x.is_file() && x.size() > 0);
        let (Some(meta), false) = (meta, ours) else {
            if asks {
                self.answer(m.fd, true);
            }
            return;
        };
        if asks && self.is_locked(m, &meta, exec) {
            return;
        }
        if held(&self.released).remove(&lock::Id::of(&meta)) {
            self.unmark(m.fd);
        }
        let key = Key::of(&meta);
        let big = meta.size() > self.max_bytes;
        let mut known = held(&self.known).get(&key).cloned();
        if let (None, true, Some(k)) = (&known, big, self.remembered(&file, &meta)) {
            held(&self.known).insert(key, k.clone());
            known = Some(k);
        }
        // What is younger than a week is always read again, like in sweep.rs.
        let old = || util::now() as i64 - meta.ctime() > 7 * 86_400;
        if known.is_none() && self.strict && !big && old() && self.small.has(&Print::of(&file, &meta), 7) {
            held(&self.known).insert(key, Known::Clean);
            known = Some(Known::Clean);
        }
        match known {
            Some(k @ Known::Closed(_)) => {
                if asks {
                    let shut = self.shut(&Some(k), uid_of(m.pid), exec);
                    self.answer(m.fd, !shut);
                }
            }
            Some(Known::Clean) => {
                if asks {
                    self.answer(m.fd, true);
                }
            }
            Some(Known::Bad(bad)) => {
                if asks {
                    let refuse = self.refuses(&bad, uid_of(m.pid), exec);
                    let program = if refuse { program_of(m.pid) } else { String::new() };
                    self.answer(m.fd, !refuse);
                    if refuse {
                        self.blocked.fetch_add(1, Relaxed);
                        self.report(Report::Blocked { bad, program });
                    }
                }
            }
            None => {
                let uid = if asks { uid_of(m.pid) } else { 0 };
                let exempt = !exec && asks && self.exempt(uid);
                if exempt {
                    self.answer(m.fd, true);
                    return;
                }
                if !asks && big {
                    self.look_later(file);
                    return;
                }
                let since = held(&self.busy).get(&key).map_or_else(Instant::now, |b| b.since);
                // In PANIC everybody waits, but never long: a "no" is safe.
                let until = match (self.strict, big) {
                    // At boot the scanner needs half a minute, and a desktop that asks
                    // for thirty files one after the other would not come up at all.
                    (true, _) if !self.scanner_up.load(Relaxed) => Instant::now() + Duration::from_secs(1),
                    (true, _) => Instant::now() + DEADLINE,
                    (_, true) => since + BIG_DEADLINE,
                    _ => since + DEADLINE,
                };
                let wait = asks && (self.strict || (self.hold.load(Relaxed) && self.ready() && Instant::now() < until));
                if asks && !wait {
                    self.answer(m.fd, true);
                }
                let Ok(copy) = file.try_clone() else {
                    if wait {
                        self.answer(m.fd, true);
                    }
                    return;
                };
                let id = wait.then(|| {
                    let id = self.next.fetch_add(1, Relaxed);
                    let w = Waiting { fd: file.into(), key, until, exec, uid, pid: m.pid };
                    held(&self.waiting).insert(id, w);
                    id
                });
                self.enqueue(Job { wait: id, file: copy, key, pid: m.pid, big });
            }
        }
    }

    /// The guarded folders have marks of their own: there HOLD goes on to decide.
    fn unmark(&self, fd: RawFd) {
        let own = format!("/proc/self/fd/{fd}");
        if let Err(e) = mark(&self.fan, libc::FAN_MARK_REMOVE, PERM, Path::new(&own)) {
            if e.raw_os_error() != Some(libc::ENOENT) {
                eprintln!("spine gate: cannot let go of a file: {e}");
            }
        }
    }

    /// Is it a locked file? Then the answer is no, and nothing has to be examined.
    fn is_locked(&self, m: &libc::fanotify_event_metadata, meta: &fs::Metadata, exec: bool) -> bool {
        let found = {
            let all = held(&self.locked);
            if all.is_empty() {
                return false;
            }
            all.get(&lock::Id::of(meta)).cloned()
        };
        let Some(l) = found.filter(|l| (exec || !self.exempt(uid_of(m.pid))) && !self.allows(&l.sha256)) else { return false };
        let program = program_of(m.pid);
        self.answer(m.fd, false);
        self.blocked.fetch_add(1, Relaxed);
        self.report(Report::Shut { lock: l, program });
        true
    }

    /// Answers a waiting program, unless the deadline already did.
    fn settle(&self, id: u64, known: &Option<Known>) -> bool {
        let Some(w) = held(&self.waiting).remove(&id) else { return false };
        let refuse = self.shut(known, w.uid, w.exec);
        let program = if refuse { program_of(w.pid) } else { String::new() };
        self.answer(w.fd.as_raw_fd(), !refuse);
        if let (true, Some(Known::Bad(bad))) = (refuse, known) {
            self.blocked.fetch_add(1, Relaxed);
            self.report(Report::Blocked { bad: Arc::clone(bad), program });
        }
        true
    }

    fn overdue(&self) {
        let now = Instant::now();
        let late: Vec<u64> = held(&self.waiting).iter().filter(|(_, w)| now >= w.until).map(|(i, _)| *i).collect();
        // Several programs waiting for one big file are one slow file.
        let mut files = HashSet::new();
        for id in late {
            let Some(w) = held(&self.waiting).remove(&id) else { continue };
            self.answer(w.fd.as_raw_fd(), !self.shut(&None, w.uid, w.exec));
            files.insert(w.key);
        }
        if self.strict {
            return; // it is still being looked at; the next try will know
        }
        for _ in files {
            self.slow.fetch_add(1, Relaxed);
            if self.slow_in_a_row.fetch_add(1, Relaxed) + 1 >= 3 {
                *held(&self.rest_until) = Some(now + REST);
                self.slow_in_a_row.store(0, Relaxed);
                self.report(Report::Flaw(
                    "medium",
                    FLAWS[1],
                    format!("three files in a row took over {} s; they were opened unchecked", DEADLINE.as_secs()),
                    "gate-slow",
                ));
            }
        }
    }

    fn next_job(&self, urgent_only: bool) -> Job {
        let mut q = held(&self.queue);
        loop {
            if let Some(j) = q.urgent.pop_front() {
                return j;
            }
            // Background files wait until the scanner is up.
            if !urgent_only && self.scanner_up.load(Relaxed) {
                if let Some(j) = q.later.pop_front() {
                    return j;
                }
            }
            q = self.bell.wait(q).unwrap_or_else(|p| p.into_inner());
        }
    }

    fn work(&self, urgent_only: bool) -> ! {
        loop {
            let job = self.next_job(urgent_only);
            // A big file that is no program opens at once.
            if job.big && !self.strict && !scan::is_program(&job.file) {
                if let Some(id) = job.wait {
                    self.settle(id, &None);
                }
                self.look_later(job.file);
                continue;
            }
            self.process(job);
        }
    }

    fn process(&self, job: Job) {
        let mut waiters: Vec<u64> = job.wait.into_iter().collect();
        let mut busy = held(&self.busy);
        // Asked while holding `busy`: a scan that just ended is not repeated.
        let mut known = held(&self.known).get(&job.key).cloned();
        if known.is_none() {
            if let Some(b) = busy.get_mut(&job.key) {
                b.waiters.append(&mut waiters);
                return;
            }
            busy.insert(job.key, Busy { since: Instant::now(), waiters });
            drop(busy);
            known = self.examine(&job);
            waiters = held(&self.busy).remove(&job.key).map_or_else(Vec::new, |b| b.waiters);
        } else {
            drop(busy);
        }
        for id in waiters {
            if self.settle(id, &known) {
                self.slow_in_a_row.store(0, Relaxed);
            }
        }
    }

    /// Is it still the file it was when somebody opened it?
    fn same(&self, job: &Job) -> bool {
        job.file.metadata().map(|m| Key::of(&m)).ok() == Some(job.key)
    }

    fn verdict(&self, job: &Job) -> Verdict {
        // Nobody waits for it: quietly, one piece at a time. As soon as somebody does, as fast
        // as ever.
        if job.big && !self.strict && job.wait.is_none() {
            let turn = || {
                let waits = held(&self.busy).get(&job.key).is_some_and(|b| !b.waiters.is_empty());
                self.behind.set(if waits { self.behind.most } else { 1 });
                Turn::Program
            };
            self.behind.set(1);
            return scan::examine(&job.file, &self.witnesses, &self.behind, &turn, &|_| self.same(job));
        }
        if job.big || self.strict {
            return scan::examine(&job.file, &self.witnesses, &self.slots, &|| Turn::Program, &|_| self.same(job));
        }
        // Longer than DEADLINE on purpose: a late answer is still worth knowing.
        let limit = Duration::from_secs(120);
        judge(thread::scope(|s| {
            let asked: Vec<_> = self
                .witnesses
                .iter()
                .map(|w| match w.slow() {
                    true => Err(s.spawn(|| w.examine(&job.file, limit))),
                    false => Ok(w.examine(&job.file, limit)),
                })
                .collect();
            let heard = asked.into_iter().map(|a| {
                a.unwrap_or_else(|t| t.join().unwrap_or_else(|_| Opinion::NoAnswer("it crashed".into())))
            });
            self.witnesses.iter().map(|w| w.name()).zip(heard).collect()
        }))
    }

    fn count_broken_off(&self, job: &Job, again: bool) {
        let Ok(m) = job.file.metadata() else { return };
        let (id, mut b) = ((m.dev(), m.ino()), held(&self.broken_off));
        match again && job.big {
            true if b.len() < BACKLOG_MAX => *b.entry(id).or_default() += 1,
            true => {}
            false => drop(b.remove(&id)),
        }
    }

    fn examine(&self, job: &Job) -> Option<Known> {
        let verdict = self.verdict(job);
        self.scanned.fetch_add(1, Relaxed);
        let about = |says, grade, kind, odd| {
            let sha256 = allow::sha256(&job.file).ok();
            Arc::new(BadFile { sha256, path: path_of(&job.file), says, grade, kind, odd })
        };
        let mut odd = None;
        let known = match verdict {
            Verdict::Unknown(why) => {
                eprintln!("spine gate: no verdict (pid {}): {why}", job.pid);
                return None;
            }
            Verdict::Clean => Known::Clean,
            Verdict::Closed(_) => match job.file.metadata() {
                Ok(m) if m.size() >= scan::CLOSED_FROM => Known::Closed(Print::of(&job.file, &m)),
                _ => Known::Clean,
            },
            Verdict::Bad { says, grade, kind } => Known::Bad(about(says, grade, kind, false)),
            Verdict::Odd { says, grade, kind } => {
                odd = Some(about(says, grade, kind, true));
                Known::Clean
            }
        };
        // Changed while it was being read: the answer is about something else.
        if !self.same(job) {
            self.count_broken_off(job, true);
            return matches!(known, Known::Bad(_)).then_some(known);
        }
        self.count_broken_off(job, false);
        let odd_free = odd.is_none();
        if let Some(o) = odd.filter(|o| !self.is_allowed(o)) {
            self.report(Report::Threat(o, false));
        }
        if let Known::Bad(bad) = &known {
            // Follow the file itself, so moving it out of the folder does not help.
            let own = format!("/proc/self/fd/{}", job.file.as_raw_fd());
            if let Err(e) = mark(&self.fan, libc::FAN_MARK_ADD, PERM, Path::new(&own)) {
                eprintln!("spine gate: cannot follow {}: {e}", bad.path);
            }
            if !self.is_allowed(bad) {
                self.report(Report::Threat(Arc::clone(bad), self.hold.load(Relaxed)));
            }
        }
        let kept = match &known {
            Known::Clean => Some((&self.big, &self.paths.clean_big)),
            Known::Closed(_) => Some((&self.sealed, &self.paths.closed_big)),
            Known::Bad(_) => None,
        };
        if let (true, Some((memory, path)), Ok(m)) = (job.big && odd_free, kept, job.file.metadata()) {
            memory.add(Print::of(&job.file, &m));
            if let Err(e) = memory.save() {
                eprintln!("spine gate: {}: {e}", path.display());
            }
        }
        let mut k = held(&self.known);
        if k.len() >= CACHE_MAX {
            k.retain(|_, v| matches!(v, Known::Bad(_)));
        }
        k.insert(job.key, known.clone());
        Some(known)
    }

    /// Looks at a file nobody is opening (new in a folder).
    fn look_at(&self, path: &Path) {
        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
        else {
            return;
        };
        let Ok(m) = file.metadata() else { return };
        if m.is_file() && m.size() > self.max_bytes {
            self.look_later(file);
        } else if m.is_file() && m.size() > 0 {
            self.enqueue(Job { wait: None, file, key: Key::of(&m), pid: 0, big: false });
        }
    }
}

/// Real user of a process (from its status, not from file ownership).
pub fn uid_of(pid: i32) -> u32 {
    freeze::proc_file(pid, "status")
        .and_then(|s| {
            // "Uid:  real  effective  saved  filesystem"
            s.lines().find_map(|l| l.strip_prefix("Uid:")?.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(u32::MAX) // gone or unreadable: an ordinary user
}

pub fn program_of(pid: i32) -> String {
    let exe = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
    let comm = freeze::proc_file(pid, "comm").map(|s| s.trim().to_string());
    // Started by its whole path, the name is cut: "/run/current-sy".
    let first = || freeze::proc_file(pid, "cmdline").and_then(|c| c.split('\0').next()?.rsplit('/').next().map(str::to_string));
    let comm = if comm.as_ref().is_some_and(|c| c.starts_with('/')) { first() } else { comm };
    program_name(exe, comm).unwrap_or_else(|| "?".into())
}

/// The file that runs is harder to fake than the name a process gives itself,
/// so the name counts only for programs that are many commands in one file.
fn program_name(exe: Option<String>, comm: Option<String>) -> Option<String> {
    // " (deleted)": the kernel's mark, when Nix has replaced a file by an equal one.
    match exe.map(|e| e.strip_suffix(" (deleted)").map(str::to_string).unwrap_or(e)) {
        Some(e) if matches!(e.as_str(), "coreutils" | "busybox" | "toybox") => comm.or(Some(e)),
        // NixOS hides the real program behind a small starter: ".kate-wrapped"
        Some(e) => match e.strip_prefix('.').and_then(|n| n.strip_suffix("-wrapped")) {
            Some(n) => Some(n.to_string()),
            None => Some(e),
        },
        None => comm,
    }
}

impl decoy::Listener for Gate {
    fn freeze(&self, pid: i32, owner: u32) -> Option<Outcome> {
        // Files of root are no decoys: then nobody may be frozen.
        if owner == 0 || mode::read(&self.paths.mode) != Mode::Fix {
            return None;
        }
        let (trusted, old): (Vec<_>, Vec<_>) = freeze::Record::all(&self.paths).into_iter().partition(|r| r.thawed);
        let trusted: Vec<Stopped> = trusted.into_iter().flat_map(|r| r.list).collect();
        let mut stopped = held(&self.frozen);
        // The records are written a moment later, by another thread.
        let all: Vec<Stopped> = old.into_iter().flat_map(|r| r.list).chain(stopped.clone()).filter(|s| !trusted.contains(s)).collect();
        let done = freeze::freeze(pid, owner, &all, &trusted);
        if let Outcome::Frozen(list) = &done {
            *stopped = list.clone();
        }
        Some(done)
    }

    fn alarm(&self, a: Alarm) {
        self.report(Report::Decoy(a));
    }

    fn state(&self, watched: usize, spoiled: &BTreeSet<PathBuf>) {
        let mut d = held(&self.decoys);
        d.0 = watched;
        if d.1 == spoiled.is_empty() {
            d.1 = !d.1;
            self.report(if d.1 {
                let list: Vec<String> = spoiled.iter().map(|p| p.display().to_string()).collect();
                let detail = format!("{}\nDelete it and log in again: a fresh one takes its place", list.join("\n"));
                Report::Flaw("medium", FLAWS[6], detail, "gate-decoy")
            } else {
                Report::Solved(FLAWS[6], 0)
            });
        }
    }
}

fn mark(fan: &OwnedFd, flags: u32, mask: u64, path: &Path) -> io::Result<()> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: valid descriptor and NUL-terminated path.
    let r = unsafe { libc::fanotify_mark(fan.as_raw_fd(), flags, mask, libc::AT_FDCWD, c.as_ptr()) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Folders and USB drives the gate covers. fanotify watches one folder at a
/// time, so inotify tells about new subfolders.
struct Cover {
    gate: Arc<Gate>,
    ino: OwnedFd,
    dirs: HashMap<i32, PathBuf>,
    folders: Vec<PathBuf>,
    /// Only while PANIC is on.
    more: BTreeSet<PathBuf>,
    /// The same: files that a shell runs when it starts, and those of them that are
    /// guarded already.
    starts: Vec<PathBuf>,
    started: HashSet<(u64, u64)>,
    /// The list of locks as it was read last, and which of them are in force.
    locks: Option<(u64, i64, i64)>,
    wanted: Vec<Arc<Lock>>,
    present: BTreeSet<PathBuf>,
    mount_root: Option<PathBuf>,
    /// mount point -> device ("8:17")
    mounts: BTreeMap<PathBuf, String>,
}

impl Cover {
    fn new(gate: Arc<Gate>, cfg: &Config) -> io::Result<Cover> {
        // SAFETY: plain system call; the result is checked before use.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let (more, starts) = if gate.strict { (visible(Path::new("/home")), starts(Path::new("/home"))) } else { Default::default() };
        let more: BTreeSet<PathBuf> = more.into_iter().filter(|f| !cfg.folders.contains(f)).collect();
        Ok(Cover {
            gate,
            // SAFETY: just created, owned by nobody else.
            ino: unsafe { OwnedFd::from_raw_fd(fd) },
            dirs: HashMap::new(),
            folders: cfg.folders.iter().chain(&more).cloned().collect(),
            more,
            starts,
            started: HashSet::new(),
            locks: None,
            wanted: Vec::new(),
            present: BTreeSet::new(),
            mount_root: cfg.mounts.clone(),
            mounts: BTreeMap::new(),
        })
    }

    /// Covers a folder and everything below it. `look`: its files arrived
    /// before the watch did, so look at them now.
    fn add_tree(&mut self, top: &Path, look: bool) -> io::Result<()> {
        let mut todo = vec![top.to_path_buf()];
        while let Some(dir) = todo.pop() {
            if let Err(e) = self.add_dir(&dir) {
                if dir == top {
                    return Err(e);
                }
                continue; // vanished meanwhile
            }
            let Ok(list) = fs::read_dir(&dir) else { continue };
            for entry in list.flatten() {
                match entry.file_type() {
                    Ok(t) if t.is_dir() => todo.push(entry.path()),
                    Ok(t) if t.is_file() && look => self.gate.look_at(&entry.path()),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn add_dir(&mut self, dir: &Path) -> io::Result<()> {
        let flags = libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR | libc::FAN_MARK_DONT_FOLLOW;
        mark(&self.gate.fan, flags, MASK | libc::FAN_EVENT_ON_CHILD, dir)?;
        let c = CString::new(dir.as_os_str().as_bytes())?;
        let want = libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_ONLYDIR | libc::IN_DONT_FOLLOW;
        // SAFETY: valid descriptor and NUL-terminated path.
        let wd = unsafe { libc::inotify_add_watch(self.ino.as_raw_fd(), c.as_ptr(), want) };
        if wd < 0 {
            return Err(io::Error::last_os_error());
        }
        self.dirs.insert(wd, dir.to_path_buf());
        Ok(())
    }

    fn read_inotify(&mut self) {
        let mut buf = [0u64; 2048]; // aligned for inotify_event
        loop {
            // SAFETY: reads at most the size of the buffer.
            let n = unsafe { libc::read(self.ino.as_raw_fd(), buf.as_mut_ptr().cast(), mem::size_of_val(&buf)) };
            if n <= 0 {
                return;
            }
            let (base, n) = (buf.as_ptr().cast::<u8>(), n as usize);
            let head = mem::size_of::<libc::inotify_event>();
            let mut at = 0;
            while at + head <= n {
                // SAFETY: the kernel writes whole events; bounds checked above and below.
                let ev: libc::inotify_event = unsafe { base.add(at).cast::<libc::inotify_event>().read_unaligned() };
                let end = at + head + ev.len as usize;
                if end > n {
                    break;
                }
                // SAFETY: inside the bytes the kernel just wrote.
                let raw = unsafe { std::slice::from_raw_parts(base.add(at + head), ev.len as usize) };
                at = end;
                if ev.mask & libc::IN_Q_OVERFLOW != 0 {
                    for f in self.folders.clone() {
                        let _ = self.add_tree(&f, true);
                    }
                    continue;
                }
                if ev.mask & libc::IN_IGNORED != 0 {
                    self.dirs.remove(&ev.wd);
                    continue;
                }
                let name = OsStr::from_bytes(raw.split(|b| *b == 0).next().unwrap_or(&[]));
                let Some(path) = self.dirs.get(&ev.wd).map(|d| d.join(name)) else { continue };
                if ev.mask & libc::IN_ISDIR != 0 {
                    let _ = self.add_tree(&path, true);
                } else if ev.mask & libc::IN_MOVED_TO != 0 {
                    self.gate.look_at(&path);
                }
            }
        }
    }

    /// A folder can be missing at start (or be deleted and made again).
    fn check_folders(&mut self) {
        self.check_starts();
        for f in self.folders.clone() {
            let there = fs::symlink_metadata(&f).is_ok_and(|m| m.is_dir());
            if !there {
                self.present.remove(&f);
            } else if !self.present.contains(&f) {
                match self.add_tree(&f, false) {
                    Ok(()) => {
                        self.present.insert(f);
                    }
                    Err(e) => self.gate.report(Report::Flaw(
                        "high",
                        FLAWS[2],
                        format!("{}: {e}", f.display()),
                        "gate-folder",
                    )),
                }
            }
        }
    }

    /// PANIC: what a shell runs before anybody types. One file at a time and not the
    /// whole home: the history lies next to them, and changes with every command. An
    /// editor puts a new file in the place of the old one, so this is asked again and
    /// again.
    fn check_starts(&mut self) {
        for f in self.starts.clone() {
            let f = outside(&f);
            let Ok(m) = fs::metadata(&f) else { continue };
            if m.is_file() && self.started.insert((m.dev(), m.ino())) {
                if let Err(e) = mark(&self.gate.fan, libc::FAN_MARK_ADD, PERM, &f) {
                    eprintln!("spine gate: cannot guard {}: {e}", f.display());
                }
            }
        }
    }

    /// Puts new locks in force, and takes off those that are not on the list any more. A
    /// file that is not there (a drive that is not plugged in) is asked for again.
    fn check_locks(&mut self) {
        let list = &self.gate.paths.locked;
        let stamp = fs::metadata(list).ok().map(|m| (m.ino(), m.mtime(), m.mtime_nsec()));
        if stamp != self.locks {
            self.locks = stamp;
            let all: Vec<Arc<Lock>> = lock::read(list).into_iter().map(Arc::new).collect();
            let gone: Vec<(lock::Id, Arc<Lock>)> = {
                let mut on = held(&self.gate.locked);
                let gone = on.iter().filter(|(_, l)| !all.contains(l)).map(|(id, l)| (*id, Arc::clone(l))).collect();
                on.retain(|_, l| all.contains(l));
                gone
            };
            gone.iter().for_each(|(id, l)| self.unlock(id, l));
            self.wanted = all;
        }
        let open: Vec<Arc<Lock>> = {
            let on = held(&self.gate.locked);
            self.wanted.iter().filter(|l| !on.values().any(|o| o == *l)).cloned().collect()
        };
        for l in open {
            let Ok((file, m)) = lock::open(&real(&l.path)) else { continue };
            // Something else has its name now, or it is locked by another name already.
            if !l.fits(&file, &m) || held(&self.gate.locked).contains_key(&lock::Id::of(&m)) {
                continue;
            }
            held(&self.gate.released).remove(&lock::Id::of(&m));
            let own = format!("/proc/self/fd/{}", file.as_raw_fd());
            match mark(&self.gate.fan, libc::FAN_MARK_ADD, PERM, Path::new(&own)) {
                Ok(()) => drop(held(&self.gate.locked).insert(lock::Id::of(&m), l)),
                Err(e) => eprintln!("spine gate: cannot lock {}: {e}", l.path.display()),
            }
        }
    }

    fn unlock(&self, id: &lock::Id, l: &Lock) {
        match lock::open(&real(&l.path)) {
            Ok((file, m)) if lock::Id::of(&m) == *id => self.gate.unmark(file.as_raw_fd()),
            _ => drop(held(&self.gate.released).insert(*id)),
        }
    }

    fn check_mounts(&mut self) {
        let Some(root) = &self.mount_root else { return };
        let text = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let now = mounts_below(&text, root);
        self.mounts.retain(|p, dev| now.get(p) == Some(dev));
        for (p, dev) in now {
            if self.mounts.contains_key(&p) {
                continue;
            }
            // The whole file system, not this one mount: sandboxed programs
            // (Flatpak, JRUN, LRUN) see the drive through another mount.
            match mark(&self.gate.fan, libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM, MASK, &p) {
                Ok(()) => {
                    self.mounts.insert(p, dev);
                }
                Err(e) => self.gate.report(Report::Flaw(
                    "high",
                    FLAWS[3],
                    format!("{}: {e}", p.display()),
                    "gate-mount",
                )),
            }
        }
    }

    fn status(&self) -> Places {
        let s = |p: &PathBuf| p.to_string_lossy().into_owned();
        let (more, folders): (Vec<&PathBuf>, Vec<&PathBuf>) = self.present.iter().partition(|p| self.more.contains(*p));
        Places {
            folders: folders.into_iter().map(s).collect(),
            more: more.into_iter().map(s).collect(),
            mounts: self.mounts.keys().map(s).collect(),
        }
    }
}

/// What is guarded at the moment.
#[derive(Default, Clone)]
struct Places {
    folders: Vec<String>,
    more: Vec<String>,
    mounts: Vec<String>,
}

/// Hidden folders whose files run as a part of a shell, a terminal or the desktop:
/// nobody could stop those afterwards.
const INSIDE: [&str; 6] = [".config/zsh", ".config/fish", ".config/kitty", ".config/plasma-workspace/env", ".local/share/plasma", ".local/share/kwin"];

/// Where a link leads to, for the rest of the computer: that is what the shell runs. This
/// service has a /tmp of its own.
fn outside(path: &Path) -> PathBuf {
    let there = |p: &Path| PathBuf::from("/proc/1/root").join(p.strip_prefix("/").unwrap_or(p));
    let mut at = path.to_path_buf();
    for _ in 0..8 {
        let Ok(to) = fs::read_link(there(&at)) else { break };
        at = at.parent().unwrap_or(Path::new("/")).join(to);
    }
    there(&at)
}

/// The same place for the rest of the computer, without following anything.
fn real(path: &Path) -> PathBuf {
    let there = PathBuf::from("/proc/1/root").join(path.strip_prefix("/").unwrap_or(path));
    // Tests run without the right to look there.
    if fs::symlink_metadata(&there).is_ok() { there } else { path.into() }
}

fn starts(homes: &Path) -> Vec<PathBuf> {
    let homes = fs::read_dir(homes).into_iter().flatten().flatten().map(|e| e.path());
    homes.flat_map(|h| crate::look::START.map(|s| h.join(s))).collect()
}

/// Every folder of every home that is not hidden. Hidden ones belong to programs,
/// also to the desktop, which must not wait; except `INSIDE`.
fn visible(homes: &Path) -> BTreeSet<PathBuf> {
    let list = |p: &Path| fs::read_dir(p).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect::<Vec<_>>();
    let shown = |p: &PathBuf| p.file_name().is_some_and(|n| !n.as_bytes().starts_with(b"."));
    let inside = |h: &PathBuf| INSIDE.map(|i| h.join(i)).into_iter().filter(|p| p.is_dir());
    let homes = list(homes);
    homes.iter().flat_map(|h| list(h)).filter(shown).chain(homes.iter().flat_map(inside)).collect()
}

/// Mount points below `root`, without the file system THORNS itself runs from.
fn mounts_below(mountinfo: &str, root: &Path) -> BTreeMap<PathBuf, String> {
    let rows: Vec<(PathBuf, &str)> = mountinfo
        .lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            let dev = f.nth(2)?;
            let point = f.nth(1)?;
            Some((PathBuf::from(unescape(point)), dev))
        })
        .collect();
    let own: Vec<&str> =
        rows.iter().filter(|(p, _)| p == Path::new("/") || p == Path::new("/boot")).map(|(_, d)| *d).collect();
    rows.iter()
        .filter(|(p, d)| p.starts_with(root) && p != root && !own.contains(d))
        .map(|(p, d)| (p.clone(), d.to_string()))
        .collect()
}

/// mountinfo writes space, tab, newline and backslash as \040 \011 \012 \134.
fn unescape(s: &str) -> String {
    let mut out = s.to_string();
    for (code, c) in [("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")] {
        out = out.replace(code, c);
    }
    out
}

/// Tells systemd "READY=1" or "WATCHDOG=1" (Type=notify, WatchdogSec).
pub fn tell_systemd(what: &str) {
    let Some(addr) = std::env::var_os("NOTIFY_SOCKET") else { return };
    if let Ok(s) = UnixDatagram::unbound() {
        let _ = s.send_to(what.as_bytes(), Path::new(&addr));
    }
}

/// In FIX: asks the worker to move it into quarantine.
fn ask_to_fix(paths: &Paths, folders: &[PathBuf], b: &BadFile, id: Option<u64>) {
    let Some(id) = id else { return };
    let guarded = folders.iter().any(|f| Path::new(&b.path).starts_with(f));
    let on = mode::read(&paths.mode) == Mode::Fix && !paths.fix_stopped.exists();
    if on && guarded && !b.odd && fix::sure(&b.says, b.grade, &b.kind) {
        if let Err(e) = fix::request(paths, id) {
            eprintln!("spine gate: cannot ask for a quarantine: {e}");
        }
    }
}

fn write_reports(hub: &Hub, paths: &Paths, folders: &[PathBuf], rx: mpsc::Receiver<Report>) {
    for r in rx {
        match r {
            Report::Threat(b, now_held) => {
                let id = record(hub, &b, now_held);
                ask_to_fix(paths, folders, &b, id);
            }
            Report::Blocked { bad, program } => {
                let id = record(hub, &bad, true);
                ask_to_fix(paths, folders, &bad, id);
                let what = id.map_or(String::new(), |i| format!("#{i} "));
                let key = format!("blocked|{program}|{}", bad.path);
                hub.emit("info", "action", &format!("Blocked {program} from opening {what}{}", bad.path), "", Some((&key, 3600)));
            }
            Report::Shut { lock, program } => {
                let key = format!("locked|{program}|{}", lock.path.display());
                hub.emit("info", "action", &format!("Blocked {program} from opening a locked file: {}", lock.path.display()), &lock.why, Some((&key, 3600)));
            }
            Report::Decoy(a) if a.frozen.is_empty() => hub.emit(a.grade, "decoy", &a.title, &a.detail, Some((&a.key, 600))),
            Report::Decoy(a) => {
                let done = hub.put(a.grade, "decoy", &a.title, &a.detail, None, "frozen");
                if let Err(e) = done.and_then(|id| Record { id, thawed: false, list: a.frozen }.write(paths)) {
                    eprintln!("spine gate: cannot write down what was frozen: {e}");
                }
            }
            Report::Solved(what, until) => hub.solve(|e| {
                let title = str_of(e, "title");
                if what.is_empty() { u64_of(e, "ts") < until && FLAWS.contains(&title) } else { title == what }
            }),
            Report::Flaw(sev, title, detail, key) => hub.emit(sev, "system", title, &detail, Some((key, 6 * 3600))),
        }
    }
}

fn record(hub: &Hub, b: &BadFile, now_held: bool) -> Option<u64> {
    let t = Threat {
        path: (!b.path.is_empty()).then(|| b.path.clone()),
        says: b.says.clone(),
        grade: b.grade,
        kind: b.kind.clone(),
        held: now_held,
        odd: b.odd,
        sha256: b.sha256.clone(),
        at: util::now(),
    };
    match hub.threat(&t) {
        Ok(Recorded::New(i) | Recorded::NowHeld(i) | Recorded::Known(i)) => Some(i),
        Ok(Recorded::Dropped) => None,
        Err(e) => {
            eprintln!("spine gate: cannot record a threat: {e}");
            None
        }
    }
}

/// Loads the address list if it is new. True = answers given before are old.
fn refresh_urls(g: &Gate, wait: bool) -> bool {
    let Some(urls) = &g.urls else { return false };
    urls.refresh(wait).unwrap_or_else(|e| {
        g.report(Report::Flaw("medium", FLAWS[4], e.to_string(), "gate-urls"));
        false
    })
}

/// Other YARA rules, or YARA works again? True = answers given before are old.
/// `told`: its trouble is in the book.
fn refresh_yara(g: &Gate, told: &mut bool) -> bool {
    let Some(yara) = &g.yara else { return false };
    let trouble = yara.trouble();
    if trouble.is_some() != *told {
        *told = trouble.is_some();
        g.report(match trouble {
            Some(why) => Report::Flaw("medium", FLAWS[5], format!("{why}; check: systemctl status spine-yara"), "gate-yara"),
            None => Report::Solved(FLAWS[5], 0),
        });
    }
    yara.refresh()
}

/// Is the scanner there, and is there a new list or are there new signatures?
fn watch_scanner(g: &Gate, clam: &ClamAv) -> ! {
    let started = util::now();
    let mut first = true;
    let mut scanned = 0;
    let mut down_since = Some(Instant::now());
    let mut version = None;
    let mut forgot = Instant::now();
    let mut told = false;
    let mut yara_told = false;
    loop {
        // Both, always: each one remembers what it has seen.
        if refresh_urls(g, true) | refresh_yara(g, &mut yara_told) {
            held(&g.known).retain(|_, k| matches!(k, Known::Bad(_)));
        }
        let up = g.witnesses.iter().all(|w| w.ready());
        g.scanner_up.store(up, Relaxed);
        if up {
            if first {
                g.report(Report::Solved("", started));
                first = false;
            }
            if told {
                g.report(Report::Flaw("info", "Virus scanner answers again", String::new(), "gate-up"));
                g.report(Report::Solved(SCANNER_DOWN, 0));
                told = false;
            }
            down_since = None;
            g.bell.notify_all();
            let v = clam.version();
            if (v.is_some() && v != version) || forgot.elapsed() > FORGET {
                held(&g.known).retain(|_, k| matches!(k, Known::Bad(_)));
                forgot = Instant::now();
                version = v.or(version);
            }
        } else {
            let since = *down_since.get_or_insert_with(Instant::now);
            // clamd needs a while to load its signatures at boot.
            if since.elapsed() > Duration::from_secs(300) && !told {
                told = true;
                g.report(Report::Flaw(
                    "high",
                    SCANNER_DOWN,
                    "check: systemctl status clamav-daemon".into(),
                    "gate-down",
                ));
            }
        }
        let n = g.scanned.load(Relaxed);
        if n != scanned && held(&g.busy).is_empty() {
            scanned = n;
            util::give_back_memory();
        }
        thread::sleep(Duration::from_secs(if up { 10 } else { 3 }));
    }
}

fn tick(g: &Gate, status: &Mutex<Places>) -> ! {
    let mut seen = (0, Instant::now());
    let mut last: Option<Instant> = None;
    let mut locked = 0;
    loop {
        // Another set of rules and folders: systemd starts it again with them.
        if g.paths.panic_on.exists() != g.strict {
            std::process::exit(0);
        }
        g.hold.store(mode::read(&g.paths.mode).blocks(), Relaxed);
        g.overdue();
        let loops = g.loops.load(Relaxed);
        if loops != seen.0 {
            seen = (loops, Instant::now());
        }
        // Every 5 s: tell systemd we are alive, but only if the main loop is. Somebody who
        // has just locked a file looks at once whether it worked.
        let locks = held(&g.locked).len();
        if locks != locked || last.map_or(true, |t| t.elapsed() >= Duration::from_secs(5)) {
            locked = locks;
            last = Some(Instant::now());
            if seen.1.elapsed() < Duration::from_secs(10) {
                tell_systemd("WATCHDOG=1");
            }
            let at = held(status).clone();
            let urls = g.urls.as_ref().map(|u| u.list());
            let yara = g.yara.as_ref().and_then(|y| {
                let i = y.info()?;
                Some(json!({"rules": i.rules, "made": i.made, "trouble": y.trouble()}))
            });
            let st = json!({
                "heartbeat": util::now(),
                "ready": g.ready(),
                "folders": at.folders,
                "more": at.more,
                "mounts": at.mounts,
                "strict": g.strict,
                "scanned": g.scanned.load(Relaxed),
                "blocked": g.blocked.load(Relaxed),
                "slow": g.slow.load(Relaxed),
                "max_mb": g.max_bytes >> 20,
                "large": held(&g.large).len(),
                "urls": urls.as_ref().map_or(0, |l| l.len()),
                "urls_skipped": urls.as_ref().map_or(0, |l| l.skipped),
                "urls_from": urls.as_ref().map_or(0, |l| l.from),
                "yara": yara,
                "decoys": held(&g.decoys).0,
                "decoys_all": g.decoys_all,
                "locked": locks,
            });
            let tmp = g.paths.gate.with_extension("tmp");
            if fs::write(&tmp, st.to_string()).is_ok() {
                let _ = fs::rename(&tmp, &g.paths.gate);
            }
        }
        // Look closely only while a program is waiting.
        thread::sleep(Duration::from_millis(if held(&g.waiting).is_empty() { 1000 } else { 250 }));
    }
}

pub fn run(args: &[String]) -> i32 {
    let cfg = match parse_args(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("spine gate: {e}");
            return 2;
        }
    };
    match serve(cfg) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("spine gate: {e}");
            1
        }
    }
}

/// Everybody who is asked about a file; the address list and YARA also on their own,
/// because their lists can change.
pub type Team = (Option<Arc<Urls>>, Option<Arc<Yara>>, Vec<Box<dyn Witness>>);

pub fn team(cfg: &Config) -> Team {
    let urls = cfg.urls.clone().map(|p| Arc::new(Urls::new(p)));
    let mut witnesses: Vec<Box<dyn Witness>> = Vec::new();
    if let Some(u) = &urls {
        witnesses.push(Box::new(Arc::clone(u)));
    }
    witnesses.push(Box::new(Look));
    let yara = cfg.yara.clone().zip(cfg.yara_info.clone()).map(|(socket, info)| Arc::new(Yara::new(socket, info)));
    if let Some(y) = &yara {
        y.refresh();
        witnesses.push(Box::new(Arc::clone(y)));
    }
    witnesses.push(Box::new(ClamAv { socket: cfg.socket.clone() }));
    (urls, yara, witnesses)
}

fn serve(cfg: Config) -> io::Result<()> {
    util::return_big_buffers();
    let paths = Paths::system();
    // SAFETY: plain system call; the result is checked before use.
    let fd = unsafe {
        libc::fanotify_init(
            libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_UNLIMITED_QUEUE | libc::FAN_UNLIMITED_MARKS,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC | libc::O_NOATIME) as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let (tx, rx) = mpsc::channel();
    let (urls, yara, witnesses) = team(&cfg);
    let gate = Arc::new(Gate {
        // SAFETY: just created, owned by nobody else.
        fan: unsafe { OwnedFd::from_raw_fd(fd) },
        max_bytes: cfg.max_bytes,
        strict: paths.panic_on.exists(),
        big: Memory::new(&paths.clean_big),
        sealed: Memory::new(&paths.closed_big),
        behind: Slots::new(3),
        broken_off: Mutex::default(),
        small: Memory::new(&paths.clean),
        slots: Slots::new(3),
        large: Mutex::default(),
        accepted: Memory::new(&paths.accepted),
        scanner_uid: util::uid_of_user(&cfg.scanner_user),
        witnesses,
        urls,
        yara,
        known: Mutex::default(),
        busy: Mutex::default(),
        queue: Mutex::default(),
        bell: Condvar::new(),
        waiting: Mutex::default(),
        allowed: Mutex::default(),
        locked: Mutex::default(),
        released: Mutex::default(),
        next: AtomicU64::new(0),
        hold: AtomicBool::new(mode::read(&paths.mode).blocks()),
        scanner_up: AtomicBool::new(false),
        slow_in_a_row: AtomicU64::new(0),
        rest_until: Mutex::new(None),
        loops: AtomicU64::new(0),
        scanned: AtomicU64::new(0),
        blocked: AtomicU64::new(0),
        slow: AtomicU64::new(0),
        decoys: Mutex::default(),
        frozen: Mutex::default(),
        decoys_all: cfg.decoys.len(),
        reports: Mutex::new(tx),
        paths: paths.clone(),
    });
    refresh_urls(&gate, false);
    util::give_back_memory();
    if !paths.mode.exists() {
        mode::write(&paths.mode, Mode::Hold)?;
    }
    // The mode outlives a restart. Nobody should forget for weeks that nothing is
    // stopped, so every boot says it once.
    if !paths.greeted.exists() {
        let _ = std::fs::write(&paths.greeted, "");
        if mode::read(&paths.mode) == Mode::Watch {
            Hub::new(paths.clone()).emit("medium", "spine", mode::WATCHING, "This boot goes on with WATCH, like the last one. Stop malware again: sudo SPINE HOLD", Some(("watch", 60)));
        }
    }
    let status = Arc::new(Mutex::new(Places::default()));

    let (hub, folders) = (Hub::new(paths.clone()), cfg.folders.clone());
    thread::spawn(move || write_reports(&hub, &paths, &folders, rx));
    for i in 0..WORKERS {
        let g = Arc::clone(&gate);
        // One worker is always free for programs that wait.
        thread::spawn(move || g.work(i == 0));
    }
    {
        let g = Arc::clone(&gate);
        let clam = ClamAv { socket: cfg.socket.clone() };
        thread::spawn(move || watch_scanner(&g, &clam));
    }
    {
        let (g, s) = (Arc::clone(&gate), Arc::clone(&status));
        thread::spawn(move || tick(&g, &s));
    }
    {
        let g = Arc::clone(&gate);
        thread::spawn(move || g.read_large());
    }
    if !cfg.decoys.is_empty() {
        let (g, all) = (Arc::clone(&gate), cfg.decoys.clone());
        thread::spawn(move || decoy::watch(&all, &g.paths.decoys, &*g));
    }
    {
        let mut cover = Cover::new(Arc::clone(&gate), &cfg)?;
        thread::spawn(move || loop {
            cover.check_locks(); // first: after a start nothing holds them yet
            cover.check_folders();
            cover.check_mounts();
            *held(&status) = cover.status();
            let mut p = libc::pollfd { fd: cover.ino.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut p, 1, 1000) };
            cover.read_inotify();
        });
    }
    tell_systemd("READY=1");

    let mut buf = [0u64; 1024]; // aligned for fanotify_event_metadata
    let size = mem::size_of::<libc::fanotify_event_metadata>();
    loop {
        gate.loops.fetch_add(1, Relaxed);
        let mut p = libc::pollfd { fd: gate.fan.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut p, 1, 1000) } <= 0 {
            continue;
        }
        // SAFETY: reads at most the size of the buffer.
        let n = unsafe { libc::read(gate.fan.as_raw_fd(), buf.as_mut_ptr().cast(), mem::size_of_val(&buf)) };
        if n < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR | libc::EAGAIN | libc::EACCES | libc::ETXTBSY | libc::EMFILE | libc::ENXIO) => {
                    continue
                }
                _ => return Err(e),
            }
        }
        let mut at = 0;
        while at + size <= n as usize {
            // SAFETY: the kernel writes whole events; bounds checked.
            let m: libc::fanotify_event_metadata =
                unsafe { buf.as_ptr().cast::<u8>().add(at).cast::<libc::fanotify_event_metadata>().read_unaligned() };
            if m.vers != libc::FANOTIFY_METADATA_VERSION {
                return Err(io::Error::other("the kernel speaks another fanotify version"));
            }
            if (m.event_len as usize) < size {
                break;
            }
            gate.event(&m);
            at += m.event_len as usize;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_options() {
        let a: Vec<String> = ["--folder", "/a", "--folder", "/b", "--mounts", "/run/media", "--max-mb", "10"]
            .map(String::from)
            .to_vec();
        let c = parse_args(&a).unwrap();
        assert_eq!((c.folders.len(), c.max_bytes), (2, 10 << 20));
        assert_eq!(c.mounts.as_deref(), Some(Path::new("/run/media")));
        assert!(c.urls.is_none());
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["--folder".to_string()]).is_err());
        assert!(parse_args(&["--nope".to_string(), "x".to_string()]).is_err());
    }

    #[test]
    fn finds_usb_drives_but_not_our_own_disk() {
        let info = "\
22 1 8:2 / / rw - ext4 /dev/sda2 rw
23 22 8:1 / /boot rw - vfat /dev/sda1 rw
40 22 0:44 / /run rw - tmpfs tmpfs rw
90 40 8:17 / /run/media/m-arts/MY\\040USB rw - exfat /dev/sdb1 rw
91 40 8:2 / /run/media/m-arts/again rw - ext4 /dev/sda2 rw
92 22 0:50 / /run/mediastuff rw - tmpfs tmpfs rw
";
        let m = mounts_below(info, Path::new("/run/media"));
        assert_eq!(m.len(), 1);
        assert_eq!(m[Path::new("/run/media/m-arts/MY USB")], "8:17");
    }

    #[test]
    fn panic_guards_what_can_be_seen() {
        let p = Paths::temp("visible");
        let home = p.quarantine.join("me");
        for d in ["Games/x", ".config", "Documents"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::write(home.join("file"), "x").unwrap();
        assert_eq!(visible(&p.quarantine), BTreeSet::from([home.join("Documents"), home.join("Games")]));
    }

    #[test]
    fn a_slow_download_is_not_read_every_minute() {
        assert_eq!([0, 1, 3, 6, 40].map(|n| pause(n).as_secs() / 60), [1, 2, 8, 60, 60]);
    }

    #[test]
    fn a_write_makes_a_new_key() {
        let p = Paths::temp("key");
        fs::write(&p.state, "a").unwrap();
        let k1 = Key::of(&fs::metadata(&p.state).unwrap());
        assert_eq!(k1, Key::of(&fs::metadata(&p.state).unwrap()));
        thread::sleep(Duration::from_millis(15));
        fs::write(&p.state, "b").unwrap(); // same size
        assert_ne!(k1, Key::of(&fs::metadata(&p.state).unwrap()));
    }

    #[test]
    fn knows_who_asks() {
        assert_eq!(uid_of(std::process::id() as i32), unsafe { libc::geteuid() });
        assert_eq!(uid_of(-1), u32::MAX);
        assert_ne!(program_of(std::process::id() as i32), "?");
    }

    #[test]
    fn names_programs_the_way_people_do() {
        let name = |e: &str, c: &str| program_name(Some(e.into()), Some(c.into())).unwrap();
        assert_eq!(name("coreutils", "cat"), "cat");
        assert_eq!(name(".kate-wrapped", ".kate-wrapped"), "kate");
        assert_eq!(name("evil", "cat"), "evil", "a process can call itself anything");
        assert_eq!(name(".kitty-wrapped (deleted)", "x"), "kitty");
        assert_eq!(program_name(None, Some("x".into())).unwrap(), "x");
        assert_eq!(program_name(None, None), None);
    }
}
