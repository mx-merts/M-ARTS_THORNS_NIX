//! The scan itself: a service of its own (vein-scan), so closing the window does not end
//! it. The screen writes `control.json`, the service writes `state.json`.
//!
//! One thread lists the files, small ones are read by as many readers as the hardware
//! settings allow, big ones (above 64 MB) by two that hand their pieces to all of them.
//! What was found clean and has not changed since is not read again: small files for 7
//! days, big ones for 30, the same as SPINE does. SPOT always reads everything.
//!
//! Nothing is moved, changed or deleted. What is surely malware is locked where it lies.

use crate::data::{self, Settings, DISK, HEAT, MEMORY};
use serde_json::{json, Value};
use spine_core::memory::{Memory, Print};
use spine_core::pace::{Slots, Turn};
use spine_core::witness::{path_of, Verdict, Witness};
use spine_core::{allow, fix, gate, grade, paths::Paths, scan, store, util};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const KEEP_SMALL: u32 = 7;
const KEEP_BIG: u32 = 30;
/// The gate of SPINE asks ClamAV as well (MaxThreads = 16): two always stay free for it.
const MOST: usize = 14;
/// Opening and asking cost as much as reading this: for the percentage and the time left.
const EACH: u64 = 256 << 10;
/// So long STOP waits for the files that are being read.
const PATIENCE: Duration = Duration::from_secs(3);
/// No files, or lists of malware that of course look like malware.
const NEVER: [&str; 9] =
    ["/proc", "/sys", "/dev", "/run", "/var/lib/clamav", "/var/lib/urlhaus", "/var/lib/spine", "/var/lib/spine-yara", "/var/lib/fangfrisch"];
const STORE: &str = "/nix/store";

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Clone)]
struct Item {
    folder: u32,
    name: OsString,
    size: u64,
    tries: u8,
    /// A package of the Nix store: its fingerprint.
    package: Option<Box<str>>,
}

#[derive(Default)]
struct Queue {
    /// A path for every file would be too much for a million of them.
    folders: Vec<PathBuf>,
    small: VecDeque<Item>,
    big: VecDeque<Item>,
    listed: bool,
}

impl Queue {
    fn path(&self, i: &Item) -> PathBuf {
        self.folders[i.folder as usize].join(&i.name)
    }

    fn empty(&self) -> bool {
        self.listed && self.small.is_empty() && self.big.is_empty()
    }
}

struct Scan {
    witnesses: Vec<Box<dyn Witness>>,
    slots: Slots,
    /// So many readers may work now.
    limit: AtomicUsize,
    set: Settings,
    spot: bool,
    fast: AtomicBool,
    paused: AtomicBool,
    stop: AtomicBool,
    queue: Mutex<Queue>,
    /// By reader: file, size, since when.
    now: Mutex<BTreeMap<usize, (PathBuf, u64, Instant)>>,
    clean: Memory,
    clean_big: Memory,
    closed: Memory,
    /// What SPINE has found clean; only read.
    others: (Memory, Memory),
    disks: Mutex<HashMap<u64, u64>>,
    found: Mutex<Vec<Value>>,
    /// Held while a file is locked and written down: STOP must not fall in between.
    verdict: Mutex<()>,
    unread: Mutex<Vec<Value>>,
    files: AtomicU64,
    all: AtomicU64,
    known: AtomicU64,
    /// In bytes, with EACH for every file.
    work: AtomicU64,
    work_all: AtomicU64,
    read: AtomicU64,
    /// When the next byte may be read (DISK).
    flow: Mutex<Instant>,
}

fn regular(m: &Metadata) -> bool {
    m.is_file() && m.size() > 0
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

/// In the same order; empty if Nix does not know one of them. Only for the percentage.
fn package_sizes(list: &[&PathBuf]) -> Vec<u64> {
    let out = Command::new("nix-store").args(["--query", "--size"]).args(list).stdin(Stdio::null()).stderr(Stdio::null()).output();
    let all: Vec<u64> = out.map(|o| String::from_utf8_lossy(&o.stdout).lines().filter_map(|l| l.trim().parse().ok()).collect()).unwrap_or_default();
    if all.len() == list.len() { all } else { Vec::new() }
}

/// The hottest place in the processor, in degrees.
fn heat() -> Option<u64> {
    let read = |p: PathBuf| fs::read_to_string(p).ok()?.trim().parse::<u64>().ok();
    let chips = fs::read_dir("/sys/class/hwmon").ok()?.flatten().map(|e| e.path());
    let cpu = |p: &PathBuf| fs::read_to_string(p.join("name")).is_ok_and(|n| matches!(n.trim(), "coretemp" | "k10temp" | "zenpower" | "cpu_thermal"));
    chips.filter(cpu).flat_map(|c| (1..=20).filter_map(move |i| read(c.join(format!("temp{i}_input"))))).max().map(|t| t / 1000)
}

/// Surely malware, and not only an address or a text that is mentioned in it?
fn sure(says: &[(String, String)], risk: &str, kind: &str, program: bool) -> bool {
    let words = says.iter().all(|(who, name)| who == "URLhaus" || grade::of_signature(name).1 == grade::PHISHING);
    risk == "critical" || (fix::sure(says, risk, kind) && (program || !words))
}

/// (what to read, what to leave out)
fn places(target: &str, spot: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let own = |l: &[&str]| l.iter().map(PathBuf::from).collect::<Vec<_>>();
    match target {
        "SPOT" => (vec![spot.into()], vec![]),
        "HOME" => (own(&["/home"]), vec![]),
        "BOOT" => (own(&["/boot"]), vec![]),
        "ROOT" => (own(&["/"]), own(&["/home", "/boot", "/mnt", "/media"])),
        _ => (own(&["/", "/run/media"]), vec![]),
    }
}

impl Scan {
    fn going(&self) -> bool {
        !self.stop.load(Relaxed)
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

    fn is_known(&self, path: &Path, m: &Metadata) -> bool {
        if self.spot || self.set.again {
            return false;
        }
        let Some(p) = self.print(path, m) else { return false };
        match m.size() > scan::PIECE {
            true => self.clean_big.has(&p, KEEP_BIG) || self.others.1.has(&p, KEEP_BIG),
            false => self.clean.has(&p, KEEP_SMALL) || self.others.0.has(&p, KEEP_SMALL),
        }
    }

    fn add(&self, items: Vec<Item>, folder: PathBuf) {
        let mut q = held(&self.queue);
        let n = q.folders.len() as u32;
        q.folders.push(folder);
        for mut i in items {
            i.folder = n;
            self.all.fetch_add(1, Relaxed);
            self.work_all.fetch_add(i.size + EACH, Relaxed);
            if i.size > scan::PIECE && i.package.is_none() { q.big.push_back(i) } else { q.small.push_back(i) }
        }
    }

    fn item(name: OsString, size: u64) -> Item {
        Item { folder: 0, name, size, tries: 0, package: None }
    }

    /// Lists every file below, without following links.
    fn list(&self, top: &Path, skip: &dyn Fn(&Path) -> bool) {
        if skip(top) {
            return;
        }
        let Ok(m) = fs::symlink_metadata(top) else { return };
        if !m.is_dir() {
            if let (true, Some(dir), Some(name)) = (regular(&m), top.parent(), top.file_name()) {
                self.add(vec![Scan::item(name.into(), m.size())], dir.into());
            }
            return;
        }
        let mut todo = vec![top.to_path_buf()];
        while let Some(dir) = todo.pop().filter(|_| self.going()) {
            let mut items = Vec::new();
            for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let Ok(m) = e.metadata() else { continue };
                let path = e.path();
                if m.is_dir() {
                    if !skip(&path) {
                        todo.push(path);
                    }
                } else if regular(&m) && !skip(&path) {
                    if self.is_known(&path, &m) {
                        self.known.fetch_add(1, Relaxed);
                    } else {
                        items.push(Scan::item(e.file_name(), m.size()));
                    }
                }
            }
            if !items.is_empty() {
                self.add(items, dir);
            }
        }
    }

    /// Nix gives no answer at all if it does not know one of them: halves, until the
    /// unknown one is alone.
    fn sums(&self, list: &[&PathBuf]) -> Vec<Option<String>> {
        match store::written_down(list) {
            Ok(s) => s.into_iter().map(Some).collect(),
            Err(_) if list.len() < 2 || !self.going() => vec![None; list.len()],
            Err(_) => {
                let (a, b) = list.split_at(list.len() / 2);
                [self.sums(a), self.sums(b)].concat()
            }
        }
    }

    /// The Nix store is not searched but compared: is every package still what Nix has
    /// written down? What Nix does not know is read like everything else.
    fn list_store(&self, skip: &dyn Fn(&Path) -> bool) {
        let all: Vec<PathBuf> = fs::read_dir(STORE).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| !p.file_name().is_some_and(|n| n.as_encoded_bytes().starts_with(b"."))).collect();
        for part in all.chunks(500) {
            if !self.going() {
                return;
            }
            let list: Vec<&PathBuf> = part.iter().filter(|p| !skip(p)).collect();
            let sums = self.sums(&list);
            let mut items = Vec::new();
            let known: Vec<&PathBuf> = list.iter().zip(&sums).filter(|(_, s)| s.is_some()).map(|(p, _)| *p).collect();
            let mut sizes = package_sizes(&known).into_iter();
            for (p, sum) in list.into_iter().zip(sums) {
                match (sum, p.file_name()) {
                    (Some(sum), Some(name)) => items.push(Item { package: Some(sum.into()), ..Scan::item(name.into(), sizes.next().unwrap_or(0)) }),
                    _ => self.list(p, skip),
                }
            }
            self.add(items, STORE.into());
        }
    }

    fn next(&self, big: bool) -> Option<(PathBuf, Item)> {
        let mut q = held(&self.queue);
        let i = if big { q.big.pop_front() } else { q.small.pop_front() }?;
        Some((q.path(&i), i))
    }

    fn reader(&self, me: usize, big: bool) {
        while self.going() {
            let mine = big || me < self.limit.load(Relaxed);
            let work = mine && !self.paused.load(Relaxed);
            let Some((path, item)) = work.then(|| self.next(big)).flatten() else {
                // A file that got no answer comes back: somebody has to be there then.
                if held(&self.queue).empty() && held(&self.now).is_empty() {
                    return;
                }
                thread::sleep(Duration::from_millis(60));
                continue;
            };
            held(&self.now).insert(me, (path.clone(), item.size, Instant::now()));
            let counted = AtomicU64::new(0);
            let done = match &item.package {
                Some(sum) => self.compare(&path, sum, item.size),
                None => self.look(&path, &item, &counted),
            };
            if done {
                self.files.fetch_add(1, Relaxed);
                self.work.fetch_add((item.size + EACH).saturating_sub(counted.into_inner()), Relaxed);
            } else {
                // Read once more later: until then it does not count.
                self.work.fetch_sub(counted.into_inner(), Relaxed);
                let mut q = held(&self.queue);
                let again = Item { tries: item.tries + 1, ..item };
                if big { q.big.push_back(again) } else { q.small.push_back(again) }
            }
            held(&self.now).remove(&me);
        }
    }

    /// Told about every piece that was read. False = stop.
    fn step(&self, n: u64) -> bool {
        self.read.fetch_add(n, Relaxed);
        let mb = match self.fast.load(Relaxed) {
            true => DISK[self.set.disk].1,
            false => 0,
        };
        if mb > 0 {
            let until = {
                let mut f = held(&self.flow);
                *f = (*f).max(Instant::now()) + Duration::from_secs_f64(n as f64 / (mb << 20) as f64);
                *f
            };
            while self.going() && Instant::now() < until {
                thread::sleep(until.saturating_duration_since(Instant::now()).min(Duration::from_millis(200)));
            }
        }
        while self.going() && self.paused.load(Relaxed) {
            thread::sleep(Duration::from_millis(200));
        }
        self.going()
    }

    fn compare(&self, path: &Path, right: &str, size: u64) -> bool {
        let same = {
            let _slot = self.slots.take(&|| Turn::Rest);
            store::fingerprint(path, &|| self.step(0))
        };
        match same {
            Ok(now) if now == right => drop(self.read.fetch_add(size, Relaxed)),
            Err(e) if e.kind() == ErrorKind::Interrupted || e.kind() == ErrorKind::NotFound => {}
            Err(e) => self.not_read(path, &e.to_string()),
            Ok(_) => {
                self.report(json!({"path": path, "risk": "high", "what": "a package that is not what Nix built", "says": [["Nix", "another fingerprint"]], "sha256": "", "size": 0, "state": "-"}));
                self.list(path, &|_| false);
            }
        }
        true
    }

    fn not_read(&self, path: &Path, why: &str) {
        held(&self.unread).push(json!({"path": path, "why": why}));
    }

    fn report(&self, f: Value) {
        let mut all = held(&self.found);
        all.push(f);
        let rank = |v: &Value| grade::rank(v["risk"].as_str().unwrap_or(""));
        all.sort_by_key(|v| std::cmp::Reverse(rank(v)));
    }

    /// False = no answer, it has to be read again.
    fn look(&self, path: &Path, item: &Item, counted: &AtomicU64) -> bool {
        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
        let open = |more| OpenOptions::new().read(true).custom_flags(flags | more).open(path);
        let file = match open(libc::O_NOATIME).or_else(|_| open(0)) {
            Ok(f) => f,
            Err(e) => {
                if e.kind() != ErrorKind::NotFound {
                    self.not_read(path, &e.to_string());
                }
                return true;
            }
        };
        let Some(m) = file.metadata().ok().filter(regular) else { return true };
        let print = Print::of(&file, &m);
        if !self.spot && !self.set.again && self.closed.has(&print, KEEP_BIG) {
            self.not_read(path, scan::why_closed(&file, m.size()));
            return true;
        }
        let same = || file.metadata().is_ok_and(|now| Print::of(&file, &now) == print);
        let on = |n: u64| {
            self.work.fetch_add(n, Relaxed);
            counted.fetch_add(n, Relaxed);
            self.step(n) && same()
        };
        let verdict = scan::examine(&file, &self.witnesses, &self.slots, &|| Turn::Rest, &on);
        if !self.going() && !matches!(verdict, Verdict::Bad { .. }) {
            return true;
        }
        match verdict {
            Verdict::Clean => {
                if same() {
                    if m.size() > scan::PIECE { &self.clean_big } else { &self.clean }.add(print);
                }
            }
            Verdict::Closed(why) => {
                // Small ones that nobody can look into are everywhere: caches, keys.
                if m.size() >= scan::CLOSED_FROM {
                    self.closed.add(print);
                    self.not_read(path, why.split_once(": ").map_or(why.as_str(), |(_, w)| w));
                }
            }
            Verdict::Bad { says, grade, kind } => self.caught(&file, &m, says, grade, &kind, false),
            Verdict::Odd { says, grade, kind } => self.caught(&file, &m, says, grade, &kind, true),
            Verdict::Unknown(why) => {
                // Written to while it was read, or a scanner that starts anew.
                self.wait_for_scanners();
                if item.tries < 2 && self.going() {
                    return false;
                }
                self.not_read(path, if same() { &why } else { "it changes all the time" });
            }
        }
        true
    }

    fn caught(&self, file: &File, m: &Metadata, says: Vec<(String, String)>, risk: &str, kind: &str, odd: bool) {
        let path = PathBuf::from(path_of(file));
        let sum = allow::sha256(file).unwrap_or_default();
        if allow::read(&Paths::system().allowed).contains(&sum) {
            return; // SPINE ALLOW: a false alarm
        }
        let _whole = held(&self.verdict);
        let (mut state, mut stopped) = ("-", Vec::new());
        if !odd && !sum.is_empty() && sure(&says, risk, kind, scan::is_program(file)) {
            match data::shut(&path, file, &sum, kind) {
                Ok(list) => (state, stopped) = ("LOCKED", list),
                Err(e) => {
                    eprintln!("vein: cannot lock {}: {e}", path.display());
                    state = "NOT LOCKED";
                }
            }
        }
        let stopped: Vec<Value> = stopped.iter().map(|s| json!([s.pid, s.start])).collect();
        self.report(json!({"path": path, "risk": risk, "what": kind, "says": says, "sha256": sum, "size": m.size(), "state": state, "stopped": stopped}));
        if risk == "critical" {
            tell(json!({"what": "critical", "path": path, "kind": kind, "state": state}));
        }
    }

    fn wait_for_scanners(&self) {
        while self.going() && !self.witnesses.iter().all(|w| w.ready()) {
            thread::sleep(Duration::from_secs(1));
        }
    }

    /// How many readers from now on? ACCELERATE uses what the user has allowed, otherwise
    /// a third of the processor.
    fn pace(&self, hot: &mut bool, heat: Option<u64>) {
        let fast = self.fast.load(Relaxed);
        let mut n = if fast { self.set.threads } else { (data::cpus() / 3).max(2) };
        if fast && !held(&self.queue).big.is_empty() {
            // A piece of 64 MB is in memory twice, here and with YARA.
            n = n.min((MEMORY[self.set.memory] << 10) as usize / 160);
        }
        let most = HEAT[self.set.heat];
        *hot = heat.is_some_and(|t| t >= if *hot { most - 5 } else { most });
        let now = self.limit.load(Relaxed);
        n = n.clamp(1, self.slots.most);
        if *hot {
            n = n.min((now * 3 / 4).max(2));
        }
        if n != now {
            self.limit.store(n, Relaxed);
            self.slots.set(n);
        }
    }
}

/// For the desktop of the user (tell.rs).
fn tell(v: Value) {
    if let Err(e) = data::save(&data::run("tell.json"), &v) {
        eprintln!("vein: {e}");
    }
}

/// `vein scan <options of gate.rs>`
pub fn run(args: &[String]) -> i32 {
    util::return_big_buffers();
    let job = data::load(&data::run("job.json"));
    let (target, spot) = (data::text(&job, "target"), PathBuf::from(data::text(&job, "path")));
    let cfg = match gate::parse_args(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vein: {e}");
            return 2;
        }
    };
    let (urls, _, witnesses) = gate::team(&cfg);
    if let Some(Err(e)) = urls.as_ref().map(|u| u.refresh(false)) {
        eprintln!("vein: the list of malware addresses cannot be read: {e}");
    }
    let (set, sp) = (Settings::load(), Paths::system());
    let most = data::cpus().clamp(2, MOST);
    let s = Scan {
        witnesses,
        slots: Slots::new(most),
        limit: AtomicUsize::new(0),
        spot: target == "SPOT",
        set,
        fast: AtomicBool::new(false),
        paused: AtomicBool::new(false),
        stop: AtomicBool::new(false),
        queue: Mutex::default(),
        now: Mutex::default(),
        clean: Memory::new(&data::lib("clean")),
        clean_big: Memory::new(&data::lib("clean-big")),
        closed: Memory::new(&data::lib("closed")),
        others: (Memory::new(&sp.clean), Memory::new(&sp.clean_big)),
        disks: Mutex::default(),
        found: Mutex::default(),
        verdict: Mutex::default(),
        unread: Mutex::default(),
        files: AtomicU64::new(0),
        all: AtomicU64::new(0),
        known: AtomicU64::new(0),
        work: AtomicU64::new(0),
        work_all: AtomicU64::new(0),
        read: AtomicU64::new(0),
        flow: Mutex::new(Instant::now()),
    };
    let (from, began, over, ready) = (util::now(), Instant::now(), AtomicBool::new(false), AtomicBool::new(false));
    let (tops, without) = places(&target, &spot);
    let skip = {
        // Only what somebody named himself (SPOT) is read below these.
        let never = NEVER.iter().map(PathBuf::from).filter(|n| !s.spot || !spot.starts_with(n));
        let mut all: Vec<PathBuf> = never.chain(without).chain(no_disks()).chain(s.set.exclude.clone()).collect();
        if !s.spot {
            all.push(STORE.into());
        }
        // The log and the memory of VEIN itself.
        all.push(data::LIB.into());
        all
    };
    let skip = |p: &Path| skip.iter().any(|s| p == s);
    let state = |phase: &str, speed: u64, left: u64, heat: Option<u64>| {
        let (now, next) = {
            let (n, q) = (held(&s.now), held(&s.queue));
            // Big files come first: their readers have the highest numbers.
            let now: Vec<Value> = n.values().rev().map(|(p, size, t)| json!([p, size, t.elapsed().as_secs()])).collect();
            // The big ones have readers of their own: one of them is next as well.
            let next: Vec<Value> = q.big.iter().take(1).chain(q.small.iter().take(14)).map(|i| json!(q.path(i))).collect();
            (now, next)
        };
        let found = held(&s.found);
        let work = s.work.load(Relaxed).saturating_mul(1000) / s.work_all.load(Relaxed).max(1);
        json!({
            "at": util::now(), "from": from, "target": target, "path": spot, "phase": phase, "part": work.min(1000),
            "files": s.files.load(Relaxed), "all": s.all.load(Relaxed), "known": s.known.load(Relaxed), "read": s.read.load(Relaxed),
            "speed": speed, "left": left, "heat": heat, "hot": HEAT[s.set.heat], "fast": s.fast.load(Relaxed), "threads": s.limit.load(Relaxed),
            "now": now, "next": next, "unread": held(&s.unread).len(), "excluded": s.set.exclude.len(),
            "found": found.iter().take(200).collect::<Vec<_>>(),
        })
    };
    let write = |v: Value| {
        if let Err(e) = data::save(&data::run("state.json"), &v) {
            eprintln!("vein: {e}");
        }
    };
    let finish = || {
        for m in [&s.clean, &s.clean_big, &s.closed] {
            if let Err(e) = m.tidy(KEEP_BIG) {
                eprintln!("vein: {e}");
            }
        }
        let end = if s.going() { "FINISHED" } else { "STOPPED" };
        let mut last = state(end, s.read.load(Relaxed) / began.elapsed().as_secs().max(1), 0, None);
        let log = json!({
            "from": from, "to": util::now(), "took": began.elapsed().as_secs(), "end": end, "target": target, "path": spot, "files": last["files"], "known": last["known"],
            "read": last["read"], "speed": last["speed"], "excluded": s.set.exclude, "found": *held(&s.found), "unread": *held(&s.unread),
        });
        if let Err(e) = data::write_log(&log) {
            eprintln!("vein: cannot write the log: {e}");
        }
        last["took"] = log["took"].clone();
        write(last);
        if end == "FINISHED" {
            let mut n = [0; grade::GRADES.len()];
            held(&s.found).iter().for_each(|f| n[grade::rank(f["risk"].as_str().unwrap_or(""))] += 1);
            tell(json!({"what": "done", "target": target, "found": n}));
        }
    };
    write(state("WAITING FOR CLAMAV", 0, 0, None));
    thread::scope(|t| {
        t.spawn(|| {
            // What the user wants, how hot it is, and how far it got.
            let (mut past, mut hot, mut saved): (VecDeque<(Instant, u64, u64)>, _, _) = (VecDeque::new(), false, Instant::now());
            let mut stopped = None;
            while !over.load(Relaxed) {
                let c = data::load(&data::run("control.json"));
                let flag = |k: &str| c[k].as_bool().unwrap_or(false);
                s.fast.store(flag("fast"), Relaxed);
                s.paused.store(flag("pause"), Relaxed);
                if flag("stop") {
                    s.stop.store(true, Relaxed);
                    // A piece of a big file can take minutes. What is half read does not
                    // count as clean, so nobody has to wait for it.
                    if stopped.get_or_insert_with(Instant::now).elapsed() > PATIENCE {
                        let _all = held(&s.verdict);
                        finish();
                        std::process::exit(0);
                    }
                }
                let heat = heat();
                s.pace(&mut hot, heat);
                past.push_back((Instant::now(), s.read.load(Relaxed), s.work.load(Relaxed)));
                while past.len() > 2 && past[0].0.elapsed() > Duration::from_secs(10) {
                    past.pop_front();
                }
                let (first, last) = (past[0], past[past.len() - 1]);
                let secs = (last.0 - first.0).as_secs_f64().max(0.1);
                let per = |a: u64, b: u64| (b.saturating_sub(a) as f64 / secs) as u64;
                let work = per(first.2, last.2);
                let left = s.work_all.load(Relaxed).saturating_sub(last.2) / work.max(1);
                let listed = held(&s.queue).listed;
                let phase = match () {
                    _ if s.stop.load(Relaxed) => "STOPPING",
                    _ if !ready.load(Relaxed) => "WAITING FOR CLAMAV",
                    _ if s.paused.load(Relaxed) => "PAUSED",
                    _ if !listed => "COUNTING",
                    _ => "SCANNING",
                };
                write(state(phase, per(first.1, last.1), if work > 0 && listed { left.max(1) } else { 0 }, heat));
                if saved.elapsed() > Duration::from_secs(60) {
                    saved = Instant::now();
                    [&s.clean, &s.clean_big, &s.closed].iter().for_each(|m| drop(m.save()));
                }
                thread::sleep(Duration::from_millis(400));
            }
        });
        s.wait_for_scanners();
        ready.store(true, Relaxed);
        thread::scope(|t| {
            t.spawn(|| {
                for top in &tops {
                    s.list(top, &skip);
                }
                if matches!(target.as_str(), "FULL" | "ROOT") && !s.set.exclude.iter().any(|e| Path::new(STORE).starts_with(e)) {
                    s.list_store(&skip);
                }
                held(&s.queue).listed = true;
            });
            (0..most).for_each(|i| drop(t.spawn({
                let s = &s;
                move || s.reader(i, false)
            })));
            (most..most + 2).for_each(|i| drop(t.spawn({
                let s = &s;
                move || s.reader(i, true)
            })));
        });
        over.store(true, Relaxed);
    });
    finish();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_is_certain_is_locked() {
        let say = |who: &str, name: &str| vec![(who.to_string(), name.to_string())];
        assert!(sure(&say("ClamAV", "Win.Trojan.Agent-1"), "high", "trojan", true));
        assert!(sure(&say("ClamAV", "Eicar-Test-Signature"), "low", "harmless test file", false));
        assert!(sure(&say("URLhaus", "x"), "critical", "x", false));
        // An address in a text, a guess, an unwanted program.
        assert!(!sure(&say("URLhaus", "http://x"), "medium", "address of a malware site", false));
        assert!(!sure(&say("ClamAV", "Heuristics.Phishing.Email"), "medium", grade::PHISHING, false));
        assert!(!sure(&say("ClamAV", "PUA.Win.Adware-1"), "low", "unwanted program", true));
    }

    #[test]
    fn every_target_has_its_places() {
        let (full, _) = places("FULL", Path::new(""));
        assert!(full.contains(&"/".into()) && full.contains(&"/run/media".into()));
        assert!(places("ROOT", Path::new("")).1.contains(&"/home".into()));
        assert_eq!(places("SPOT", Path::new("/a")).0, vec![PathBuf::from("/a")]);
    }
}
