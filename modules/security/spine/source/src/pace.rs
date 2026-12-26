//! How hard the reading may push, and who comes first.
//!
//! Slots: so many files or pieces are looked at at the same time. The files of a program
//! that stands still go first, then its big ones, then everything else (`Turn`). On
//! 25 Dec 2026 nobody went first: the pieces of a few huge game files took every slot,
//! 28,256 small files of Firefox had to queue behind them one by one, and after four
//! minutes nothing was open. A day later the big files of all programs were equal: the
//! 1.3 GB of Firefox queued with the 18.6 GB that qBittorrent held open, for ten minutes.
//!
//! Pace: how many slots there are changes all the time.
//!
//!   full    two thirds of the processor. More is not faster (i5-13420H, 12 threads,
//!           measured on 25 Dec 2026: 6 at a time 60 MB/s, 8: 81, 10: 78, 12: 80), and
//!           the rest keeps the desktop smooth.
//!   light   a sixth of it: nobody should notice that something is being read.
//!
//! PANIC begins with full. After two minutes it depends on the user: a key or the
//! mouse, and it is light at once; a minute of quiet, and it climbs up again. If the
//! programs of the user have to wait for the processor, or it gets too hot, it steps
//! down by itself.
//!
//! The keyboard is only asked whether something moves. Which key it was is thrown away
//! unread, together with the rest of the message.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// So long it pushes at the beginning, whatever the user does.
const BEGIN: Duration = Duration::from_secs(120);
/// So long nobody must have touched anything.
const QUIET: Duration = Duration::from_secs(60);
/// One step up (twice as many) after so long, and after it was too much for the
/// processor.
const STEP: Duration = Duration::from_secs(10);
const REST: Duration = Duration::from_secs(20);
/// Out of a hundred: how much of the last seconds some program of the user had to wait
/// for the processor.
const WAITED: u128 = 25;
const WINDOW: Duration = Duration::from_secs(3);
const HOT: i64 = 95_000;
const COOL: i64 = 85_000;

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ---- slots

/// Who asks. The smaller goes first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Debug)]
pub enum Turn {
    /// A file that a program needs to go on: hardly any of them takes a second.
    Program = 0,
    /// A piece of a big file that a program needs. Every one takes seconds, and one
    /// program must not hold up all others with it.
    Piece = 1,
    /// The same for a program that is not the next one to open.
    Later = 2,
    /// Nobody is waiting for it.
    Rest = 3,
}

#[derive(Default)]
struct Used {
    /// By `Turn`: who has a slot, who waits for one, and when it was last needed.
    has: [usize; 4],
    waits: [usize; 4],
    last: [Option<Instant>; 4],
    /// Of those that have one: how many keep it for minutes.
    long: usize,
}

impl Used {
    fn all(&self) -> usize {
        self.has.iter().sum()
    }

    /// Between two files of a program there is a moment without a request. A big piece
    /// must not slip in there: it stays for seconds.
    fn needed(&self, turn: usize) -> bool {
        self.has[turn] + self.waits[turn] > 0 || self.last[turn].is_some_and(|t| t.elapsed() < Duration::from_secs(1))
    }

    /// May this one have a slot now?
    fn free(&self, turn: Turn, limit: usize) -> bool {
        let hurry = (0..turn as usize).any(|t| self.needed(t));
        let share = match turn {
            Turn::Program => limit,
            Turn::Piece => (limit / 2).max(1),
            Turn::Later | Turn::Rest => limit / 4,
        };
        self.all() < limit && (!hurry || self.has[turn as usize..].iter().sum::<usize>() < share)
    }
}

pub struct Slots {
    /// The most there can ever be.
    pub most: usize,
    limit: AtomicUsize,
    used: Mutex<Used>,
    bell: Condvar,
}

pub struct Slot<'a>(&'a Slots, Turn, bool);

impl Slots {
    pub fn new(most: usize) -> Slots {
        Slots { most, limit: AtomicUsize::new(most), used: Mutex::default(), bell: Condvar::new() }
    }

    /// Whoever has a slot keeps it until the piece is done, a few seconds. (Archives that
    /// are read as a whole take minutes: `take_long`.)
    pub fn set(&self, limit: usize) {
        self.limit.store(limit.clamp(1, self.most), Relaxed);
        self.bell.notify_all();
    }

    /// `turn` is asked again and again: the answer can change while it waits.
    pub fn take(&self, turn: &dyn Fn() -> Turn) -> Slot<'_> {
        self.wait_for(turn, false)
    }

    /// For something that takes minutes: never more than half of the slots, or a program
    /// that comes now would find none for as long.
    pub fn take_long(&self, turn: &dyn Fn() -> Turn) -> Slot<'_> {
        self.wait_for(turn, true)
    }

    fn wait_for(&self, turn: &dyn Fn() -> Turn, long: bool) -> Slot<'_> {
        let mut u = held(&self.used);
        loop {
            let (turn, limit) = (turn(), self.limit.load(Relaxed));
            if u.free(turn, limit) && (!long || u.long < (limit / 2).max(1)) {
                u.has[turn as usize] += 1;
                u.long += usize::from(long);
                return Slot(self, turn, long);
            }
            u.waits[turn as usize] += 1;
            u = self.bell.wait_timeout(u, Duration::from_millis(500)).unwrap_or_else(|p| p.into_inner()).0;
            u.waits[turn as usize] -= 1;
        }
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let (mut u, turn) = (held(&self.0.used), self.1 as usize);
        u.has[turn] -= 1;
        u.long -= usize::from(self.2);
        u.last[turn] = Some(Instant::now());
        self.0.bell.notify_all();
    }
}

// ---- pace

/// What there is to know right now.
#[derive(Clone, Copy, Debug, Default)]
struct Sign {
    /// Still at the beginning?
    begin: bool,
    /// `SPINE PANIC BOOST OFF`
    off: bool,
    /// Nobody has touched anything for a while.
    quiet: bool,
    /// Programs of the user wait for the processor.
    crowded: bool,
    hot: bool,
}

/// Should it push, and why (not)?
fn decide(s: Sign) -> (bool, &'static str) {
    match s {
        Sign { off: true, .. } => (false, "switched off"),
        Sign { hot: true, .. } => (false, "the processor is too hot"),
        Sign { crowded: true, .. } => (false, "your programs need the processor"),
        Sign { begin: true, .. } => (true, "the first two minutes"),
        Sign { quiet: true, .. } => (true, "nobody is using the computer"),
        _ => (false, "you are using the computer"),
    }
}

struct Now {
    limit: usize,
    why: &'static str,
    push: bool,
    /// The next step up is not before that.
    up: Instant,
    hot: bool,
    /// How long programs had waited, and when that was looked up; and what came of it.
    waited: Option<(Instant, u64)>,
    crowded: bool,
}

pub struct Pace {
    full: usize,
    light: usize,
    /// PANIC pushes from the first second on; the weekly reading does not.
    pushes: bool,
    since: Instant,
    /// In seconds after `since`; 0 = never.
    touched: AtomicU64,
    off: PathBuf,
    now: Mutex<Now>,
}

impl Pace {
    /// `threads`: what ClamAV can do at the same time. Two of them stay free for the
    /// gate: whoever touches a file is waiting. `most`: never more than that.
    pub fn new(threads: usize, most: usize, pushes: bool, off: PathBuf) -> Pace {
        let cpus = thread::available_parallelism().map_or(2, |n| n.get());
        let (full, light) = levels(cpus, threads.saturating_sub(2).min(most));
        let now = Now { limit: if pushes { full } else { light }, why: "it begins", push: pushes, up: Instant::now(), hot: false, waited: None, crowded: false };
        Pace { full, light, pushes, since: Instant::now(), touched: AtomicU64::new(0), off, now: Mutex::new(now) }
    }

    pub fn full(&self) -> usize {
        self.full
    }

    /// (slots, does it push, why)
    pub fn told(&self) -> (usize, bool, &'static str) {
        let n = held(&self.now);
        (n.limit, n.push, n.why)
    }

    /// About once a second: how many slots from now on?
    pub fn tick(&self) -> usize {
        let mut n = held(&self.now);
        n.hot = heat().is_some_and(|t| t >= if n.hot { COOL } else { HOT });
        // Not the average the kernel offers: it still knows the game that PANIC has just
        // stopped, and the first seconds would be lost.
        match (n.waited, waiting()) {
            (Some((at, _)), _) if at.elapsed() < WINDOW => {}
            (Some((at, was)), Some(now)) => {
                n.crowded = u128::from(now.saturating_sub(was)) * 100 >= WAITED * at.elapsed().as_micros();
                n.waited = Some((Instant::now(), now));
            }
            (_, now) => n.waited = now.map(|w| (Instant::now(), w)),
        }
        let quiet = self.since.elapsed().as_secs().saturating_sub(self.touched.load(Relaxed));
        let sign = Sign {
            begin: self.pushes && self.since.elapsed() < BEGIN,
            off: self.off.exists(),
            quiet: quiet >= QUIET.as_secs(),
            crowded: n.crowded,
            hot: n.hot,
        };
        let (push, why) = decide(sign);
        let limit = match push {
            false => self.light,
            true if n.limit < self.full && Instant::now() >= n.up => (n.limit * 2).min(self.full),
            true => n.limit,
        };
        if sign.hot || sign.crowded {
            n.up = Instant::now() + REST;
        } else if limit != n.limit {
            n.up = Instant::now() + STEP;
        }
        (n.limit, n.push, n.why) = (limit, push, why);
        limit
    }

    /// Waits for keys and the mouse until `stop`.
    pub fn watch_hands(&self, stop: &AtomicBool) {
        let mut all: HashMap<PathBuf, (Kind, File)> = HashMap::new();
        let mut looked: Option<Instant> = None;
        while !stop.load(Relaxed) {
            // After a sleep or a restart of the USB port they have other names.
            if looked.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
                looked = Some(Instant::now());
                let there = devices(&fs::read_to_string("/proc/bus/input/devices").unwrap_or_default());
                all.retain(|p, (k, _)| there.get(p) == Some(k));
                for (p, k) in there.into_iter().filter(|(p, _)| !all.contains_key(p)).collect::<Vec<_>>() {
                    if let Ok(f) = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&p) {
                        all.insert(p, (k, f));
                    }
                }
            }
            let (names, mut fds): (Vec<PathBuf>, Vec<libc::pollfd>) =
                all.iter().map(|(p, (_, f))| (p.clone(), libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 })).unzip();
            // SAFETY: a valid list with its length.
            let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 1000) };
            if n <= 0 {
                continue;
            }
            for (name, _) in names.iter().zip(&fds).filter(|(_, fd)| fd.revents != 0) {
                let Some((kind, f)) = all.get_mut(name) else { continue };
                match moved(*kind, f) {
                    Some(true) => self.touched.store(self.since.elapsed().as_secs().max(1), Relaxed),
                    Some(false) => {}
                    None => drop(all.remove(name)),
                }
            }
            // Moving the mouse sends a thousand messages a second; one is enough.
            thread::sleep(Duration::from_millis(500));
        }
    }
}

/// (full, light) for a processor with so many threads.
fn levels(cpus: usize, most: usize) -> (usize, usize) {
    let full = (cpus * 2 / 3).clamp(1, most.max(1));
    (full, (cpus / 6).clamp(1, full))
}

/// For how many microseconds has some program of the user been ready and had to wait?
/// Programs that PANIC holds do not count: they are not ready.
fn waiting() -> Option<u64> {
    total(&fs::read_to_string("/sys/fs/cgroup/user.slice/cpu.pressure").ok()?)
}

/// "some avg10=1.53 avg60=0.87 avg300=0.73 total=69542112"
fn total(text: &str) -> Option<u64> {
    text.lines().find(|l| l.starts_with("some "))?.rsplit_once("total=")?.1.trim().parse().ok()
}

/// The hottest place in the processor, in thousandths of a degree.
fn heat() -> Option<i64> {
    let number = |p: &Path| fs::read_to_string(p).ok()?.trim().parse::<i64>().ok();
    let chips = fs::read_dir("/sys/class/hwmon").ok()?.flatten().map(|e| e.path());
    let cpu = |p: &PathBuf| fs::read_to_string(p.join("name")).is_ok_and(|n| matches!(n.trim(), "coretemp" | "k10temp" | "zenpower" | "cpu_thermal"));
    chips.filter(cpu).flat_map(|c| (1..=20).filter_map(move |i| number(&c.join(format!("temp{i}_input"))))).max()
}

// ---- hands

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Keys,
    /// Mice and touchpads.
    Pointer,
    /// Its sticks never stand quite still, so only its buttons count.
    Gamepad,
}

/// From /proc/bus/input/devices: "H: Handlers=sysrq kbd event3 leds". Lids, sound jacks
/// and sensors have none of these words.
fn devices(text: &str) -> HashMap<PathBuf, Kind> {
    let one = |l: &str| {
        let words: Vec<&str> = l.strip_prefix("H: Handlers=")?.split_whitespace().collect();
        let has = |what: &str| words.iter().any(|w| w.strip_prefix(what).is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())));
        let kind = match () {
            _ if has("mouse") => Kind::Pointer,
            _ if has("js") => Kind::Gamepad,
            _ if has("kbd") => Kind::Keys,
            _ => return None,
        };
        let event = words.iter().find(|w| w.starts_with("event"))?;
        Some((Path::new("/dev/input").join(event), kind))
    };
    text.lines().filter_map(one).collect()
}

/// Has somebody touched it since the last time? None = it is gone.
fn moved(kind: Kind, f: &mut impl Read) -> Option<bool> {
    const ONE: usize = size_of::<libc::input_event>();
    let (mut data, mut hit) = ([0u8; ONE * 64], false);
    loop {
        match f.read(&mut data) {
            Ok(0) => return None,
            // Behind the time stands the kind of message; the rest is not looked at.
            Ok(n) => hit |= data[..n].chunks_exact(ONE).any(|e| touch(kind, u16::from_ne_bytes([e[ONE - 8], e[ONE - 7]]))),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Some(hit),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

/// 1 = a key or button, 2 = moved, 3 = a place on a touchpad.
fn touch(kind: Kind, message: u16) -> bool {
    match message {
        1 => true,
        2 | 3 => kind == Kind::Pointer,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_goes_first() {
        let s = Slots::new(8);
        // Nobody is in a hurry: everything for the rest.
        let all: Vec<Slot> = (0..8).map(|_| s.take(&|| Turn::Rest)).collect();
        thread::scope(|t| {
            let program = t.spawn(|| drop(s.take(&|| Turn::Program)));
            thread::sleep(Duration::from_millis(100));
            drop(all);
            program.join().unwrap();
        });
        // A moment later the rest gets a quarter, no more.
        let (_a, _b) = (s.take(&|| Turn::Rest), s.take(&|| Turn::Rest));
        let begin = Instant::now();
        let _c = s.take(&|| Turn::Rest);
        assert!(begin.elapsed() > Duration::from_millis(400), "{:?}", begin.elapsed());
    }

    #[test]
    fn everybody_gets_a_share() {
        let mut u = Used::default();
        let many = |u: &Used, turn: Turn, limit| {
            let mut u = Used { has: u.has, waits: u.waits, last: u.last, long: 0 };
            let begin = u.has[turn as usize];
            while u.free(turn, limit) {
                u.has[turn as usize] += 1;
            }
            u.has[turn as usize] - begin
        };
        assert_eq!([Turn::Program, Turn::Piece, Turn::Later, Turn::Rest].map(|t| many(&u, t, 8)), [8, 8, 8, 8]);
        u.waits[1] = 3; // Firefox has big files left, and a game as well
        assert_eq!([Turn::Program, Turn::Piece, Turn::Later].map(|t| many(&u, t, 8)), [8, 8, 2]);
        u.waits[0] = 3; // and small ones
        assert_eq!([Turn::Piece, Turn::Later, Turn::Rest].map(|t| many(&u, t, 8)), [4, 2, 2]);
        assert_eq!([Turn::Program, Turn::Piece, Turn::Rest].map(|t| many(&u, t, 2)), [2, 1, 0]);
        assert_eq!(many(&u, Turn::Piece, 1), 1, "never for ever");
        // Pieces and the rest together do not take more than the share of the pieces.
        u.has = [0, 0, 0, 2];
        assert_eq!(many(&u, Turn::Piece, 8), 2);
    }

    #[test]
    fn archives_leave_half_of_it_free() {
        let s = Slots::new(4);
        let two = [s.take_long(&|| Turn::Rest), s.take_long(&|| Turn::Rest)];
        thread::scope(|t| {
            let third = t.spawn(|| drop(s.take_long(&|| Turn::Rest)));
            thread::sleep(Duration::from_millis(100));
            let _program = [s.take(&|| Turn::Program), s.take(&|| Turn::Program)];
            assert!(!third.is_finished());
            drop(two);
        });
        assert_eq!(held(&s.used).long, 0);
    }

    #[test]
    fn who_waits_can_become_urgent() {
        let s = Slots::new(4);
        s.set(2);
        let _program = s.take(&|| Turn::Program);
        let wanted = AtomicBool::new(false);
        let begin = Instant::now();
        thread::scope(|t| {
            t.spawn(|| drop(s.take(&|| if wanted.load(Relaxed) { Turn::Program } else { Turn::Rest })));
            thread::sleep(Duration::from_millis(300));
            assert_eq!(held(&s.used).all(), 1, "light: nothing for the rest while a program waits");
            wanted.store(true, Relaxed);
        });
        assert!(begin.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn fits_every_processor() {
        assert_eq!(levels(12, 14), (8, 2));
        assert_eq!(levels(4, 14), (2, 1));
        assert_eq!(levels(1, 14), (1, 1));
        assert_eq!(levels(32, 14), (14, 5));
        assert_eq!(levels(12, 5), (5, 2));
        assert_eq!(levels(12, 0), (1, 1));
    }

    #[test]
    fn pushes_only_when_nobody_minds() {
        let s = Sign::default();
        assert_eq!(decide(s), (false, "you are using the computer"));
        assert!(decide(Sign { quiet: true, ..s }).0 && decide(Sign { begin: true, ..s }).0);
        for no in [Sign { off: true, ..s }, Sign { hot: true, ..s }, Sign { crowded: true, ..s }] {
            assert!(!decide(Sign { begin: true, quiet: true, ..no }).0, "{no:?}");
        }
        assert_eq!(total("some avg10=31.53 avg60=0.87 avg300=0.73 total=69542112\nfull avg10=0.00 total=1"), Some(69_542_112));
        assert_eq!(total(""), None);
    }

    #[test]
    fn goes_down_at_once_and_up_in_steps() {
        let dir = crate::paths::Paths::temp("pace");
        let mut p = Pace::new(16, 14, true, dir.mode.clone());
        (p.full, p.light) = (8, 2);
        held(&p.now).limit = 8;
        assert_eq!(p.tick(), 8);
        fs::write(&dir.mode, "").unwrap();
        assert_eq!((p.tick(), p.told()), (2, (2, false, "switched off")));
        fs::remove_file(&dir.mode).unwrap();
        assert_eq!(p.tick(), 2, "not at once");
        for want in [4, 8, 8] {
            held(&p.now).up = Instant::now();
            assert_eq!(p.tick(), want);
        }
    }

    #[test]
    fn knows_hands_from_other_things() {
        let text = "N: Name=\"Lid Switch\"\nH: Handlers=event0 \n\nN: Name=\"AT keyboard\"\nH: Handlers=sysrq kbd event3 leds \n\n\
                    H: Handlers=mouse1 event7 \n\nH: Handlers=sysrq kbd mouse0 event8 leds\n\nH: Handlers=event9 js0 \n\nH: Handlers=rfkill kbd event10\n";
        let d = devices(text);
        let at = |n: u32| d.get(&PathBuf::from(format!("/dev/input/event{n}"))).copied();
        assert_eq!([at(0), at(3), at(7), at(8), at(9)], [None, Some(Kind::Keys), Some(Kind::Pointer), Some(Kind::Pointer), Some(Kind::Gamepad)]);
        let message = |kind: u16| {
            let mut e = vec![0u8; size_of::<libc::input_event>()];
            let at = e.len() - 8;
            e[at..at + 2].copy_from_slice(&kind.to_ne_bytes());
            e
        };
        /// Like a device: nothing more to read is an error, not the end.
        struct Device(Vec<u8>);
        impl Read for Device {
            fn read(&mut self, to: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Err(std::io::ErrorKind::WouldBlock.into());
                }
                let n = self.0.len().min(to.len());
                to[..n].copy_from_slice(&self.0[..n]);
                self.0.drain(..n);
                Ok(n)
            }
        }
        let said = |k, m| moved(k, &mut Device([message(0), message(m)].concat()));
        assert_eq!([said(Kind::Keys, 1), said(Kind::Keys, 4), said(Kind::Pointer, 2), said(Kind::Pointer, 3)], [Some(true), Some(false), Some(true), Some(true)]);
        assert_eq!([said(Kind::Gamepad, 3), said(Kind::Gamepad, 1)], [Some(false), Some(true)]);
        assert_eq!(moved(Kind::Keys, &mut std::io::empty()), None);
    }
}
