//! Freezing: in FIX, the program that rewrites a decoy is stopped (SIGSTOP), with
//! the script it belongs to and everything it started. It is not ended: its
//! memory stays, and THAW lets it go on as if nothing had happened.
//!
//! The program itself is stopped first, before anything else is looked up: every
//! millisecond is another file. Then its family, until nobody new turns up; a
//! stopped program cannot start another one.
//!
//! Never frozen: what belongs to root or another user, the desktop, terminals,
//! and the shell somebody types into. They are the border of the family as well.
//!
//! Known limits: a program that has already ended cannot be stopped, and neither
//! can a part of it that has left the family (a new session of its own whose
//! parent is gone).

use crate::gate::program_of;
use crate::paths::Paths;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

/// Only root can write here (the Nix store: see `of_the_system`).
const SYSTEM: [&str; 3] = ["/nix/store/", "/run/wrappers/", "/usr/"];
/// Without these the user could not see or answer the alarm.
pub const KEEP: [&str; 21] = [
    "systemd", "plasmashell", "kwin_wayland", "kwin_x11", "ksmserver", "startplasma-wayland", "kded6", "krunner",
    "Hyprland", "quickshell", "kitty", "konsole", "foot", "alacritty", "ghostty", "tmux", "zellij", "pipewire",
    "pipewire-pulse", "wireplumber", "dbus-broker",
];
/// Programs that run scripts.
const INTERPRETERS: [&str; 10] = ["sh", "bash", "dash", "zsh", "fish", "nu", "python", "perl", "node", "ruby"];
const FAMILY_MAX: usize = 500;

/// "python3.13" -> python
pub fn is_interpreter(name: &str) -> bool {
    INTERPRETERS.contains(&name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
}

/// One stopped process. A number alone could be another program later, so the
/// time it was started belongs to it.
#[derive(Clone, Debug, Eq)]
pub struct Stopped {
    pub pid: i32,
    pub start: u64,
    pub name: String,
}

/// The name does not count: the same process can turn into another program (exec).
impl PartialEq for Stopped {
    fn eq(&self, other: &Stopped) -> bool {
        (self.pid, self.start) == (other.pid, other.start)
    }
}

#[derive(Debug)]
pub enum Outcome {
    /// The program first, then its family.
    Frozen(Vec<Stopped>),
    /// Is stopped already, by an alarm a moment ago.
    Already,
    Not(&'static str),
}

#[derive(Clone, Default)]
pub struct Proc {
    pub pid: i32,
    pub parent: i32,
    pub start: u64,
    pub state: char,
    pub uids: Vec<u32>,
    /// Its piece of work (process group), its session, the terminal of that, and the
    /// piece of work that has the terminal now.
    pub group: i32,
    pub session: i32,
    pub tty: i32,
    pub fore: i32,
    /// Where its stack began: a copy that never became another program has the same.
    pub stack: u64,
}

/// A file of /proc. The name a process gives itself can hold any bytes, and one
/// that is no text must not make it invisible.
pub fn proc_file(pid: i32, name: &str) -> Option<String> {
    fs::read(format!("/proc/{pid}/{name}")).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

impl Proc {
    pub fn read(pid: i32) -> Option<Proc> {
        let stat = proc_file(pid, "stat")?;
        // The name is in brackets and can hold anything, also ")".
        let rest: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
        let status = proc_file(pid, "status")?;
        let uids = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
        Some(Proc {
            pid,
            state: rest.first()?.chars().next()?,
            parent: rest.get(1)?.parse().ok()?,
            start: rest.get(19)?.parse().ok()?,
            uids: uids.split_whitespace().filter_map(|u| u.parse().ok()).collect(),
            group: rest.get(2)?.parse().ok()?,
            session: rest.get(3)?.parse().ok()?,
            tty: rest.get(4)?.parse().ok()?,
            fore: rest.get(5)?.parse().ok()?,
            stack: rest.get(25)?.parse().unwrap_or(0),
        })
    }

    pub fn exe(&self) -> Option<PathBuf> {
        fs::read_link(format!("/proc/{}/exe", self.pid)).ok()
    }

    fn stopped(&self) -> Stopped {
        Stopped { pid: self.pid, start: self.start, name: program_of(self.pid) }
    }

    /// Ended, only its number is still there.
    pub fn dead(&self) -> bool {
        matches!(self.state, 'Z' | 'X')
    }

    fn is(&self, s: &Stopped) -> bool {
        (self.pid, self.start) == (s.pid, s.start)
    }

    pub fn args(&self) -> Vec<String> {
        let line = proc_file(self.pid, "cmdline").unwrap_or_default();
        line.split('\0').skip(1).map(str::to_string).collect()
    }

    /// Runs a script that THORNS itself brings along, like the launcher of the
    /// Hyprland desktop: everything started from there hangs on it.
    fn launcher(&self) -> bool {
        let args = self.args();
        let Some(own) = args.iter().find(|a| !a.starts_with('-')).and_then(|a| package(Path::new(a))) else { return false };
        ["/run/current-system/sw/bin", "/run/booted-system/sw/bin"].iter().any(|bin| offers(Path::new(bin), &own))
    }

    /// Runs a script? None = no interpreter; Some(false) = somebody types into it.
    pub fn script(&self) -> Option<bool> {
        if !is_interpreter(&program_of(self.pid)) {
            return None;
        }
        let args = self.args();
        let given = args.iter().any(|a| !a.is_empty() && (!a.starts_with('-') || (!a.starts_with("--") && a.contains(['c', 'e', 'm']))));
        let input = fs::read_link(format!("/proc/{}/fd/0", self.pid)).unwrap_or_default();
        let typed = input.starts_with("/dev/pts") || input.starts_with("/dev/tty");
        Some(given || !typed)
    }
}

/// "/nix/store/<hash>-kitty-0.51/bin/kitty" -> "/nix/store/<hash>-kitty-0.51"
pub fn package(p: &Path) -> Option<PathBuf> {
    p.starts_with("/nix/store").then(|| p.components().take(4).collect())
}

/// Does a folder of links like /run/current-system/sw/bin lead into this package?
fn offers(bin: &Path, own: &Path) -> bool {
    let links = fs::read_dir(bin).into_iter().flatten().flatten();
    links.filter_map(|l| fs::read_link(l.path()).ok()).any(|to| to.starts_with(own))
}

/// Is this program part of this or an earlier generation of THORNS? Being in the
/// Nix store is not enough: every user can add a file of any name to it.
fn of_the_system(exe: &Path, name: &str) -> bool {
    let Some(own) = package(exe) else {
        return SYSTEM.iter().any(|s| exe.starts_with(s));
    };
    let old = fs::read_dir("/nix/var/nix/profiles").into_iter().flatten().flatten().map(|e| e.path());
    let old = old.filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("system-")));
    ["/run/current-system", "/run/booted-system"].iter().map(PathBuf::from).chain(old).any(|system| {
        let known = if name == "systemd" { system.join("systemd") } else { system.join("sw/bin").join(name) };
        fs::canonicalize(known).ok().and_then(|p| package(&p)) == Some(own.clone())
    })
}

/// Why this process must not be frozen, if so.
fn spare(p: &Proc, owner: u32) -> Option<&'static str> {
    if p.pid <= 1 || p.pid == std::process::id() as i32 {
        return Some("it is part of the system");
    }
    if p.uids.is_empty() || p.uids.iter().any(|u| *u != owner) {
        return Some("it belongs to root or another user");
    }
    let name = program_of(p.pid);
    let typed = p.script() == Some(false);
    if !(typed || KEEP.contains(&name.as_str())) || !p.exe().is_some_and(|e| of_the_system(&e, &name)) {
        return None;
    }
    Some(if typed { "it is the shell you type into" } else { "it is part of your desktop or your terminal" })
}

/// Is `parent` the same piece of work as `child`, or did it only start it?
fn same_work(parent: &Proc, child: &Proc) -> bool {
    let Some(exe) = parent.exe() else { return false };
    child.exe().is_some_and(|c| c == exe) || parent.script() == Some(true) || !SYSTEM.iter().any(|s| exe.starts_with(s))
}

/// A stable hold on a process: a signal never reaches another one that got the
/// same number meanwhile.
pub fn hold(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: plain system call; the result is checked.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

pub fn signal(p: &OwnedFd, sig: i32) -> io::Result<()> {
    let none = std::ptr::null::<libc::siginfo_t>();
    // SAFETY: valid descriptor; no siginfo means "like kill()".
    match unsafe { libc::syscall(libc::SYS_pidfd_send_signal, p.as_raw_fd(), sig, none, 0) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Has it been told to stop, and has not noticed yet?
pub fn will_stop(pid: i32) -> bool {
    stop_waits(&proc_file(pid, "status").unwrap_or_default())
}

/// "ShdPnd:\t0000000000040000": signal 19 waits for the whole process.
fn stop_waits(status: &str) -> bool {
    let waits = |l: &str| l.strip_prefix("ShdPnd:").or_else(|| l.strip_prefix("SigPnd:")).and_then(|v| u64::from_str_radix(v.trim(), 16).ok());
    status.lines().filter_map(waits).any(|v| v & (1 << (libc::SIGSTOP - 1)) != 0)
}

pub fn everybody() -> Vec<Proc> {
    let list = fs::read_dir("/proc").into_iter().flatten().flatten();
    list.filter_map(|e| Proc::read(e.file_name().to_str()?.parse().ok()?)).collect()
}

/// Stops the program `pid` and its family. `owner`: whose files they are.
/// `stopped`: what is frozen now; `trusted`: what the user let go on before.
pub fn freeze(pid: i32, owner: u32, stopped: &[Stopped], trusted: &[Stopped]) -> Outcome {
    const ENDED: Outcome = Outcome::Not("it has already ended");
    let Ok(fd) = hold(pid) else { return ENDED };
    let Some(first) = Proc::read(pid) else { return ENDED };
    if stopped.iter().any(|s| first.is(s)) {
        return Outcome::Already;
    }
    if let Some(why) = spare(&first, owner) {
        return Outcome::Not(why);
    }
    // Just ended, but its parent has not noticed yet: the parent is what matters.
    if !first.dead() && signal(&fd, libc::SIGSTOP).is_err() {
        return ENDED;
    }
    let mut family = vec![first];
    let stop = |p: &Proc| {
        // Looked up again after the hold: still the same one?
        let same = |fd: &OwnedFd| Proc::read(p.pid).is_some_and(|n| n.start == p.start) && signal(fd, libc::SIGSTOP).is_ok();
        hold(p.pid).is_ok_and(|fd| same(&fd))
    };

    // Up: the script or program it belongs to.
    while family.len() < FAMILY_MAX {
        let child = &family[family.len() - 1];
        let Some(parent) = Proc::read(child.parent) else { break };
        if spare(&parent, owner).is_some() || !same_work(&parent, child) || parent.launcher() || !stop(&parent) {
            break;
        }
        family.push(parent);
    }
    // Down: everything they started, until a look finds nobody new.
    let mut spared = BTreeSet::new();
    loop {
        let before = family.len();
        for p in everybody() {
            let theirs = family.iter().any(|f| f.pid == p.parent);
            if !theirs || p.dead() || family.iter().any(|f| f.pid == p.pid) || spared.contains(&p.pid) || family.len() >= FAMILY_MAX {
                continue;
            }
            if spare(&p, owner).is_some() {
                spared.insert(p.pid);
            } else if stop(&p) {
                family.push(p);
            }
        }
        if family.len() == before {
            break;
        }
    }
    let list: Vec<Stopped> = family.iter().filter(|p| !p.dead()).map(Proc::stopped).collect();
    if list.is_empty() {
        return ENDED;
    }
    if list.iter().any(|s| trusted.contains(s)) {
        wake(&list, libc::SIGCONT);
        return Outcome::Not("you let it go on before (THAW)");
    }
    Outcome::Frozen(list)
}

/// Sends a signal to those that are still the same processes. Gives their number.
pub fn wake(list: &[Stopped], sig: i32) -> usize {
    // The family first, the program itself last: it finds everything as it was.
    let still = |s: &&Stopped| {
        hold(s.pid).is_ok_and(|fd| Proc::read(s.pid).is_some_and(|p| p.is(s) && !p.dead()) && signal(&fd, sig).is_ok())
    };
    list.iter().rev().filter(still).count()
}

/// Is one of them still stopped?
pub fn still_frozen(list: &[Stopped]) -> bool {
    list.iter().any(|s| Proc::read(s.pid).is_some_and(|p| p.is(s) && p.state == 'T'))
}

/// What was frozen because of entry #id. Lives in /run: after a restart there is
/// nothing left to thaw.
#[derive(Debug)]
pub struct Record {
    pub id: u64,
    pub thawed: bool,
    pub list: Vec<Stopped>,
}

impl Record {
    pub fn write(&self, paths: &Paths) -> io::Result<()> {
        fs::create_dir_all(&paths.frozen)?;
        let list: Vec<Value> = self.list.iter().map(|s| json!([s.pid, s.start, s.name])).collect();
        let tmp = paths.frozen.join("tmp");
        fs::write(&tmp, json!({"id": self.id, "thawed": self.thawed, "list": list}).to_string())?;
        fs::rename(tmp, paths.frozen.join(format!("{}.json", self.id)))
    }

    fn from_json(v: &Value) -> Option<Record> {
        let one = |s: &Value| {
            let pid = i32::try_from(s.get(0)?.as_i64()?).ok()?;
            Some(Stopped { pid, start: s.get(1)?.as_u64()?, name: s.get(2)?.as_str()?.into() })
        };
        let list = v.get("list")?.as_array()?.iter().map(one).collect::<Option<Vec<_>>>()?;
        Some(Record { id: v.get("id")?.as_u64()?, thawed: v.get("thawed")?.as_bool()?, list })
    }

    pub fn read(paths: &Paths, id: u64) -> Option<Record> {
        let b = fs::read(paths.frozen.join(format!("{id}.json"))).ok()?;
        Record::from_json(&serde_json::from_slice(&b).ok()?)
    }

    pub fn all(paths: &Paths) -> Vec<Record> {
        let list = fs::read_dir(&paths.frozen).into_iter().flatten().flatten();
        list.filter_map(|f| Record::read(paths, f.path().file_stem()?.to_str()?.parse().ok()?)).collect()
    }
}

/// "sh (process 12), openssl (process 14)"
pub fn names(list: &[Stopped]) -> String {
    let shown: Vec<String> = list.iter().take(6).map(|s| format!("{} (process {})", s.name, s.pid)).collect();
    let more = list.len().saturating_sub(shown.len());
    shown.join(", ") + &if more > 0 { format!(" and {more} more") } else { String::new() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::Duration;

    fn me() -> u32 {
        // SAFETY: geteuid never fails.
        unsafe { libc::geteuid() }
    }

    /// A script that starts others; prints their numbers.
    fn script(text: &str, lines: usize) -> (Child, Vec<i32>) {
        let mut c = Command::new("sh").args(["-c", text]).stdin(Stdio::null()).stdout(Stdio::piped()).spawn().unwrap();
        let out = BufReader::new(c.stdout.take().unwrap());
        let pids = out.lines().take(lines).map(|l| l.unwrap().trim().parse().unwrap()).collect();
        (c, pids)
    }

    /// SIGSTOP needs a moment to reach every thread.
    fn wait_until_frozen(list: &[Stopped]) {
        for _ in 0..50 {
            let running = |s: &Stopped| Proc::read(s.pid).is_some_and(|p| p.is(s) && !p.dead() && p.state != 'T');
            if !list.iter().any(running) {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn state(pid: i32) -> char {
        Proc::read(pid).map_or('-', |p| p.state)
    }

    #[test]
    fn sees_a_stop_that_has_not_arrived() {
        assert!(stop_waits("SigPnd:\t0000000000000000\nShdPnd:\t0000000000040000\nSigBlk:\t0"));
        assert!(!stop_waits("SigPnd:\t0000000000000000\nShdPnd:\t0000000000020000\nSigBlk:\t0000000000040000"));
        assert!(!stop_waits(""));
    }

    #[test]
    fn freezes_the_family_and_nobody_else() {
        // The tool that touched the file is a grandchild; its brother hides in a
        // shell of its own.
        let (mut top, pids) = script("sh -c 'sleep 60 & echo $!; wait' & sleep 60 & echo $!; wait", 2);
        let (mut stranger, other) = script("sleep 60 & echo $!; wait", 1);
        let Outcome::Frozen(list) = freeze(pids[0], me(), &[], &[]) else { panic!("not frozen") };
        wait_until_frozen(&list);
        assert_eq!(list[0].pid, pids[0], "the program itself comes first");
        assert_eq!(list.len(), 4, "{list:?}");
        assert!(list.iter().all(|s| state(s.pid) == 'T'), "{list:?}");
        assert!(list.iter().any(|s| s.pid == top.id() as i32));
        assert!(state(other[0]) != 'T' && state(stranger.id() as i32) != 'T');
        assert!(still_frozen(&list));
        assert!(matches!(freeze(pids[1], me(), &list, &[]), Outcome::Already));

        assert_eq!(wake(&list, libc::SIGCONT), 4);
        thread::sleep(Duration::from_millis(50));
        assert!(!still_frozen(&list) && !matches!(state(pids[0]), 'T' | '-'));
        // Let go on by the user: not frozen a second time, not even in part.
        assert!(matches!(freeze(pids[1], me(), &[], &list[..1]), Outcome::Not(w) if w.contains("THAW")));
        thread::sleep(Duration::from_millis(50));
        assert!(!still_frozen(&list));
        let renamed = Stopped { name: "other".into(), ..list[0].clone() };
        assert!(renamed == list[0] && renamed != list[1]);

        // A shell whose last child has just died can end by itself before its turn.
        assert!((3..=4).contains(&wake(&list, libc::SIGKILL)));
        let _ = (top.wait(), stranger.kill(), stranger.wait());
        // SAFETY: started right here.
        unsafe { libc::kill(other[0], libc::SIGKILL) };
        // The numbers belong to nobody now.
        thread::sleep(Duration::from_millis(50));
        assert_eq!(wake(&list, libc::SIGCONT), 0);
        assert!(matches!(freeze(list[0].pid, me(), &[], &[]), Outcome::Not(w) if w.contains("ended")));
    }

    #[test]
    fn one_that_starts_others_all_the_time_is_caught() {
        let (mut top, pids) = script("echo $$; while :; do sleep 0.001 & sleep 0.002; done", 1);
        thread::sleep(Duration::from_millis(50));
        let Outcome::Frozen(list) = freeze(pids[0], me(), &[], &[]) else { panic!("not frozen") };
        wait_until_frozen(&list);
        thread::sleep(Duration::from_millis(100));
        let children = || everybody().iter().filter(|p| p.parent == pids[0] && !matches!(p.state, 'T' | 'Z')).count();
        // D: caught while it waits for a child that is stopped as well.
        assert!(matches!(state(pids[0]), 'T' | 'D') && children() == 0);
        assert!(wake(&list, libc::SIGKILL) >= 1);
        top.wait().unwrap();
    }

    #[test]
    fn a_tool_that_has_just_ended_leads_to_its_script() {
        // The shell is busy with a loop of its own and does not collect its child.
        let (mut top, pids) = script("sleep 0.05 & echo $!; echo $$; while :; do :; done", 2);
        thread::sleep(Duration::from_millis(200));
        if state(pids[0]) == 'Z' {
            let Outcome::Frozen(list) = freeze(pids[0], me(), &[], &[]) else { panic!("not frozen") };
            assert_eq!(list.iter().map(|s| s.pid).collect::<Vec<_>>(), [pids[1]]);
            wake(&list, libc::SIGKILL);
        }
        let _ = (top.kill(), top.wait());
    }

    #[test]
    fn a_name_that_is_no_text_hides_nobody() {
        let (mut top, _) = script("printf '\\377\\376) (' > /proc/$$/comm; echo 1; read x", 1);
        let p = Proc::read(top.id() as i32).unwrap();
        assert_eq!((p.pid, p.uids[0]), (top.id() as i32, me()));
        let _ = (top.kill(), top.wait());
    }

    #[test]
    fn spares_the_system_and_other_users() {
        let own = std::process::id() as i32;
        assert!(matches!(freeze(own, me(), &[], &[]), Outcome::Not(_)));
        assert!(matches!(freeze(1, me(), &[], &[]), Outcome::Not(_)));
        let (mut top, pids) = script("sleep 60 & echo $!; wait", 1);
        assert!(matches!(freeze(pids[0], me() + 1, &[], &[]), Outcome::Not(w) if w.contains("another user")));
        assert_ne!(state(pids[0]), 'T');
        // SAFETY: started right here.
        unsafe { libc::kill(pids[0], libc::SIGKILL) };
        top.wait().unwrap();
    }

    #[test]
    fn a_name_alone_protects_nobody() {
        assert!(!of_the_system(Path::new("/home/me/kitty"), "kitty"));
        assert!(!of_the_system(Path::new("/tmp/usr/bin/kitty"), "kitty"));
        // Added to the store by a user, but in no generation of the system.
        assert!(!of_the_system(Path::new("/nix/store/0000-kitty/bin/kitty"), "kitty"));
        assert!(of_the_system(Path::new("/usr/bin/kitty"), "kitty"));
        assert_eq!(package(Path::new("/nix/store/abc-x/bin/.x-wrapped")), Some("/nix/store/abc-x".into()));
    }

    #[test]
    fn a_package_of_the_system_is_found_by_its_links() {
        let bin = Paths::temp("links").frozen;
        fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink("/nix/store/abc-bar/bin/bar", bin.join("bar")).unwrap();
        assert!(offers(&bin, Path::new("/nix/store/abc-bar")));
        assert!(!offers(&bin, Path::new("/nix/store/abc-ba")) && !offers(&bin, Path::new("/nix/store/xyz-bar")));
        let (mut top, _) = script("echo 1; read x", 1);
        assert!(!Proc::read(top.id() as i32).unwrap().launcher());
        let _ = (top.kill(), top.wait());
    }

    #[test]
    fn a_shell_somebody_types_into_is_known() {
        // `script` gives it a terminal of its own, like kitty does.
        let run = |cmd: &str| Command::new("script").args(["-qec", cmd, "/dev/null"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn();
        let Ok(mut c) = run("exec sh -i") else { return }; // util-linux is missing
        thread::sleep(Duration::from_millis(300));
        let shell = everybody().into_iter().find(|p| p.parent == c.id() as i32).unwrap();
        assert_eq!(shell.script(), Some(false));
        // Only if it is a shell of the system: one of the same name is not enough.
        let known = of_the_system(&shell.exe().unwrap(), &program_of(shell.pid));
        assert_eq!(matches!(spare(&shell, me()), Some(w) if w.contains("type into")), known);
        let _ = (c.kill(), c.wait());
        // SAFETY: started right here.
        unsafe { libc::kill(shell.pid, libc::SIGKILL) };
        let (mut top, _) = script("echo 1; sleep 60", 1);
        assert_eq!(Proc::read(top.id() as i32).unwrap().script(), Some(true));
        assert!(Proc::read(std::process::id() as i32).unwrap().script().is_none());
        let _ = (top.kill(), top.wait());
    }

    #[test]
    fn records_survive_and_damaged_ones_do_not_matter() {
        let p = Paths::temp("frozen");
        let list = vec![Stopped { pid: 5, start: 77, name: "a \"b\"".into() }];
        Record { id: 12, thawed: false, list: list.clone() }.write(&p).unwrap();
        Record { id: 13, thawed: true, list: list.clone() }.write(&p).unwrap();
        fs::write(p.frozen.join("14.json"), "{\"id\":14").unwrap();
        let r = Record::read(&p, 12).unwrap();
        assert_eq!((r.id, r.thawed, r.list), (12, false, list));
        assert_eq!(Record::all(&p).len(), 2);
        assert!(Record::read(&p, 99).is_none());
        let many: Vec<Stopped> = (0..9).map(|i| Stopped { pid: i, start: 0, name: "x".into() }).collect();
        assert!(names(&many).ends_with("x (process 5) and 3 more"));
    }
}
