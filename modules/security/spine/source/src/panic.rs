//! PANIC: something is wrong and nobody knows where. Everything is held where it
//! is, within a second or two, and stays so until the user leaves:
//!
//!   evidence    who talks to whom right now (written down before it is cut)
//!   internet    cut, by a firewall table of its own; the computer itself (lo) not
//!   programs    stopped (SIGSTOP), nothing gets lost; new ones as well
//!   USB         what is not needed is disconnected, new devices are refused
//!   Bluetooth   what is paired stays (headphones), nobody new can pair
//!   windows     minimised (KDE). A frozen program does not read what the mouse
//!               does; when 1 MB of that has piled up, the desktop closes it.
//!
//! Not stopped: the desktop, terminals, sound, and what is typed after PANIC began.
//! A name is not enough for that: the program has to come from a generation of
//! THORNS. The system disk is never touched; if it cannot be found, no USB is.
//!
//! The way out must never depend on this program. Everything that has to be
//! undone is written to /run/spine/panic BEFORE it is done, and a small script
//! (panic.nix) undoes it. systemd runs that script whenever this service ends:
//! after SPINE HOLD, after a crash, and when it hangs for a minute (watchdog).
//! A restart of the computer ends it too.

use crate::event::Hub;
use crate::freeze::{self, package, proc_file, Proc, KEEP};
use crate::gate::{program_of, tell_systemd};
use crate::mode::{self, Mode};
use crate::paths::Paths;
use crate::util::{self, printable};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

/// Needed by the desktop, next to `KEEP`.
const HELPERS: [&str; 27] = [
    "kitten", "ksecretd", "kwalletd6", "dconf-service", "at-spi2-registryd", "at-spi-bus-launcher", "dbus-broker-launch",
    "dbus-daemon", "xdg-desktop-portal", "xdg-desktop-portal-gtk", "xdg-desktop-portal-kde", "xdg-desktop-portal-hyprland",
    // These hold folders in /run/user: whoever looks into one would hang too.
    "xdg-document-portal", "xdg-permission-store", "gvfsd", "gvfsd-fuse",
    "polkit-kde-authentication-agent-1", "Xwayland", "xsettingsd", "hyprlock", "hypridle", "fcitx5", "ibus-daemon", "spine",
    "SKIN", "systemd-executor", "notify-send",
];
/// Without these nobody could see or end it. If the desktop that runs belongs to
/// a generation that has been deleted meanwhile, they stay by name.
const CORE: [&str; 9] = [
    "systemd", "plasmashell", "kwin_wayland", "startplasma-wayland", "ksmserver", "Hyprland", "quickshell", "kitty",
    "dbus-broker",
];
/// How often new programs are looked for.
const ROUND: Duration = Duration::from_secs(1);
const FIREWALL: &str = "table inet spine_panic
delete table inet spine_panic
table inet spine_panic {
  chain out {
    type filter hook output priority filter; policy drop;
    oifname \"lo\" accept
    reject with icmpx admin-prohibited
  }
  chain in {
    type filter hook input priority filter; policy drop;
    iifname \"lo\" accept
  }
  chain routed {
    type filter hook forward priority filter; policy drop;
  }
}
";

// ---- who is stopped, who is not

/// One program of the user, and what decides about it.
#[derive(Clone, Debug, Default)]
struct Program {
    name: String,
    /// Its package belongs to a generation of THORNS.
    known: bool,
    /// In the Nix store, while no desktop of a known generation runs.
    old: bool,
    slice: String,
    unit: String,
    /// See `Proc::script`: None = no interpreter, Some(false) = somebody types.
    script: Option<bool>,
    /// The command that started PANIC, and what that was started from.
    caller: bool,
    /// Started after PANIC began, from a shell that is not stopped.
    typed: bool,
}

/// Why it goes on; None = it is stopped.
fn stays(p: &Program) -> Option<&'static str> {
    let name = p.name.as_str();
    if p.caller {
        return Some("this terminal");
    }
    if p.old && CORE.contains(&name) {
        return Some("desktop");
    }
    if !p.known {
        return None;
    }
    if KEEP.contains(&name) || HELPERS.contains(&name) {
        return Some("desktop");
    }
    match p.script {
        Some(false) => return Some("shell"),
        Some(true) => return p.typed.then_some("typed just now"),
        None => {}
    }
    // systemd puts what a session needs into session.slice, programs into
    // app.slice. Plasma's own services in background.slice belong to it too.
    if p.slice == "session.slice" || (p.slice == "background.slice" && p.unit.starts_with("plasma-")) {
        return Some("desktop");
    }
    p.typed.then_some("typed just now")
}

/// "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.scope"
/// -> ("app.slice", "app-x.scope")
fn place(cgroup: &str) -> (String, String) {
    let path = cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("");
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let slice = parts.iter().find(|p| {
        matches!(**p, "session.slice" | "app.slice" | "background.slice") || (p.starts_with("session-") && p.ends_with(".scope"))
    });
    (slice.map_or("", |s| s).to_string(), parts.last().map_or("", |s| s).to_string())
}

/// All packages of all generations, and whether they could be read.
struct Known(HashSet<PathBuf>);

impl Known {
    fn read() -> Known {
        let old = fs::read_dir("/nix/var/nix/profiles").into_iter().flatten().flatten().map(|e| e.path());
        let old = old.filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("system-")));
        let all = ["/run/current-system", "/run/booted-system"].iter().map(PathBuf::from).chain(old).filter(|p| p.exists());
        let out = Command::new("nix-store").arg("-qR").args(all).stderr(Stdio::null()).output();
        let text = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        Known(text.lines().map(PathBuf::from).collect())
    }

    /// Without the list every package counts: rather a program too few stopped
    /// than the desktop.
    fn has(&self, exe: &Path) -> bool {
        package(exe).is_some_and(|p| self.0.is_empty() || self.0.contains(&p))
    }
}

/// Is its path the truth? With a view of the folders of its own (bubblewrap) a
/// program can put any file at any path. Then it has to be the same file here.
fn genuine(pid: i32, exe: &Path) -> bool {
    let link = |f: &str| fs::read_link(format!("/proc/{f}/ns/mnt")).ok();
    let id = |p: &Path| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    let own_view = link(&pid.to_string());
    (own_view.is_some() && own_view == link("1")) || id(exe).is_some_and(|i| Some(i) == id(Path::new(&format!("/proc/{pid}/exe"))))
}

/// Does it belong to somebody who logs in? Containers use numbers of their own,
/// but they run in the user's part of the tree.
fn of_a_user(uids: &[u32], cgroup: &str) -> bool {
    let person = 1000..30_000; // from 30001 on: builders of Nix, services
    let slice = cgroup.split("/user-").nth(1).and_then(|r| r.split('.').next()?.parse::<u32>().ok());
    !uids.is_empty() && !uids.contains(&0) && (uids.iter().all(|u| person.contains(u)) || slice.is_some_and(|u| person.contains(&u)))
}

/// Every process of the users of this computer, with the reason why it stays.
struct Look {
    all: Vec<(Proc, Program, Option<&'static str>)>,
}

fn ancestors(of: i32, all: &HashMap<i32, i32>) -> Vec<i32> {
    let mut list = vec![of];
    while let Some(parent) = all.get(&list[list.len() - 1]).filter(|p| **p > 1 && !list.contains(p)) {
        list.push(*parent);
    }
    list
}

/// Seconds since the boot, in the unit of /proc/<pid>/stat.
fn ticks() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let up = fs::read_to_string("/proc/uptime").unwrap_or_default();
    (up.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0) * hz) as u64
}

impl Look {
    /// `caller`: the command that asked for it; `began`: in ticks, 0 = not yet.
    fn now(known: &Known, caller: &BTreeSet<i32>, began: u64) -> Look {
        let procs: Vec<Proc> = freeze::everybody().into_iter().filter(|p| p.pid > 1 && !p.dead()).collect();
        let parents: HashMap<i32, i32> = procs.iter().map(|p| (p.pid, p.parent)).collect();
        let me = std::process::id() as i32;
        let mut all: Vec<(Proc, Program, Option<&'static str>)> = Vec::new();
        for p in procs.into_iter().filter(|p| p.pid != me) {
            let cgroup = proc_file(p.pid, "cgroup").unwrap_or_default();
            if !of_a_user(&p.uids, &cgroup) {
                continue;
            }
            let Some(exe) = p.exe() else { continue };
            let (slice, unit) = place(&cgroup);
            let real = package(&exe).is_some() && genuine(p.pid, &exe);
            let what = Program {
                name: program_of(p.pid),
                known: real && known.has(&exe),
                old: real,
                script: p.script(),
                caller: caller.contains(&p.pid),
                typed: false,
                slice,
                unit,
            };
            all.push((p, what, None));
        }
        if all.iter().any(|(_, w, _)| w.known && matches!(w.name.as_str(), "kwin_wayland" | "Hyprland")) {
            all.iter_mut().for_each(|(_, w, _)| w.old = false);
        }
        for (_, what, why) in &mut all {
            *why = stays(what);
        }
        // What is typed now has to work: `SPINE`, `ls`, an editor.
        if began > 0 {
            let shells: HashSet<i32> =
                all.iter().filter(|(_, _, why)| matches!(why, Some("shell" | "this terminal"))).map(|(p, ..)| p.pid).collect();
            for (p, what, why) in all.iter_mut().filter(|(p, _, why)| why.is_none() && p.start >= began) {
                what.typed = ancestors(p.pid, &parents)[1..].iter().any(|a| shells.contains(a));
                *why = stays(what);
            }
        }
        Look { all }
    }

    /// "firefox (3), kitty": most first.
    fn names(&self, stopped: bool) -> Vec<String> {
        let mut n: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, p, why) in &self.all {
            if why.is_none() == stopped {
                *n.entry(&p.name).or_default() += 1;
            }
        }
        let mut n: Vec<(&str, usize)> = n.into_iter().collect();
        n.sort_by_key(|(name, n)| (std::cmp::Reverse(*n), *name));
        n.iter().map(|(name, n)| if *n > 1 { format!("{name} ({n})") } else { name.to_string() }).collect()
    }

    fn count(&self, stopped: bool) -> usize {
        self.all.iter().filter(|(_, _, why)| why.is_none() == stopped).count()
    }
}

// ---- who talks to whom

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Talk {
    program: String,
    pid: i32,
    /// "tcp 1.2.3.4:443", or "tcp :22" for one that waits for calls.
    with: String,
    waits: bool,
}

/// "0100007F:0050" -> 127.0.0.1:80; every 32 bits are in the order of the CPU.
fn address(s: &str) -> Option<SocketAddr> {
    let (ip, port) = s.split_once(':')?;
    let words: Vec<[u8; 4]> =
        (0..ip.len() / 8).map(|i| u32::from_str_radix(ip.get(i * 8..i * 8 + 8)?, 16).ok().map(u32::to_ne_bytes)).collect::<Option<_>>()?;
    let ip = match words.as_slice() {
        [a] => IpAddr::V4(Ipv4Addr::from(*a)),
        [a, b, c, d] => {
            let mut all = [0u8; 16];
            for (i, w) in [a, b, c, d].iter().enumerate() {
                all[i * 4..i * 4 + 4].copy_from_slice(*w);
            }
            let ip = Ipv6Addr::from(all);
            ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4)
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
}

/// One table of /proc/net: (socket number, with whom, waits for calls).
fn sockets(proto: &str, table: &str) -> Vec<(u64, String, bool)> {
    let one = |l: &str| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let (own, other) = (address(f.get(1)?)?, address(f.get(2)?)?);
        let inode = f.get(9)?.parse().ok()?;
        if other.port() != 0 {
            return (!other.ip().is_loopback()).then(|| (inode, format!("{proto} {other}"), false));
        }
        // TCP: 0A = listens. UDP has no such state.
        let waits = (proto == "udp" || f.get(3) == Some(&"0A")) && !own.ip().is_loopback();
        waits.then(|| (inode, format!("{proto} port {}", own.port()), true))
    };
    table.lines().skip(1).filter_map(one).collect()
}

fn talks() -> Vec<Talk> {
    let mut open: HashMap<u64, (String, bool)> = HashMap::new();
    for (proto, file) in [("tcp", "tcp"), ("tcp", "tcp6"), ("udp", "udp"), ("udp", "udp6")] {
        let table = fs::read_to_string(format!("/proc/net/{file}")).unwrap_or_default();
        open.extend(sockets(proto, &table).into_iter().map(|(i, w, l)| (i, (w, l))));
    }
    let mut list = BTreeSet::new();
    for p in freeze::everybody() {
        for fd in fs::read_dir(format!("/proc/{}/fd", p.pid)).into_iter().flatten().flatten() {
            let link = fs::read_link(fd.path()).unwrap_or_default();
            let number = link.to_str().and_then(|l| l.strip_prefix("socket:[")?.strip_suffix(']')?.parse::<u64>().ok());
            if let Some((with, waits)) = number.and_then(|n| open.get(&n)) {
                list.insert(Talk { program: program_of(p.pid), pid: p.pid, with: with.clone(), waits: *waits });
            }
        }
    }
    list.into_iter().collect()
}

/// One line for every program: "firefox   tcp 1.2.3.4:443, ... and 5 more"
fn talk_lines(all: &[Talk], waits: bool, most: usize) -> Vec<String> {
    let mut by: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for t in all.iter().filter(|t| t.waits == waits) {
        by.entry(&t.program).or_default().insert(&t.with);
    }
    let line = |(who, with): (&&str, &BTreeSet<&str>)| {
        let shown: Vec<&str> = with.iter().take(most).copied().collect();
        let more = with.len() - shown.len();
        format!("{:<16} {}{}", printable(who), shown.join(", "), if more > 0 { format!(" and {more} more") } else { String::new() })
    };
    by.iter().map(line).collect()
}

// ---- USB

#[derive(Clone, Debug, PartialEq, Eq)]
struct Device {
    /// "3-6"
    id: String,
    name: String,
    /// What it can do: "08" = disk, "0e" = camera ...
    classes: Vec<String>,
    path: PathBuf,
}

fn read(p: PathBuf) -> String {
    fs::read_to_string(p).unwrap_or_default().trim().to_string()
}

impl Device {
    /// Keyboard, mouse (03), sound (01), hub (09), Bluetooth (e0/01/01).
    fn is_needed(&self) -> bool {
        !self.classes.is_empty() && self.classes.iter().all(|c| matches!(c.as_str(), "01" | "03" | "09" | "bluetooth"))
    }
}

/// All devices that are connected and allowed, without the computer's own ports.
fn devices(bus: &Path) -> Vec<Device> {
    let mut list = Vec::new();
    let entries: Vec<PathBuf> = fs::read_dir(bus).into_iter().flatten().flatten().map(|e| e.path()).collect();
    for p in &entries {
        let id = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if id.contains(':') || !id.contains('-') || read(p.join("authorized")) != "1" {
            continue;
        }
        let mut classes: Vec<String> = Vec::new();
        for i in entries.iter().filter(|e| e.file_name().is_some_and(|n| n.to_string_lossy().starts_with(&format!("{id}:")))) {
            let [class, sub, protocol] = ["bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"].map(|f| read(i.join(f)));
            classes.push(if (class.as_str(), sub.as_str(), protocol.as_str()) == ("e0", "01", "01") { "bluetooth".into() } else { class });
        }
        if classes.is_empty() {
            classes.push(read(p.join("bDeviceClass")));
        }
        classes.sort();
        classes.dedup();
        let name = [read(p.join("manufacturer")), read(p.join("product"))].join(" ");
        let name = if name.trim().is_empty() { "without a name".into() } else { printable(name.trim()) };
        list.push(Device { id, name, classes, path: fs::canonicalize(p).unwrap_or_else(|_| p.clone()) });
    }
    list.sort_by(|a, b| a.id.cmp(&b.id));
    list
}

/// The real disks below a mounted device (also through LUKS and LVM), as folders of /sys.
fn disks(source: &Path) -> Vec<PathBuf> {
    fn down(dev: &Path, out: &mut Vec<PathBuf>, depth: usize) {
        let below: Vec<PathBuf> = fs::read_dir(dev.join("slaves")).into_iter().flatten().flatten().map(|e| e.path()).collect();
        match below.is_empty() || depth > 8 {
            true => out.extend(fs::canonicalize(dev)),
            false => below.iter().for_each(|b| down(b, out, depth + 1)),
        }
    }
    let Ok(m) = fs::metadata(source) else { return Vec::new() };
    let (major, minor) = (libc::major(m.rdev()), libc::minor(m.rdev()));
    let mut out = Vec::new();
    down(Path::new(&format!("/sys/dev/block/{major}:{minor}")), &mut out, 0);
    out
}

/// (device, folder) of everything that is mounted from a device, and the swap.
fn mounts() -> Vec<(PathBuf, String)> {
    let text = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let one = |l: &str| {
        let (left, right) = l.split_once(" - ")?;
        let source = right.split_whitespace().nth(1).filter(|s| s.starts_with("/dev/"))?;
        Some((PathBuf::from(source), left.split_whitespace().nth(4)?.replace("\\040", " ")))
    };
    let swap = fs::read_to_string("/proc/swaps").unwrap_or_default();
    let swap = swap.lines().skip(1).filter_map(|l| l.split_whitespace().next()).filter(|s| s.starts_with("/dev/")).map(|s| (s.into(), "swap".into()));
    text.lines().filter_map(one).chain(swap.collect::<Vec<_>>()).collect()
}

/// What happens to the devices.
#[derive(Debug, Default, PartialEq, Eq)]
struct Usb {
    keep: Vec<Device>,
    cut: Vec<Device>,
    /// Drives in use, with their folders: unmounted first.
    drives: Vec<(Device, Vec<String>)>,
}

/// `held`: (disk in /sys, where it is mounted). None = the system disk was not
/// found, so nothing may be touched.
fn usb_plan(all: Vec<Device>, held: &[(PathBuf, String)]) -> Option<Usb> {
    if !held.iter().any(|(_, at)| at == "/") {
        return None;
    }
    let mut plan = Usb::default();
    for d in all {
        let on: Vec<&String> = held.iter().filter(|(disk, _)| disk.starts_with(&d.path)).map(|(_, at)| at).collect();
        if d.is_needed() || on.iter().any(|at| !at.starts_with("/run/media/")) {
            plan.keep.push(d);
        } else if on.is_empty() {
            plan.cut.push(d);
        } else {
            plan.drives.push((d, on.into_iter().cloned().collect()));
        }
    }
    Some(plan)
}

fn usb_now() -> Option<Usb> {
    let held: Vec<(PathBuf, String)> =
        mounts().into_iter().flat_map(|(source, at)| disks(&source).into_iter().map(move |d| (d, at.clone()))).collect();
    usb_plan(devices(Path::new("/sys/bus/usb/devices")), &held)
}

// ---- the service

/// Runs a small tool; it may not take longer than `secs`.
fn tool(cmd: &mut Command, secs: u64) -> io::Result<String> {
    // busctl would report to systemd as if it were this service.
    let mut c = cmd.env_remove("NOTIFY_SOCKET").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    for _ in 0..secs * 50 {
        if c.try_wait()?.is_some() {
            let out = c.wait_with_output()?;
            return match out.status.success() {
                true => Ok(String::from_utf8_lossy(&out.stdout).trim().to_string()),
                false => Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_string())),
            };
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _ = (c.kill(), c.wait());
    Err(io::Error::other("takes too long"))
}

/// Writes down what has to be undone, before it is done.
fn note(paths: &Paths, file: &str, line: &str) -> io::Result<()> {
    writeln!(OpenOptions::new().create(true).append(true).open(paths.panic.join(file))?, "{line}")
}

fn cut_the_net() -> Result<(), String> {
    let load = |rules: &str| {
        let mut c = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
        c.stdin.take().map_or(Ok(()), |mut i| i.write_all(rules.as_bytes()))?;
        let out = c.wait_with_output()?;
        if out.status.success() { Ok(()) } else { Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_string())) }
    };
    // "reject" only makes commands give up at once; without it, it is cut as well.
    let plain: String = FIREWALL.lines().filter(|l| !l.contains("reject")).map(|l| format!("{l}\n")).collect();
    load(FIREWALL).or_else(|_| load(&plain)).map_err(|e| e.to_string())
}

/// No new pairing, on every Bluetooth adapter that allows it now.
fn no_pairing(paths: &Paths) -> Result<bool, String> {
    let bluez = |args: &[&str]| tool(Command::new("busctl").args(["--timeout=3", "--auto-start=no"]).args(args), 5);
    let mut any = false;
    for hci in fs::read_dir("/sys/class/bluetooth").into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()) {
        if hci.contains(':') {
            continue; // a connection, no adapter
        }
        let object = format!("/org/bluez/{hci}");
        let what = ["org.bluez", object.as_str(), "org.bluez.Adapter1", "Pairable"];
        match bluez(&[&["get-property"], &what[..]].concat()) {
            Ok(v) if v == "b true" => {
                note(paths, "bluetooth", &hci).map_err(|e| e.to_string())?;
                bluez(&[&["set-property"], &what[..], &["b", "false"]].concat()).map_err(|e| e.to_string())?;
                any = true;
            }
            _ => {} // off, or bluetoothd does not run
        }
    }
    Ok(any)
}

/// Everybody who is logged in, with a desktop or without: (uid, gid).
fn users() -> Vec<(u32, u32)> {
    let dirs = fs::read_dir("/run/user").into_iter().flatten().flatten();
    let id = |e: fs::DirEntry| e.metadata().ok().filter(|m| m.uid() >= 1000).map(|m| (m.uid(), m.gid()));
    dirs.filter_map(id).collect()
}

/// Minimises every window that does not belong to one of `keep`, in KDE. Only
/// what is changed here gets the mark "skipSwitcher", so only that comes back.
fn hide_windows(paths: &Paths, user: (u32, u32), keep: &[i32]) -> Result<(), String> {
    let script = format!(
        "const keep = {keep:?};\nfor (const w of workspace.windowList()) {{\n  \
         if (w.normalWindow && w.minimizable && !w.minimized && !w.skipSwitcher && !keep.includes(w.pid)) {{\n    \
         w.skipSwitcher = true;\n    w.minimized = true;\n  }}\n}}\n"
    );
    let file = paths.panic.join("hide.js");
    fs::write(&file, script).map_err(|e| e.to_string())?;
    note(paths, "users", &format!("{} {}", user.0, user.1)).map_err(|e| e.to_string())?;
    let kwin = |args: &[&str]| {
        let mut c = Command::new("busctl");
        c.args(["--user", "--timeout=3", "--auto-start=no", "call", "org.kde.KWin"]).args(args);
        c.env("XDG_RUNTIME_DIR", format!("/run/user/{}", user.0)).env_remove("DBUS_SESSION_BUS_ADDRESS").uid(user.0).gid(user.1);
        tool(&mut c, 5).map_err(|e| e.to_string())
    };
    const ALL: [&str; 2] = ["/Scripting", "org.kde.kwin.Scripting"];
    // No desktop, or another one: this is where it ends.
    kwin(&[&ALL[..], &["unloadScript", "s", "spine-panic"]].concat())?;
    let id = kwin(&[&ALL[..], &["loadScript", "ss", &file.to_string_lossy(), "spine-panic"]].concat())?; // "i 7"
    let id = id.split_whitespace().nth(1).ok_or("KWin gave no number")?.to_string();
    kwin(&[&format!("/Scripting/Script{id}"), "org.kde.kwin.Script", "run"])?;
    let _ = kwin(&[&ALL[..], &["unloadScript", "s", "spine-panic"]].concat());
    Ok(())
}

/// Stops everything that may not go on, until a look finds nobody new. Gives how
/// many were stopped now.
fn stop_programs(paths: &Paths, known: &Known, caller: &BTreeSet<i32>, began: u64, done: &mut HashSet<(i32, u64)>) -> usize {
    let mut n = 0;
    for _ in 0..20 {
        let before = n;
        for (p, what, why) in Look::now(known, caller, began).all {
            // Stopped by somebody else (Ctrl+Z, a decoy): that is not ours to undo.
            if why.is_some() || matches!(p.state, 'T' | 't') {
                continue;
            }
            let Ok(fd) = freeze::hold(p.pid) else { continue };
            if !Proc::read(p.pid).is_some_and(|q| q.start == p.start) {
                continue;
            }
            // Not in the list = stopped for ever, so the list comes first.
            if done.insert((p.pid, p.start)) && note(paths, "stopped", &format!("{} {} {}", p.pid, p.start, printable(&what.name))).is_err() {
                done.remove(&(p.pid, p.start));
                continue;
            }
            n += usize::from(freeze::signal(&fd, libc::SIGSTOP).is_ok());
        }
        if n == before {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    n
}

/// The file the user can read later, and what the command shows.
fn report(began: u64, talk: &[Talk], look: &Look, usb: Option<&Usb>, notes: &[String]) -> String {
    let mut t = format!("PANIC {}\n", util::local_time(began));
    let mut part = |title: &str, lines: Vec<String>| {
        t += &format!("\n{title}\n");
        for l in if lines.is_empty() { vec!["nobody".into()] } else { lines } {
            t += &format!("  {l}\n");
        }
    };
    part("TALKED TO THE INTERNET WHEN IT BEGAN", talk_lines(talk, false, 200));
    part("WAITED FOR CALLS", talk_lines(talk, true, 50));
    let each = |stopped: bool| {
        let mut l: Vec<String> = look
            .all
            .iter()
            .filter(|(_, _, why)| why.is_none() == stopped)
            .map(|(p, w, why)| {
                let from = if w.known { "THORNS" } else { "from elsewhere" };
                let exe = p.exe().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
                format!("{:<20} {:<7} {:<14} {:<15} {}  {}", printable(&w.name), p.pid, from, why.unwrap_or("stopped"), printable(&w.unit), printable(&exe))
            })
            .collect();
        l.sort();
        l
    };
    part("STOPPED PROGRAMS", each(true));
    part("GOES ON", each(false));
    if let Some(u) = usb {
        let line = |d: &Device| format!("{:<8} {}  [{}]", d.id, d.name, d.classes.join(" "));
        part("USB DISCONNECTED", u.cut.iter().chain(u.drives.iter().map(|(d, _)| d)).map(line).collect());
        part("USB KEPT", u.keep.iter().map(line).collect());
    }
    if !notes.is_empty() {
        part("DID NOT WORK", notes.to_vec());
    }
    t
}

fn write_report(paths: &Paths, began: u64, text: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(&paths.reports)?;
    let name = util::local_time(began).replace(' ', "_").replace(':', "-");
    // Twice in a minute: the first one is the one that saw something.
    let free = |n: &u32| !paths.reports.join(format!("{name}_{n}.txt")).exists();
    let file = paths.reports.join(format!("{name}_{}.txt", (1..100).find(free).unwrap_or(100)));
    fs::write(&file, text)?;
    // For wheel, like the log.
    for p in [&paths.reports, &file] {
        use std::os::unix::fs::PermissionsExt;
        std::os::unix::fs::chown(p, None, util::wheel_gid())?;
        fs::set_permissions(p, fs::Permissions::from_mode(if p.is_dir() { 0o750 } else { 0o640 }))?;
    }
    let mut old: Vec<PathBuf> = fs::read_dir(&paths.reports)?.flatten().map(|e| e.path()).collect();
    old.sort();
    old.iter().rev().skip(20).for_each(|p| drop(fs::remove_file(p)));
    Ok(file)
}

/// `spine panic-worker`, the service. It ends only from outside.
pub fn run() -> i32 {
    let paths = Paths::system();
    match hold_everything(&paths) {
        Ok(never) => match never {},
        Err(e) => {
            eprintln!("spine panic: {e}");
            1
        }
    }
}

enum Never {}

fn hold_everything(paths: &Paths) -> io::Result<Never> {
    let (since, began) = (util::now(), ticks().max(1));
    let caller: i32 = read(paths.panic.with_extension("caller")).parse().unwrap_or(0);
    let _ = fs::remove_file(paths.panic.with_extension("caller"));
    // What was left from before is undone by the script, not forgotten here.
    fs::create_dir_all(&paths.panic)?;
    let mut notes: Vec<String> = Vec::new();

    // 1. Who talks to whom? In a moment nobody does.
    let talk = talks();
    // 2. The net first: what is out cannot be taken back.
    let net = cut_the_net();
    if let Err(e) = &net {
        notes.push(format!("the internet is NOT cut: {e}"));
    }
    // 3. Programs.
    let known = Known::read();
    let parents: HashMap<i32, i32> = freeze::everybody().iter().map(|p| (p.pid, p.parent)).collect();
    let caller: BTreeSet<i32> = if caller > 1 { ancestors(caller, &parents).into_iter().collect() } else { BTreeSet::new() };
    let look = Look::now(&known, &caller, began);
    let mut done = HashSet::new();
    stop_programs(paths, &known, &caller, began, &mut done);
    // 4. USB: nobody new, and away with what is not needed.
    let usb = usb_now();
    match &usb {
        None => notes.push("USB was not touched: the system disk was not found".into()),
        Some(plan) => {
            for bus in fs::read_dir("/sys/bus/usb/devices")?.flatten().map(|e| e.path().join("authorized_default")).filter(|p| p.exists()) {
                note(paths, "usb", &format!("{} {}", bus.display(), read(bus.clone())))?;
                if let Err(e) = fs::write(&bus, "0") {
                    notes.push(format!("new USB devices are not refused: {e}"));
                }
            }
            for d in &plan.cut {
                if let Err(e) = disconnect(paths, d) {
                    notes.push(format!("USB {} is still connected: {e}", d.name));
                }
            }
        }
    }
    // 5. Bluetooth and windows: nice to have, never a reason to fail.
    let pairing = no_pairing(paths);
    if let Err(e) = &pairing {
        notes.push(format!("Bluetooth can still be paired: {e}"));
    }
    let keep: Vec<i32> = Look::now(&known, &caller, began).all.iter().filter(|(_, _, why)| why.is_some()).map(|(p, ..)| p.pid).collect();
    let hidden = users().into_iter().map(|u| hide_windows(paths, u, &keep)).filter(|r| r.is_ok()).count() > 0;

    let text = report(since, &talk, &look, usb.as_ref(), &notes);
    let file = write_report(paths, since, &text);
    if let Err(e) = &file {
        notes.push(format!("the report was not saved: {e}"));
    }
    let names = |d: &Device| d.name.clone();
    let state = json!({
        "since": since,
        "net": net.is_ok(),
        "stopped": done.len(),
        "running": look.count(false),
        "names": look.names(true),
        "usb": usb.is_some(),
        "cut": usb.iter().flat_map(|u| u.cut.iter().map(names)).collect::<Vec<_>>(),
        "drives": usb.iter().flat_map(|u| u.drives.iter().map(|(d, _)| names(d))).collect::<Vec<_>>(),
        "pairing": pairing.unwrap_or(false),
        "hidden": hidden,
        "talk": talk_lines(&talk, false, 3),
        "notes": notes,
        "report": file.map(|f| f.display().to_string()).unwrap_or_default(),
    });
    let tmp = paths.panic.join("tmp");
    fs::write(&tmp, state.to_string())?;
    fs::rename(tmp, paths.panic.join("on"))?;
    tell_systemd("READY=1");
    Hub::new(paths.clone()).emit("info", "action", &format!("PANIC began: {} programs stopped", done.len()), "", None);

    // Drives take as long as it takes to write what is still on its way.
    if let Some(plan) = usb.filter(|p| !p.drives.is_empty()) {
        let paths = paths.clone();
        thread::spawn(move || plan.drives.iter().for_each(|(d, at)| drop(remove_drive(&paths, d, at))));
    }
    loop {
        tell_systemd("WATCHDOG=1");
        thread::sleep(ROUND);
        stop_programs(paths, &known, &caller, began, &mut done);
    }
}

fn disconnect(paths: &Paths, d: &Device) -> io::Result<()> {
    let file = d.path.join("authorized");
    note(paths, "usb", &format!("{} 1", file.display()))?;
    fs::write(file, "0")
}

/// Unmounts a drive like "Safely remove", then disconnects it. In use: it stays,
/// a file could be damaged; its programs are stopped and the gate looks at it.
fn remove_drive(paths: &Paths, d: &Device, at: &[String]) -> io::Result<()> {
    for folder in at {
        // Through systemd: this service has a view of the folders of its own.
        let unit = tool(Command::new("systemd-escape").args(["-p", "--suffix=mount", folder]), 5)?;
        tool(Command::new("systemctl").args(["stop", &unit]), 600)?;
    }
    disconnect(paths, d)
}

// ---- the commands

/// The state of a PANIC that is on.
pub fn state(paths: &Paths) -> Option<Value> {
    serde_json::from_slice(&fs::read(paths.panic.join("on")).ok()?).ok()
}

fn texts(v: &Value, key: &str) -> Vec<String> {
    v[key].as_array().into_iter().flatten().filter_map(|t| t.as_str().map(printable)).collect()
}

fn show_state(v: &Value) {
    let list = |mut l: Vec<String>, most: usize| {
        let more = l.len().saturating_sub(most);
        l.truncate(most);
        l.join(", ") + &if more > 0 { format!(" and {more} more") } else { String::new() }
    };
    println!("PANIC since {}: everything is held where it is.", util::local_time(v["since"].as_u64().unwrap_or(0)));
    println!("  internet    {}", if v["net"] == true { "cut" } else { "NOT CUT" });
    println!("  programs    {} stopped, {} go on (desktop, terminal, sound)", v["stopped"], v["running"]);
    println!("              {}", list(texts(v, "names"), 12));
    println!("              New ones stop as well, except what you type into a terminal.");
    if v["usb"] == true {
        let cut = texts(v, "cut");
        println!("  USB         new devices are refused{}", if cut.is_empty() { String::new() } else { format!(", disconnected: {}", list(cut, 6)) });
        let drives = texts(v, "drives");
        if !drives.is_empty() {
            println!("              being unmounted (stays if it is in use): {}", list(drives, 6));
        }
    }
    println!("  Bluetooth   {}", if v["pairing"] == true { "what is paired stays, nobody new can pair" } else { "is off, or was not changed" });
    println!(
        "  windows     {}",
        if v["hidden"] == true { "of stopped programs are minimised" } else { "stay. Keep the mouse off stopped ones, they can close" }
    );
    for n in texts(v, "notes") {
        println!("  PROBLEM     {n}");
    }
    println!("\nTALKED TO THE INTERNET WHEN IT BEGAN");
    let talk = texts(v, "talk");
    if talk.is_empty() {
        println!("  nobody");
    }
    talk.iter().take(12).for_each(|l| println!("  {l}"));
    println!("\nLeave it:  sudo SPINE HOLD\nEverything in detail:  SPINE PANIC SHOW");
}

/// SPINE PANIC [TEST | SHOW]
pub fn command(args: &[String]) -> i32 {
    let paths = Paths::system();
    match args.first().map(|a| a.to_ascii_lowercase()).as_deref() {
        None => start(&paths),
        Some("test") => test(),
        Some("show") => show(&paths),
        Some(_) => {
            eprintln!("usage: sudo SPINE PANIC   or   SPINE PANIC TEST | SHOW");
            2
        }
    }
}

fn start(paths: &Paths) -> i32 {
    if let Some(v) = state(paths) {
        show_state(&v);
        return 0;
    }
    if !crate::cli::need_root("PANIC") {
        return 1;
    }
    let caller = paths.panic.with_extension("caller");
    let _ = caller.parent().map(fs::create_dir_all);
    if let Err(e) = fs::write(caller, std::process::id().to_string()) {
        eprintln!("spine: {e}"); // then this terminal is recognised by its shell alone
    }
    if mode::read(&paths.mode) == Mode::Watch {
        let _ = mode::write(&paths.mode, Mode::Hold);
    }
    let ok = Command::new("systemctl").args(["start", "spine-panic.service"]).status().is_ok_and(|s| s.success());
    match state(paths).filter(|_| ok) {
        Some(v) => {
            show_state(&v);
            i32::from(v["net"] != true)
        }
        None => {
            eprintln!("spine: PANIC did not start, everything goes on as before. Why: journalctl -u spine-panic -n 20");
            1
        }
    }
}

/// Ends it, if it is on. Called by SPINE HOLD, WATCH and FIX.
pub fn leave(paths: &Paths) {
    if !paths.panic.exists() {
        return;
    }
    let n = state(paths).map_or(Value::Null, |v| v["stopped"].clone());
    println!("Leaving PANIC ...");
    let _ = Command::new("systemctl").args(["stop", "spine-panic.service"]).status();
    if paths.panic.exists() {
        // systemd did not do it: the same script, by hand.
        let _ = Command::new("spine-panic-open").status();
    }
    if paths.panic.exists() {
        eprintln!("spine: something is still held. Try: sudo spine-panic-open   or restart the computer.");
    } else {
        println!("Internet, USB and all programs are back.");
        Hub::new(paths.clone()).emit("info", "action", &format!("PANIC ended: {n} programs go on"), "", None);
    }
}

/// What would happen. Changes nothing, needs no root.
fn test() -> i32 {
    let me = std::process::id() as i32;
    let parents: HashMap<i32, i32> = freeze::everybody().iter().map(|p| (p.pid, p.parent)).collect();
    let caller = ancestors(me, &parents).into_iter().collect();
    let known = Known::read();
    let look = Look::now(&known, &caller, 0);
    println!("Only a test, nothing is changed. PANIC would");
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        println!("(without sudo some programs cannot be seen, also parts of the desktop)");
    }
    println!("\nSTOP {} programs", look.count(true));
    println!("  {}", printable(&look.names(true).join(", ")));
    println!("\nNOT STOP {}", look.count(false));
    println!("  {}", printable(&look.names(false).join(", ")));
    match usb_now() {
        None => println!("\nUSB: the system disk was not found, so nothing would be touched"),
        Some(u) => {
            let line = |d: &Device| format!("{} ({})", d.name, d.id);
            let list = |l: Vec<String>| if l.is_empty() { "nothing".to_string() } else { l.join(", ") };
            println!("\nDISCONNECT  {}", list(u.cut.iter().map(line).collect()));
            println!("UNMOUNT     {}", list(u.drives.iter().map(|(d, _)| line(d)).collect()));
            println!("KEEP        {}", list(u.keep.iter().map(line).collect()));
        }
    }
    println!("\nCUT the internet, refuse new USB and Bluetooth devices, minimise windows (KDE)");
    if known.0.is_empty() {
        println!("NOTE: the list of THORNS packages could not be read; every program from /nix/store would count as THORNS");
    }
    0
}

/// The last report.
fn show(paths: &Paths) -> i32 {
    let last = fs::read_dir(&paths.reports).map(|d| d.flatten().map(|e| e.path()).max());
    match last {
        Ok(Some(file)) => match fs::read_to_string(&file) {
            Ok(t) => {
                print!("{t}\n{}\n", file.display());
                0
            }
            Err(e) => {
                eprintln!("spine: {}: {e}", file.display());
                1
            }
        },
        _ => {
            println!("There was no PANIC yet.");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(name: &str, known: bool, slice: &str, unit: &str) -> Program {
        Program { name: name.into(), known, slice: slice.into(), unit: unit.into(), ..Program::default() }
    }

    #[test]
    fn the_desktop_goes_on_and_programs_stop() {
        // As found on THORNS on 24 Dec 2026 (Plasma 6.8).
        let (app, back, sess) = ("app.slice", "background.slice", "session.slice");
        for (name, slice, unit) in [
            ("kwin_wayland", sess, "plasma-kwin_wayland.service"),
            ("Xwayland", sess, "plasma-kwin_wayland.service"),
            ("plasmashell", sess, "plasma-plasmashell.service"),
            ("kded6", sess, "plasma-kded6.service"),
            ("pipewire", sess, "pipewire.service"),
            ("wireplumber", sess, "wireplumber.service"),
            ("gvfsd", sess, "gvfs-daemon.service"),
            ("dbus-broker-launch", sess, "dbus-broker.service"),
            ("krunner", back, "plasma-krunner.service"),
            ("org_kde_powerdevil", back, "plasma-powerdevil.service"),
            ("kactivitymanagerd", back, "plasma-kactivitymanagerd.service"),
            ("startplasma-wayland", "session-2.scope", "session-2.scope"),
            ("ksecretd", "session-2.scope", "session-2.scope"),
            ("kitty", app, "app-kitty@1.service"),
            ("kitten", app, "app-kitty@1.service"),
            ("kwalletd6", app, "dbus-:1.2-org.kde.kwalletd6@0.service"),
            ("xdg-desktop-portal-gtk", app, "xdg-desktop-portal-gtk.service"),
            ("SKIN", app, "skin-notify.service"),
            ("spine", app, "spine-notify.service"),
            ("systemd", "", "init.scope"),
        ] {
            assert!(stays(&p(name, true, slice, unit)).is_some(), "{name}");
        }
        for (name, known, slice, unit) in [
            ("firefox", true, app, "app-firefox@1.service"),
            ("bwrap", true, app, "app-flatpak-net.lutris.Lutris-1.scope"),
            ("python3.13", false, app, "app-flatpak-net.lutris.Lutris-1.scope"),
            ("wine64-preloader", false, app, "app-flatpak-net.lutris.Lutris-1.scope"),
            ("mariadbd", false, back, "akonadi_control.service"),
            ("akonadiserver", true, back, "akonadi_control.service"),
            ("DiscoverNotifier", true, app, "app-org.kde.discover.notifier@autostart.service"),
            ("speech-dispatcher", true, app, "speech-dispatcher.service"),
            // Hyprland starts programs as its own children.
            ("firefox", true, "session-3.scope", "session-3.scope"),
        ] {
            assert_eq!(stays(&p(name, known, slice, unit)), None, "{name}");
        }
    }

    #[test]
    fn a_good_name_in_the_right_place_is_not_enough() {
        // Not from THORNS: neither the name nor the place helps.
        assert_eq!(stays(&p("pipewire", false, "session.slice", "pipewire.service")), None);
        assert_eq!(stays(&p("kwin_wayland", false, "session.slice", "x.service")), None);
        // A script is a program of its own, whoever runs it.
        let script = Program { script: Some(true), ..p("bash", true, "session.slice", "evil.service") };
        assert_eq!(stays(&script), None);
        // The desktop of a generation that is gone: better on than locked in.
        let gone = Program { old: true, ..p("plasmashell", false, "session.slice", "plasma-plasmashell.service") };
        assert!(stays(&gone).is_some());
        assert_eq!(stays(&Program { name: "firefox".into(), ..gone }), None);
        // Terminals: the shell stays, what ran in it stops, what is typed now goes.
        let shell = Program { script: Some(false), ..p("zsh", true, "app.slice", "kitty-1-0.scope") };
        assert_eq!(stays(&shell), Some("shell"));
        let tool = p("nano", true, "app.slice", "kitty-1-0.scope");
        assert_eq!(stays(&tool), None);
        assert!(stays(&Program { typed: true, ..tool }).is_some());
        assert!(stays(&Program { typed: true, ..script.clone() }).is_some());
        assert_eq!(stays(&Program { typed: true, ..p("x", false, "app.slice", "kitty-1-0.scope") }), None);
        assert!(stays(&Program { caller: true, ..script }).is_some());
    }

    #[test]
    fn knows_whose_program_it_is() {
        let me = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope";
        assert!(of_a_user(&[1000; 4], me) && of_a_user(&[1000; 4], ""));
        assert!(of_a_user(&[100_999; 4], me)); // inside a container of the user
        assert!(!of_a_user(&[1000, 0, 0, 0], me) && !of_a_user(&[], me)); // sudo
        assert!(!of_a_user(&[30_001; 4], "0::/system.slice/nix-daemon.service"));
        assert!(!of_a_user(&[175; 4], "0::/user.slice/user-175.slice/session-1.scope")); // the login screen
        let me = std::process::id() as i32;
        assert!(genuine(me, &std::env::current_exe().unwrap()));
    }

    #[test]
    fn reads_where_a_program_lives() {
        let u = "0::/user.slice/user-1000.slice/user@1000.service";
        assert_eq!(place(&format!("{u}/session.slice/pipewire.service\n")), ("session.slice".into(), "pipewire.service".into()));
        assert_eq!(place(&format!("{u}/app.slice/app-firefox@a.service")).1, "app-firefox@a.service");
        assert_eq!(place(&format!("{u}/init.scope")), (String::new(), "init.scope".into()));
        assert_eq!(place("0::/user.slice/user-1000.slice/session-2.scope").0, "session-2.scope");
        assert_eq!(place(""), (String::new(), String::new()));
    }

    #[test]
    fn reads_the_tables_of_the_kernel() {
        assert_eq!(address("0100007F:0050").unwrap().to_string(), "127.0.0.1:80");
        assert_eq!(address("00000000000000000000000001000000:01BB").unwrap().to_string(), "[::1]:443");
        assert_eq!(address("0000000000000000FFFF00000100007F:0016").unwrap().to_string(), "127.0.0.1:22");
        assert!(address("xx:1").is_none() && address("0100007F").is_none() && address("ü100007F:0050").is_none());
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1\n\
             1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12 1\n\
             2: 6401A8C0:9C40 22D8B85D:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 13 1\n\
             3: 0100007F:9C41 0100007F:0277 01 00000000:00000000 00:00000000 00000000  1000        0 14 1\n broken";
        assert_eq!(sockets("tcp", table), [(12, "tcp port 22".into(), true), (13, "tcp 93.184.216.34:443".into(), false)]);
    }

    #[test]
    fn sees_its_own_connection() {
        // A listener that is not only for this computer.
        let l = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let me = std::process::id() as i32;
        assert!(talks().iter().any(|t| t.pid == me && t.waits && t.with == format!("tcp port {port}")));
        let many: Vec<Talk> =
            (0..5).map(|i| Talk { program: "a".into(), pid: i, with: format!("tcp 1.1.1.{i}:1"), waits: false }).collect();
        assert_eq!(talk_lines(&many, false, 2), [format!("{:<16} tcp 1.1.1.0:1, tcp 1.1.1.1:1 and 3 more", "a")]);
        assert!(talk_lines(&many, true, 2).is_empty());
    }

    fn device(id: &str, classes: &[&str]) -> Device {
        Device { id: id.into(), name: id.into(), classes: classes.iter().map(|c| c.to_string()).collect(), path: format!("/sys/usb/{id}").into() }
    }

    #[test]
    fn the_system_disk_is_never_touched() {
        // The devices of THORNS, a stick, a stick behind a hub, and a phone.
        let all = || {
            vec![
                device("2-1", &["08"]), device("3-3", &["03"]), device("3-6", &["0e"]), device("3-10", &["bluetooth"]),
                device("1-2", &["08"]), device("1-3", &["09"]), device("1-3.1", &["08"]), device("1-4", &["06", "ff"]),
                device("1-5", &["01", "03"]), device("1-6", &["03", "08"]), device("1-7", &["e0"]), device("1-8", &[]),
            ]
        };
        let disk = |id: &str| PathBuf::from(format!("/sys/usb/{id}/{id}:1.0/host0/block/sda/sda2"));
        let held = [(disk("2-1"), "/".to_string()), (disk("1-2"), "/run/media/me/STICK".to_string())];
        let plan = usb_plan(all(), &held).unwrap();
        let ids = |l: &[Device]| l.iter().map(|d| d.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&plan.keep), ["2-1", "3-3", "3-10", "1-3", "1-5"]);
        assert_eq!(ids(&plan.cut), ["3-6", "1-3.1", "1-4", "1-6", "1-7", "1-8"]);
        assert_eq!((plan.drives.len(), plan.drives[0].0.id.as_str()), (1, "1-2"));
        // A disk that is used for anything but /run/media stays, also as swap.
        let held = [(disk("2-1"), "/".to_string()), (disk("1-2"), "swap".to_string())];
        assert!(ids(&usb_plan(all(), &held).unwrap().keep).contains(&"1-2".to_string()));
        // "2-1" is not the start of "2-10".
        let held = [(PathBuf::from("/sys/usb/2-10/x"), "/".to_string())];
        assert!(ids(&usb_plan(all(), &held).unwrap().cut).contains(&"2-1".to_string()));
        // Not found: hands off.
        assert_eq!(usb_plan(all(), &[(disk("1-2"), "/run/media/me/STICK".to_string())]), None);
        assert_eq!(usb_plan(all(), &[]), None);
    }

    #[test]
    fn reads_devices_from_the_kernel() {
        let bus = Paths::temp("usb").panic;
        let put = |p: &str, v: &str| {
            let p = bus.join(p);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, v).unwrap();
        };
        put("usb1/authorized", "1\n");
        put("1-1/authorized", "1\n");
        put("1-1/product", "USB webcam\n");
        put("1-1:1.0/bInterfaceClass", "0e\n");
        put("1-1:1.1/bInterfaceClass", "0e\n");
        put("1-2/authorized", "0\n");
        put("1-10/authorized", "1\n");
        for (f, v) in [("bInterfaceClass", "e0"), ("bInterfaceSubClass", "01"), ("bInterfaceProtocol", "01")] {
            put(&format!("1-10:1.0/{f}"), v);
        }
        put("1-3/authorized", "1\n");
        put("1-3/bDeviceClass", "ff\n");
        let list = devices(&bus);
        let short: Vec<(&str, &str, bool)> = list.iter().map(|d| (d.id.as_str(), d.name.as_str(), d.is_needed())).collect();
        assert_eq!(short, [("1-1", "USB webcam", false), ("1-10", "without a name", true), ("1-3", "without a name", false)]);
        assert_eq!(list[0].classes, ["0e"]);
    }

    #[test]
    fn finds_the_disk_of_the_root_folder() {
        // Every computer has one; in a container it can be an overlay.
        let m = mounts();
        assert!(m.iter().all(|(s, at)| s.starts_with("/dev") && !at.is_empty()), "{m:?}");
        if let Some((source, _)) = m.iter().find(|(s, at)| at == "/" && s.exists()) {
            assert!(!disks(source).is_empty());
        }
        assert!(disks(Path::new("/no/such")).is_empty());
    }

    #[test]
    fn follows_the_parents() {
        let all = HashMap::from([(5, 4), (4, 3), (3, 1), (9, 9)]);
        assert_eq!(ancestors(5, &all), [5, 4, 3]);
        assert_eq!(ancestors(9, &all), [9]); // never in circles
        assert_eq!(ancestors(77, &all), [77]);
        assert!(ticks() > 0);
    }

    #[test]
    fn a_tool_that_hangs_is_given_up() {
        assert_eq!(tool(Command::new("echo").arg("hi"), 5).unwrap(), "hi");
        assert!(tool(&mut Command::new("false"), 5).is_err() && tool(&mut Command::new("/no/such"), 5).is_err());
        assert!(tool(Command::new("sleep").arg("60"), 1).unwrap_err().to_string().contains("too long"));
    }

    #[test]
    fn the_report_is_kept_and_old_ones_go() {
        let paths = Paths::temp("panic-report");
        let text = report(0, &[], &Look { all: Vec::new() }, None, &["x".into()]);
        assert!(text.contains("TALKED TO THE INTERNET WHEN IT BEGAN\n  nobody") && text.contains("DID NOT WORK\n  x"));
        for day in 0..25 {
            write_report(&paths, 86_400 * (day + 1), &text).unwrap();
        }
        let left: Vec<_> = fs::read_dir(&paths.reports).unwrap().flatten().collect();
        assert_eq!(left.len(), 20);
        let twice = [0, 1].map(|_| write_report(&paths, 86_400 * 25, &text).unwrap());
        assert!(twice[0] != twice[1] && twice[0].to_string_lossy().ends_with("_2.txt"));
    }
}
