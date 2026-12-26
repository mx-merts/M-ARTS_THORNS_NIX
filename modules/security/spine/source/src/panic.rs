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
//! Then every single file is read (sweep.rs, a service of its own), and a program goes
//! on when everything that belongs to it is clean. The internet comes back with the
//! first one, and only for those that go on. What was found, or cannot be looked into,
//! stays shut until the user has decided.
//!
//! A new program is stopped before its first step (catch.rs): however short it lives,
//! it does not run unseen. Whether it may go on is decided right after.
//!
//! Not stopped: the desktop, terminals, sound, and what is typed after PANIC began.
//! Neither a name nor a place is enough for that (who.rs): the program has to come
//! from a generation of THORNS, and THORNS or the hand of the user has to have started
//! it. A program with a window is read first, also when it is typed. The system disk is
//! never touched; if it cannot be found, no USB is.
//!
//! Where it ends: what the scanners read and find nothing in may go on. A program that
//! was taken over in its memory BEFORE PANIC, without a file, looks like itself. And
//! whoever is root already can end all of this.
//!
//! Only the user ends it (SPINE HOLD). The file /var/lib/spine/panic-on says that it
//! is wanted, so it goes on after a restart of the computer as well: held before the
//! network comes up.
//!
//! And if somebody ends SPINE on purpose, or makes it crash? What it holds is held by
//! the kernel, not by this program: stopped programs stay stopped, the firewall and
//! USB stay closed. systemd starts it again after a second, as often as it takes, and
//! it goes on where it was. It never opens by itself: "crash it a few times" must
//! not be the key.
//!
//! The way out must not depend on this program either. Everything that has to be
//! undone is written to /run/spine/panic BEFORE it is done, and a small script
//! (panic.nix) undoes it.

use crate::catch;
use crate::cli::Paint;
use crate::decide;
use crate::event::Hub;
use crate::freeze::{self, package, proc_file, Proc, Stopped, KEEP};
use crate::gate::{program_of, tell_systemd};
use crate::mode::{self, Mode};
use crate::paths::Paths;
use crate::screen::{self, Act, End, Now};
use crate::skin::{self, Tunnel};
use crate::util::{self, printable};
use crate::who::{self, named_files, runs_others, Rules};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Needed by the desktop, next to `KEEP`.
const HELPERS: [&str; 44] = [
    "kitten", "ksecretd", "kwalletd6", "dconf-service", "at-spi2-registryd", "at-spi-bus-launcher", "dbus-broker-launch",
    "dbus-daemon", "xdg-desktop-portal", "xdg-desktop-portal-gtk", "xdg-desktop-portal-kde", "xdg-desktop-portal-hyprland",
    // These hold folders in /run/user: whoever looks into one would hang too.
    "xdg-document-portal", "xdg-permission-store", "gvfsd", "gvfsd-fuse",
    "polkit-kde-authentication-agent-1", "Xwayland", "xsettingsd", "hyprlock", "hypridle", "fcitx5", "ibus-daemon", "spine",
    "SKIN", "systemd-executor", "notify-send",
    // Plasma, also when its services should once be written down somewhere else. The
    // first one is the lock screen: without it nobody comes back in.
    "kscreenlocker_greet", "kwin_wayland_wrapper", "plasma_session", "ksplashqml", "kglobalacceld", "org_kde_powerdevil",
    "kactivitymanagerd", "kcminit", "kcminit_startup", "kscreen_backend_launcher", "kscreen_osd_service", "gmenudbusmenuproxy",
    "xembedsniproxy", "kioworker", "kiod6", "xkbcomp", "xrdb",
];
/// Without these nobody could see or end it. If the desktop that runs belongs to
/// a generation that has been deleted meanwhile, they stay by name.
const CORE: [&str; 9] = [
    "systemd", "plasmashell", "kwin_wayland", "startplasma-wayland", "ksmserver", "Hyprland", "quickshell", "kitty",
    "dbus-broker",
];
/// So many stopped programs may one other have started before it has to wait as well.
const CROWD: usize = 40;
/// How often new programs are looked for.
const ROUND: Duration = Duration::from_secs(1);
/// These bring the internet to a program: the tunnel, names, the network itself.
const NETWORK: [&str; 5] = [
    "/system.slice/cloudflare-warp.service", "/system.slice/dnscrypt-proxy.service", "/system.slice/systemd-resolved.service",
    "/system.slice/NetworkManager.service", "/system.slice/systemd-timesyncd.service",
];
/// Everything that belongs to it was read, and nothing was found.
const EXAMINED: &str = "was read";

/// The tunnel (WARP) always keeps its line, or it would not stand when somebody needs it.
/// Nothing can use it: what a program sends into the tunnel is stopped here as well.
///
/// `there`: the groups of `NETWORK` that exist. `sets`: the addresses of WARP (skin.rs).
/// `network`: a program was read and may talk soon, so names have to work.
/// `open`: groups of programs that may talk. Without any, nobody may.
fn firewall(there: &[&str], sets: &[(String, String)], network: bool, open: &BTreeSet<String>) -> String {
    let group = |g: &str, more: &str| {
        let g = g.trim_start_matches('/');
        format!("    socket cgroupv2 level {} \"{g}\" {more}accept\n", g.split('/').count())
    };
    const ANSWER: &str = "ct state established,related ";
    let (mut lists, mut out, mut back) = (String::new(), String::new(), String::new());
    for g in there.iter().filter(|g| network || **g == NETWORK[0]) {
        out += &group(g, "");
        back += &group(g, ANSWER);
    }
    for (name, line) in sets {
        let (family, port) = (if name.ends_with('6') { "ip6" } else { "ip" }, if name == "warpcheck4" { "tcp dport 80 " } else { "" });
        lists += &format!("  {line}\n");
        out += &format!("    meta skuid 0 {family} daddr @{name} {port}accept\n");
        back += &format!("    {family} saddr @{name} {ANSWER}accept\n");
    }
    out.extend(open.iter().map(|g| group(g, "")));
    // Neighbours in the own network, which IPv6 asks for by itself.
    out += "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept\n";
    if !open.is_empty() {
        back = format!("    {ANSWER}accept\n");
    }
    back += "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n";
    format!(
        "table inet spine_panic
delete table inet spine_panic
table inet spine_panic {{
  counter tried {{ }}
{lists}  chain out {{
    type filter hook output priority filter; policy drop;
    oifname \"lo\" accept
{out}    counter name tried reject with icmpx admin-prohibited
  }}
  chain in {{
    type filter hook input priority filter; policy drop;
    iifname \"lo\" accept
{back}  }}
  chain routed {{
    type filter hook forward priority filter; policy drop;
  }}
}}
"
    )
}

/// The name of a group goes into the rules above, and a user can choose it.
fn plain(group: &str) -> bool {
    group.starts_with("/user.slice/") && group.len() < 200 && group.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-@:\\".contains(&b))
}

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
    /// Its group, as a folder below /sys/fs/cgroup.
    group: String,
    /// See `Proc::script`: None = no interpreter, Some(false) = somebody types.
    script: Option<bool>,
    /// The command that started PANIC, and what that was started from.
    caller: bool,
    /// Typed after PANIC began, in the front of a real terminal, and nothing that has
    /// to be read before (who.rs).
    typed: bool,
    /// An interpreter without a script: somebody types into it, and into a real terminal.
    hand: bool,
    /// Belongs to a service of THORNS that nobody has changed.
    service: bool,
    /// A small service of THORNS itself, like NERV (who.rs).
    ours: bool,
    /// Reads the services of the user again, for his systemd.
    generator: bool,
    /// Was told to run something that does not come from THORNS.
    told: bool,
    /// Its surroundings make it load foreign code.
    loads: bool,
    /// Runs others, or code without a file of its own.
    runner: bool,
    /// The program it is a part of: "firefox" for all twelve processes of it.
    program: String,
    /// Read, and clean.
    cleared: bool,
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
    let examined = p.cleared.then_some(EXAMINED);
    if !p.known {
        return examined;
    }
    // Without these nobody sees anything. What they load is read like everything else.
    if p.loads && !(p.service && CORE.contains(&name)) {
        return examined;
    }
    if (KEEP.contains(&name) || HELPERS.contains(&name)) && !p.told {
        return Some("desktop");
    }
    if p.generator {
        return Some("desktop");
    }
    if p.ours && !p.loads {
        return Some("part of THORNS");
    }
    if p.script == Some(false) {
        return if p.hand { Some("shell") } else { examined };
    }
    // systemd puts what a session needs into session.slice, programs into app.slice.
    // Plasma's own services in background.slice belong to it too. Everybody can put
    // something there, so it has to be a service that THORNS has written down.
    let place = p.slice == "session.slice" || (p.slice == "background.slice" && p.unit.starts_with("plasma-"));
    if place && p.service && !p.runner && p.script.is_none() {
        return Some("desktop");
    }
    p.typed.then_some("typed just now").or(examined)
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

/// All packages of all generations, as Nix knows them. "" = it does not answer.
fn packages() -> String {
    let old = fs::read_dir("/nix/var/nix/profiles").into_iter().flatten().flatten().map(|e| e.path());
    let old = old.filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("system-")));
    let all = ["/run/current-system", "/run/booted-system"].iter().map(PathBuf::from).chain(old).filter(|p| p.exists());
    tool(Command::new("nix-store").arg("-qR").args(all), 15).unwrap_or_default()
}

/// Is its path the truth? With a view of the folders of its own (bubblewrap) a
/// program can put any file at any path. Then it has to be the same file here.
fn genuine(pid: i32, exe: &Path) -> bool {
    let id = |p: &Path| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    !own_view(pid) || id(exe).is_some_and(|i| Some(i) == id(Path::new(&format!("/proc/{pid}/exe"))))
}

/// Does it see other folders than the rest of the computer (Flatpak, bubblewrap)?
pub fn own_view(pid: i32) -> bool {
    let link = |f: &str| fs::read_link(format!("/proc/{f}/ns/mnt")).ok();
    let own = link(&pid.to_string());
    own.is_none() || own != link("1")
}

/// What exactly runs here: the program it belongs to, its file as it is now, and for
/// everything that runs others also its order and the script in it. Only what was read may
/// go on, so a new file or another script has a ticket nobody knows. (All other files an
/// order names are read as well, sweep.rs, but they may come and go: what it writes to.)
pub fn ticket(program: &str, p: &Proc) -> String {
    let mut h = Sha256::new();
    let mut add = |s: &str| {
        h.update((s.len() as u64).to_le_bytes());
        h.update(s);
    };
    let file = |f: String| fs::metadata(f).ok();
    let whole = |m: &fs::Metadata| format!("{} {} {} {} {}", m.dev(), m.ino(), m.size(), m.mtime_nsec(), m.ctime_nsec());
    add(program);
    add(&p.exe().unwrap_or_default().to_string_lossy());
    add(&file(format!("/proc/{}/exe", p.pid)).as_ref().map(whole).unwrap_or_default());
    add(&who::surroundings(&who::environ(p.pid)));
    if runs_others(p) {
        add(&p.args().join("\0"));
        if let Some(f) = named_files(p).first() {
            add(&file(format!("/proc/{}/root{}", p.pid, f.display())).as_ref().map(whole).unwrap_or_default());
        }
    }
    h.finalize()[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// A desktop that is just starting needs scripts of THORNS that are stopped later:
/// without them it would never come up. So only while somebody logs in during
/// PANIC, until the panel has been there for 5 seconds, and for 90 at the most.
/// `oldest`, `panel`: when their first program and the panel started.
fn arriving(began: u64, oldest: Option<u64>, panel: Option<u64>, now: u64, second: u64) -> bool {
    let young = |t: u64, seconds: u64| now.saturating_sub(t) < seconds * second;
    began > 0 && oldest.is_some_and(|o| o >= began && young(o, 90)) && panel.is_none_or(|p| young(p, 5))
}

/// Does it belong to somebody who logs in? Containers use numbers of their own,
/// but they run in the user's part of the tree. SPINE's own services talk to the desktop
/// in the name of the user: to stop those would mean to wait for itself.
fn of_a_user(uids: &[u32], cgroup: &str) -> bool {
    let own = cgroup.lines().any(|l| l.starts_with("0::/system.slice/spine-") && l.ends_with(".service"));
    !own && !uids.is_empty() && !uids.contains(&0) && (uids.iter().all(|u| PERSON.contains(u)) || part_of_a_person(cgroup))
}

pub fn is_a_users(p: &Proc) -> bool {
    of_a_user(&p.uids, &proc_file(p.pid, "cgroup").unwrap_or_default())
}

/// From 30001 on: builders of Nix, services. Below 1000: the login screen (sddm).
const PERSON: std::ops::Range<u32> = 1000..30_000;

fn part_of_a_person(cgroup: &str) -> bool {
    cgroup.split("/user-").nth(1).and_then(|r| r.split('.').next()?.parse::<u32>().ok()).is_some_and(|u| PERSON.contains(&u))
}

const USB: &str = "/sys/bus/usb/devices";

/// Every process of the users of this computer, with the reason why it stays.
struct Look {
    all: Vec<(Proc, Program, Option<&'static str>)>,
    /// Programs of root and of services: not looked at, but they are there.
    system: usize,
}

fn ancestors(of: i32, all: &HashMap<i32, i32>) -> Vec<i32> {
    let mut list = vec![of];
    while let Some(parent) = all.get(&list[list.len() - 1]).filter(|p| **p > 1 && !list.contains(p)) {
        list.push(*parent);
    }
    list
}

/// The unit of /proc/<pid>/stat: how many of them make a second.
pub fn hz() -> u64 {
    // SAFETY: sysconf has no preconditions.
    unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64
}

/// Time since the boot in that unit.
pub fn ticks() -> u64 {
    let up = fs::read_to_string("/proc/uptime").unwrap_or_default();
    (up.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0) * hz() as f64) as u64
}

/// The command that asked for PANIC. A number alone could be another program later
/// (PANIC can last for days), so the time it was started belongs to it.
#[derive(Default, Debug, PartialEq)]
struct Caller {
    /// It and everything it was started from, up to the desktop: all of it stays.
    chain: BTreeMap<i32, u64>,
    /// Only up to the shell somebody types into. What starts from here is typed;
    /// what starts from the desktop above it (systemd, the menu) is not.
    hand: BTreeSet<i32>,
}

/// `chain`: (pid, name, `Proc::script`) from the command upwards.
fn hand(chain: &[(i32, String, Option<bool>)]) -> BTreeSet<i32> {
    let desktop = |(_, name, _): &&(i32, String, Option<bool>)| !KEEP.contains(&name.as_str()) && !HELPERS.contains(&name.as_str());
    // The command itself is called "spine" as well.
    let own = chain.iter().take(1).chain(chain.iter().skip(1).take_while(desktop));
    let shell = chain.iter().position(|(_, _, script)| *script == Some(false)).unwrap_or(chain.len());
    own.take(shell + 1).map(|(pid, ..)| *pid).collect()
}

impl Caller {
    fn of(pid: i32) -> Caller {
        if pid <= 1 {
            return Caller::default();
        }
        let procs = freeze::everybody();
        let parents: HashMap<i32, i32> = procs.iter().map(|p| (p.pid, p.parent)).collect();
        let find = |pid: i32| procs.iter().find(|p| p.pid == pid);
        let one = |pid: i32| (pid, program_of(pid), find(pid).and_then(Proc::script));
        let chain: Vec<_> = ancestors(pid, &parents).into_iter().map(one).collect();
        Caller { hand: hand(&chain), chain: chain.iter().filter_map(|(pid, ..)| Some((*pid, find(*pid)?.start))).collect() }
    }

    fn has(&self, p: &Proc) -> bool {
        self.chain.get(&p.pid) == Some(&p.start)
    }

    /// Kept in a file: SPINE may be ended and has to know its terminal again.
    fn to_text(&self) -> String {
        self.chain.iter().map(|(pid, start)| format!("{pid} {start} {}\n", if self.hand.contains(pid) { "hand" } else { "desktop" })).collect()
    }

    fn from_text(text: &str) -> Caller {
        let mut c = Caller::default();
        for l in text.lines() {
            let f: Vec<&str> = l.split(' ').collect();
            if let [Ok(pid), Ok(start)] = [f[0].parse::<u64>(), f.get(1).unwrap_or(&"").parse::<u64>()] {
                c.chain.insert(pid as i32, start);
                if f.get(2) == Some(&"hand") {
                    c.hand.insert(pid as i32);
                }
            }
        }
        c
    }
}

impl Look {
    /// `rules.began`: when PANIC began; 0 = not yet.
    /// `cleared`: what was read and is clean.
    fn now(rules: &Rules, caller: &Caller, cleared: &Cleared) -> Look {
        let (mut system, began) = (0, rules.began);
        let procs: Vec<Proc> = freeze::everybody().into_iter().filter(|p| p.pid > 1 && !p.dead()).collect();
        let parents: HashMap<i32, i32> = procs.iter().map(|p| (p.pid, p.parent)).collect();
        let by_pid: HashMap<i32, Proc> = procs.iter().map(|p| (p.pid, p.clone())).collect();
        let chain = |pid: i32| -> Vec<Proc> { ancestors(pid, &parents).iter().filter_map(|p| by_pid.get(p).cloned()).collect() };
        // `SPINE PANIC | tee x`: tee starts a moment BEFORE it, but in the same group.
        // Only in that one: what a shell started before is no part of it.
        let command = procs.iter().filter(|p| caller.hand.contains(&p.pid) && caller.has(p) && p.script() != Some(false));
        let groups: HashSet<i32> = command.map(|p| p.group).filter(|g| *g > 1).collect();
        let (me, now, second) = (std::process::id() as i32, ticks(), hz());
        let mut all: Vec<(Proc, Program, Option<&'static str>)> = Vec::new();
        for p in procs.into_iter().filter(|p| p.pid != me) {
            let cgroup = proc_file(p.pid, "cgroup").unwrap_or_default();
            if !of_a_user(&p.uids, &cgroup) {
                system += usize::from(p.exe().is_some()); // not the kernel's own threads
                continue;
            }
            let Some(exe) = p.exe() else { continue };
            let (slice, unit) = place(&cgroup);
            let environ = who::environ(p.pid);
            let real = (package(&exe).is_some() || who::is_wrapper(&exe)) && genuine(p.pid, &exe);
            let known = real && rules.has(&exe);
            let runner = runs_others(&p);
            let loads = known && !who::foreign_code(rules, &environ, runner || p.script().is_some()).is_empty();
            let uid = p.uids.first().copied().unwrap_or(0);
            let service = known && matches!(slice.as_str(), "session.slice" | "background.slice") && who::thorns_unit(rules, &unit, uid);
            let generator = known && !loads && who::is_generator(rules, &unit, &p);
            let what = Program {
                name: program_of(p.pid),
                // Foreign code from the first moment on: it is not what its file says.
                known: known && !(loads && who::preloaded(&environ)),
                old: real && !loads,
                script: p.script(),
                caller: caller.has(&p),
                runner,
                service,
                ours: known && who::is_ours(rules, &unit, uid, &p),
                generator,
                loads,
                slice,
                unit,
                group: cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("").to_string(),
                ..Program::default()
            };
            all.push((p, what, None));
        }
        if all.iter().any(|(_, w, _)| w.known && matches!(w.name.as_str(), "kwin_wayland" | "Hyprland")) {
            all.iter_mut().for_each(|(_, w, _)| w.old = false);
        }
        for (p, w, why) in &mut all {
            w.told = w.known && (KEEP.contains(&w.name.as_str()) || HELPERS.contains(&w.name.as_str())) && who::told_foreign(rules, p);
            w.hand = w.known && w.script == Some(false) && who::is_shell(&chain(p.pid), rules, now, second);
            *why = stays(w);
        }
        // What is typed now has to work: `SPINE`, `ls`, an editor.
        if began > 0 {
            for (p, what, why) in all.iter_mut().filter(|(_, w, why)| why.is_none() && w.known) {
                let typed = groups.contains(&p.group) || who::is_typed(&chain(p.pid), rules, now, second);
                what.typed = typed && who::may_be_typed(rules, p);
                *why = stays(what);
            }
            let panel = |(_, w, _): &&(Proc, Program, Option<&'static str>)| w.known && matches!(w.name.as_str(), "plasmashell" | "quickshell");
            let (oldest, panel) = (all.iter().map(|(p, ..)| p.start).min(), all.iter().find(panel).map(|(p, ..)| p.start));
            if arriving(began, oldest, panel, now, second) {
                for (p, what, why) in all.iter_mut().filter(|(_, w, why)| why.is_none() && w.known && !w.loads && !w.unit.starts_with("app-")) {
                    // Not what a user has written into the start of his desktop himself.
                    let uid = p.uids.first().copied().unwrap_or(0);
                    if (what.runner && who::told_foreign(rules, p)) || !who::own_unit(rules, &what.unit, uid).is_empty() {
                        continue;
                    }
                    *why = Some("desktop is starting");
                    what.typed = false;
                }
            }
        }
        name_programs(&mut all, &parents);
        let read = cleared.these(&all);
        for ((_, what, why), read) in all.iter_mut().zip(read).filter(|((_, _, why), _)| why.is_none()) {
            what.cleared = read;
            *why = stays(what);
        }
        // Starts one program after the other that has to stop, and does not mind: soon
        // there would be thousands. It waits too, until they may go on.
        let mut crowd: HashMap<i32, usize> = HashMap::new();
        all.iter().filter(|(_, _, why)| why.is_none()).for_each(|(p, ..)| *crowd.entry(p.parent).or_default() += 1);
        for (_, _, why) in all.iter_mut().filter(|(p, _, why)| matches!(why, Some("shell" | "typed just now" | EXAMINED)) && crowd.get(&p.pid).is_some_and(|n| *n > CROWD)) {
            *why = None;
        }
        Look { all, system }
    }

    /// The same look, now that the packages of THORNS are known: who is not from
    /// there was let through too easily.
    fn again(look: Look, rules: &Rules) -> Look {
        let system = look.system;
        let all = look.all.into_iter().map(|(p, mut w, why)| {
            w.known &= p.exe().is_some_and(|e| rules.has(&e));
            let why = if why.is_none() { None } else { stays(&w) };
            (p, w, why)
        });
        Look { all: all.collect(), system }
    }

    fn count(&self, stopped: bool) -> usize {
        self.all.iter().filter(|(_, _, why)| why.is_none() == stopped).count()
    }

    /// [name, processes, where it comes from] of what is stopped, biggest first.
    fn frozen(&self) -> Vec<Value> {
        let mut n: BTreeMap<(String, String), usize> = BTreeMap::new();
        for (p, w, _) in self.all.iter().filter(|(_, _, why)| why.is_none()) {
            *n.entry((w.program.clone(), origin(p, w))).or_default() += 1;
        }
        let mut n: Vec<_> = n.into_iter().collect();
        n.sort_by_key(|((name, _), n)| (std::cmp::Reverse(*n), name.to_lowercase()));
        n.into_iter().map(|((name, from), n)| json!([name, n, from])).collect()
    }

    /// [why, [names]] of what goes on.
    fn goes(&self) -> Vec<Value> {
        let mut by: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
        for (_, w, why) in &self.all {
            if let Some(why) = why {
                *by.entry(why).or_default().entry(if *why == EXAMINED { &w.program } else { &w.name }).or_default() += 1;
            }
        }
        let name = |(name, n): (&&str, &usize)| if *n > 1 { format!("{name} ({n})") } else { name.to_string() };
        by.iter().map(|(why, names)| json!([why, names.iter().map(name).collect::<Vec<_>>()])).collect()
    }
}

/// Firefox can start qBittorrent, and both are then in one unit. So whoever hangs on
/// the first process of a unit has the name of the unit, everybody else has the name
/// of the one at the top of the own family. A Flatpak is always one program.
fn name_programs(all: &mut [(Proc, Program, Option<&'static str>)], parents: &HashMap<i32, i32>) {
    let places: HashMap<i32, usize> = all.iter().enumerate().map(|(i, (p, ..))| (p.pid, i)).collect();
    let free = |i: usize| all[i].2.is_none();
    let top = |i: usize| {
        let mut at = i;
        for _ in 0..200 {
            match parents.get(&all[at].0.pid).and_then(|p| places.get(p)) {
                Some(up) if free(*up) && *up != at && all[*up].1.unit == all[i].1.unit => at = *up,
                _ => break,
            }
        }
        at
    };
    let mut first: HashMap<&str, (u64, i32)> = HashMap::new();
    for (p, w, _) in all.iter() {
        let e = first.entry(&w.unit).or_insert((p.start, p.pid));
        *e = (*e).min((p.start, p.pid));
    }
    let names: Vec<String> = (0..all.len())
        .map(|i| {
            let (at, w) = (top(i), &all[i].1);
            let is_first = first.get(w.unit.as_str()).is_some_and(|f| *f == (all[at].0.start, all[at].0.pid));
            if w.unit.starts_with("app-flatpak-") || is_first { title(w) } else { all[at].1.name.clone() }
        })
        .collect();
    all.iter_mut().zip(names).for_each(|((_, w, _), n)| w.program = n);
}

/// The program a process belongs to, as systemd knows it:
/// "app-flatpak-net.lutris.Lutris-12.scope" -> "net.lutris.Lutris".
fn title(w: &Program) -> String {
    let unit = w.unit.replace("\\x2d", "-");
    let Some((stem, kind)) = unit.rsplit_once('.') else { return w.name.clone() };
    let stem = if let Some(app) = stem.strip_prefix("app-") {
        let app = app.strip_prefix("flatpak-").unwrap_or(app).split('@').next().unwrap_or(app);
        match (kind, app.rsplit_once('-')) {
            ("scope", Some((name, number))) if number.bytes().all(|b| b.is_ascii_digit()) => name,
            _ => app,
        }
    } else if kind == "service" {
        let stem = stem.split('@').next().unwrap_or(stem);
        // "dbus-:1.2-org.kde.kwalletd6": asked for over D-Bus.
        stem.strip_prefix("dbus-:").and_then(|s| s.split_once('-')).map_or(stem, |(_, s)| s)
    } else {
        "" // a terminal, a login: many programs in one
    };
    if stem.is_empty() || matches!(stem, "user" | "init") { w.name.clone() } else { stem.to_string() }
}

/// Where a program comes from.
fn origin(p: &Proc, w: &Program) -> String {
    if w.unit.starts_with("app-flatpak-") {
        return "Flatpak".into();
    }
    if w.known {
        return "THORNS".into();
    }
    let exe = p.exe().unwrap_or_default();
    if package(&exe).is_some() {
        return "Nix, but not THORNS".into();
    }
    let dir = exe.parent().unwrap_or(&exe).to_string_lossy().into_owned();
    match dir.strip_prefix("/home/").and_then(|r| r.split_once('/')) {
        Some((_, rest)) => format!("~/{rest}"),
        None => dir,
    }
}

/// One program in one line: "bash  /home/me/x.sh  (started by systemd)".
fn describe(p: &Proc, w: &Program) -> String {
    let own = p.exe().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
    // Of an interpreter the script matters. Only the first word: more could be
    // private.
    let first = p.args().into_iter().find(|a| !a.is_empty() && !a.starts_with('-'));
    let what = if w.script.is_some() { first.map(|a| a.chars().take(100).collect()) } else { None }.unwrap_or(own);
    let parent = if p.parent > 1 { program_of(p.parent) } else { "systemd".into() };
    printable(&format!("{}  {what}  (started by {parent})", w.name)).replace('\n', " ")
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

/// [program, [with whom]], for the screen and the report.
fn talk_list(all: &[Talk], waits: bool, most: usize) -> Vec<Value> {
    let mut by: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for t in all.iter().filter(|t| t.waits == waits) {
        by.entry(&t.program).or_default().insert(&t.with);
    }
    let one = |(who, with): (&&str, &BTreeSet<&str>)| {
        let mut shown: Vec<String> = with.iter().take(most).map(|w| w.to_string()).collect();
        if with.len() > most {
            shown.push(format!("and {} more", with.len() - most));
        }
        json!([who, shown])
    };
    by.iter().map(one).collect()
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

/// "08" -> "disk"
fn kind(d: &Device) -> String {
    let word = |c: &String| match c.as_str() {
        "01" => "sound",
        "02" | "0a" => "modem, network",
        "03" => "mouse, keyboard",
        "06" => "camera, phone",
        "07" => "printer",
        "08" => "disk",
        "09" => "hub",
        "0b" => "card reader",
        "0e" => "webcam",
        "bluetooth" => "Bluetooth",
        "e0" => "radio, network",
        "ff" => "says nothing about itself",
        _ => "other",
    };
    d.classes.iter().map(word).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(" + ")
}

/// Devices the kernel has refused: they are there, but switched off.
fn refused(bus: &Path) -> Vec<(String, String)> {
    let ids = fs::read_dir(bus).into_iter().flatten().flatten().filter(|e| read(e.path().join("authorized")) == "0");
    let one = |e: fs::DirEntry| {
        let name = [read(e.path().join("manufacturer")), read(e.path().join("product"))].join(" ");
        (e.file_name().to_string_lossy().into_owned(), if name.trim().is_empty() { "without a name".into() } else { printable(name.trim()) })
    };
    ids.map(one).collect()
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
pub fn mounts() -> Vec<(PathBuf, String)> {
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
    usb_plan(devices(Path::new(USB)), &held)
}

// ---- the service

/// Runs a small tool; it may not take longer than `secs`.
fn tool(cmd: &mut Command, secs: u64) -> io::Result<String> {
    // busctl would report to systemd as if it were this service.
    let mut c = cmd.env_remove("NOTIFY_SOCKET").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    // Read on the side: a pipe that is full would stop the tool.
    let collect = |from: Option<Box<dyn Read + Send>>| {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut b = Vec::new();
            let _ = from.map(|mut f| f.read_to_end(&mut b));
            let _ = tx.send(String::from_utf8_lossy(&b).trim().to_string());
        });
        rx
    };
    let out = collect(c.stdout.take().map(|o| Box::new(o) as Box<dyn Read + Send>));
    let err = collect(c.stderr.take().map(|o| Box::new(o) as Box<dyn Read + Send>));
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        if let Some(status) = c.try_wait()? {
            let text = |rx: mpsc::Receiver<String>| rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
            return if status.success() { Ok(text(out)) } else { Err(io::Error::other(text(err))) };
        }
        thread::sleep(Duration::from_millis(5));
    }
    let _ = (c.kill(), c.wait());
    Err(io::Error::other("takes too long"))
}

/// Writes down what has to be undone, before it is done.
fn note(paths: &Paths, file: &str, line: &str) -> io::Result<()> {
    writeln!(OpenOptions::new().create(true).append(true).open(paths.panic.join(file))?, "{line}")
}

/// The internet, as it is now.
#[derive(Default)]
struct Line {
    /// The rules that hold, and which groups they were made for: a service that starts
    /// again has a new group with the old name.
    rules: Option<(String, Vec<u64>)>,
    /// The first program was read.
    network: bool,
    open: BTreeSet<String>,
    /// Why nobody may talk yet, although somebody was read.
    waits: Option<String>,
    trouble: String,
}

impl Line {
    /// Makes the rules fit. `read`: the groups of all programs that were read.
    /// Gives what is worth a line.
    fn follow(&mut self, paths: &Paths, read: BTreeSet<String>) -> Vec<String> {
        let mut lines = Vec::new();
        let network = self.network || !read.is_empty();
        let tunnel = if network { skin::tunnel(&paths.skin, util::now()) } else { Tunnel::Ready };
        let open = if tunnel == Tunnel::Ready { read } else { BTreeSet::new() };
        let there: Vec<(&str, u64)> = NETWORK.iter().filter_map(|g| Some((*g, fs::metadata(Path::new(GROUPS).join(&g[1..])).ok()?.ino()))).collect();
        let names: Vec<&str> = there.iter().map(|(g, _)| *g).collect();
        let now = (firewall(&names, &skin::warp_sets(&paths.skin), network, &open), there.iter().map(|(_, i)| *i).collect::<Vec<_>>());
        if self.rules.as_ref() != Some(&now) {
            // The lists of SKIN are a help, not a condition.
            if let Err(e) = cut_the_net(&now.0).or_else(|_| cut_the_net(&firewall(&names, &[], network, &open))) {
                if self.rules.is_none() {
                    // Whatever is wrong with the exceptions: first of all it has to be cut.
                    let bare = firewall(&[], &[], false, &BTreeSet::new());
                    self.rules = cut_the_net(&bare).is_ok().then(|| (bare, Vec::new()));
                }
                if e != self.trouble {
                    lines.push(format!("the rules for the internet could not be loaded: {}", e.lines().next().unwrap_or("")));
                    self.trouble = e;
                }
                return lines;
            }
            self.rules = Some(now);
            self.trouble.clear();
        }
        if network && !self.network {
            // SKIN looks at this one: from now on names and WARP have to work again.
            let _ = fs::write(paths.panic.join("net"), "");
            self.network = true;
        }
        let waits = if let Tunnel::Waits(why) = tunnel { Some(why) } else { None };
        match (&waits, self.waits.is_some()) {
            (Some(why), false) => lines.push(format!("the internet waits for the tunnel: {why}")),
            (None, true) => lines.push("the tunnel stands".into()),
            _ => {}
        }
        if self.open.is_empty() && !open.is_empty() {
            lines.push("opened the internet, only for programs that were read".into());
        }
        (self.waits, self.open) = (waits, open);
        lines
    }
}

fn cut_the_net(rules: &str) -> Result<(), String> {
    let load = |rules: &str| {
        let mut c = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
        c.stdin.take().map_or(Ok(()), |mut i| i.write_all(rules.as_bytes()))?;
        let out = c.wait_with_output()?;
        if out.status.success() { Ok(()) } else { Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_string())) }
    };
    // "reject" only makes commands give up at once; without it, it is cut as well.
    let plain: String = rules.lines().filter(|l| !l.contains("reject")).map(|l| format!("{l}\n")).collect();
    load(rules).or_else(|_| load(&plain)).map_err(|e| e.to_string())
}

/// How many packets wanted to go out? None = the table is gone.
fn attempts() -> Option<u64> {
    let text = tool(Command::new("nft").args(["list", "counter", "inet", "spine_panic", "tried"]), 5).ok()?;
    text.split_whitespace().skip_while(|w| *w != "packets").nth(1)?.parse().ok()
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
    note(paths, "users", &format!("{} {}", user.0, user.1)).map_err(|e| e.to_string())?;
    kwin_script(paths, user, "spine-panic", &format!(
        "const keep = {keep:?};\nfor (const w of workspace.windowList()) {{\n  \
         if (w.normalWindow && w.minimizable && !w.minimized && !w.skipSwitcher && !keep.includes(w.pid)) {{\n    \
         w.skipSwitcher = true;\n    w.minimized = true;\n  }}\n}}\n"
    ))
}

/// The same for the windows of these alone: a program that stops again. One that is
/// stopped does not read what the mouse does over it, and after a while the desktop
/// ends it for that.
fn hide_these(paths: &Paths, user: (u32, u32), of: &[i32]) -> Result<(), String> {
    note(paths, "users", &format!("{} {}", user.0, user.1)).map_err(|e| e.to_string())?;
    kwin_script(paths, user, "spine-panic", &format!(
        "const of = {of:?};\nfor (const w of workspace.windowList()) {{\n  \
         if (w.normalWindow && w.minimizable && !w.minimized && !w.skipSwitcher && of.includes(w.pid)) {{\n    \
         w.skipSwitcher = true;\n    w.minimized = true;\n  }}\n}}\n"
    ))
}

/// Brings back the windows of programs that go on.
fn show_windows(paths: &Paths, user: (u32, u32), of: &[i32]) -> Result<(), String> {
    kwin_script(paths, user, "spine-panic", &format!(
        "const of = {of:?};\nfor (const w of workspace.windowList()) {{\n  \
         if (w.normalWindow && w.minimized && w.skipSwitcher && of.includes(w.pid)) {{\n    \
         w.skipSwitcher = false;\n    w.minimized = false;\n  }}\n}}\n"
    ))
}

/// Windows of these processes, in the background and one after the other: a desktop that
/// hangs (its bus belongs to the user) must not keep PANIC from holding.
enum Windows {
    Show(Vec<i32>),
    Hide(Vec<i32>),
}

fn window_keeper(paths: &Paths) -> mpsc::Sender<Windows> {
    let (tx, rx) = mpsc::channel();
    let paths = paths.clone();
    thread::spawn(move || {
        for w in rx {
            for u in users() {
                let _ = match &w {
                    Windows::Show(of) => show_windows(&paths, u, of),
                    Windows::Hide(of) => hide_these(&paths, u, of),
                };
            }
        }
    });
    tx
}

/// `name`: two of them at the same time must not be in each other's way.
fn kwin_script(paths: &Paths, user: (u32, u32), name: &str, script: &str) -> Result<(), String> {
    let file = paths.panic.join(format!("{name}.js"));
    fs::write(&file, script).map_err(|e| e.to_string())?;
    let kwin = |args: &[&str]| {
        let mut c = Command::new("busctl");
        c.args(["--user", "--timeout=3", "--auto-start=no", "call", "org.kde.KWin"]).args(args);
        c.env("XDG_RUNTIME_DIR", format!("/run/user/{}", user.0)).env_remove("DBUS_SESSION_BUS_ADDRESS").uid(user.0).gid(user.1);
        tool(&mut c, 5).map_err(|e| e.to_string())
    };
    const ALL: [&str; 2] = ["/Scripting", "org.kde.kwin.Scripting"];
    // No desktop, or another one: this is where it ends.
    kwin(&[&ALL[..], &["unloadScript", "s", name]].concat())?;
    let id = kwin(&[&ALL[..], &["loadScript", "ss", &file.to_string_lossy(), name]].concat())?; // "i 7"
    let id = id.split_whitespace().nth(1).ok_or("KWin gave no number")?.to_string();
    kwin(&[&format!("/Scripting/Script{id}"), "org.kde.kwin.Script", "run"])?;
    let _ = kwin(&[&ALL[..], &["unloadScript", "s", name]].concat());
    Ok(())
}

/// `SPINE PANIC` or `SPINE PANIC LIVE`: a terminal that shows it.
fn is_screen(cmdline: &str) -> bool {
    let words: Vec<String> = cmdline.split('\0').filter(|w| !w.is_empty()).map(str::to_ascii_lowercase).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let spine = words.first().is_some_and(|w| w.rsplit('/').next() == Some("spine"));
    spine && matches!(words[1..], ["panic"] | ["panic", "live", ..])
}

/// For every screen the processes above it, the nearest first: one of them has the
/// window.
fn screens() -> Vec<Vec<i32>> {
    let all: HashMap<i32, i32> = freeze::everybody().into_iter().map(|p| (p.pid, p.parent)).collect();
    let above = |pid: i32| std::iter::successors(Some(pid), |p| all.get(p).copied().filter(|p| *p > 1)).take(30).collect();
    all.keys().filter(|p| is_screen(&proc_file(**p, "cmdline").unwrap_or_default())).map(|p| above(*p)).collect()
}

/// Something has to be decided: a sound, and the screen of PANIC in front of all other
/// windows. If nobody has it open, it opens.
fn call_the_user(paths: &Paths) {
    let start = |user: (u32, u32), unit: &str| {
        let mut c = Command::new("systemctl");
        c.args(["--user", "--no-block", "start", unit]);
        c.env("XDG_RUNTIME_DIR", format!("/run/user/{}", user.0)).env_remove("DBUS_SESSION_BUS_ADDRESS").uid(user.0).gid(user.1);
        if let Err(e) = tool(&mut c, 5) {
            eprintln!("spine panic: {unit}: {e}");
        }
    };
    let here = !screens().is_empty();
    for user in users() {
        start(user, "spine-panic-sound.service");
        if !here {
            start(user, "spine-panic-question.service");
        }
    }
    let until = Instant::now() + Duration::from_secs(8);
    while screens().is_empty() && Instant::now() < until {
        thread::sleep(Duration::from_millis(500));
    }
    let of = screens();
    for user in users() {
        // Not KDE: then the sound has to do.
        let _ = kwin_script(paths, user, "spine-panic-question", &to_the_front(&of));
    }
}

fn to_the_front(of: &[Vec<i32>]) -> String {
    format!(
        "const of = {of:?};\nfor (const above of of) {{\n  for (const pid of above) {{\n    \
         const w = workspace.windowList().find(w => w.normalWindow && w.pid === pid);\n    if (!w) continue;\n    \
         w.skipSwitcher = false;\n    w.minimized = false;\n    \
         if (w.desktops && w.desktops.length > 0 && !w.desktops.includes(workspace.currentDesktop)) workspace.currentDesktop = w.desktops[0];\n    \
         workspace.activeWindow = w;\n    break;\n  }}\n}}\n"
    )
}

/// A program that copies itself and ends, a thousand times a second, is always
/// gone before anybody can look at it. But its copies stay in its group: the kernel
/// says "somebody is in there", and nobody was seen. And it can freeze a whole
/// group at once. Only a group of a user's program in which nothing lives that has
/// to go on. And only of a person: the login screen has groups like these too, nobody
/// looks at what is in them, and frozen it stays black (25 Dec 2026).
fn may_freeze_group(group: &str, staying: &[&str]) -> bool {
    let unit = group.rsplit('/').next().unwrap_or("");
    let below = |s: &&&str| **s == group || s.starts_with(&format!("{group}/"));
    group.starts_with("/user.slice/user-")
        && part_of_a_person(group)
        && !group.contains("/..")
        && (unit.ends_with(".scope") || unit.ends_with(".service"))
        && !unit.starts_with("user@")
        && !staying.iter().any(|s| below(&s))
}

/// Groups below `root`/`at` in which somebody is, without any of `seen`.
fn hiding(root: &Path, at: &str, seen: &HashSet<&str>, out: &mut Vec<String>) {
    let dir = root.join(at.trim_start_matches('/'));
    let inside = read(dir.join("cgroup.procs"));
    // Listed, and not one of them can be found any more. Somebody from root (0) in
    // there is no trick, that is simply not looked at.
    if !seen.contains(at) && read(dir.join("cgroup.events")).lines().any(|l| l == "populated 1") {
        let children = fs::read_dir(&dir).into_iter().flatten().flatten().any(|e| e.path().is_dir());
        if !children && !inside.lines().any(|p| p.parse().is_ok_and(|p| Proc::read(p).is_some_and(|p| p.uids.contains(&0) && !p.dead()))) {
            out.push(at.to_string());
        }
    }
    for e in fs::read_dir(&dir).into_iter().flatten().flatten().filter(|e| e.path().is_dir()) {
        hiding(root, &format!("{at}/{}", e.file_name().to_string_lossy()), seen, out);
    }
}

const GROUPS: &str = "/sys/fs/cgroup";

/// The file belongs to the user, and this service has no right to write to files of
/// others (no CAP_DAC_OVERRIDE). So it is opened as its owner, by this thread only.
fn freeze_group(group: &str) -> io::Result<()> {
    let file = format!("{GROUPS}{group}/cgroup.freeze");
    let owner = fs::metadata(&file)?.uid();
    // SAFETY: plain system calls without pointers; undone right after the opening.
    unsafe { libc::setfsuid(owner) };
    let opened = OpenOptions::new().write(true).open(&file);
    unsafe { libc::setfsuid(0) };
    opened?.write_all(b"1")
}

fn frozen_groups(paths: &Paths) -> HashSet<String> {
    read(paths.panic.join("groups")).lines().map(str::to_string).collect()
}

/// Stops everything that may not go on, until a look finds nobody new. Gives what
/// was stopped now, in words, and the last look.
fn stop_programs(paths: &Paths, rules: &Rules, caller: &Caller, cleared: &Cleared, done: &mut HashSet<(i32, u64)>) -> (Vec<String>, Look) {
    let mut stopped = Vec::new();
    let mut groups = frozen_groups(paths);
    let mut hidden: HashMap<String, usize> = HashMap::new();
    let mut turns = 0;
    let mut doubt: HashSet<(i32, u64)> = HashSet::new();
    loop {
        turns += 1;
        let (before, doubts) = (stopped.len(), doubt.len());
        let look = Look::now(rules, caller, cleared);
        let staying: Vec<&str> = look.all.iter().filter(|(_, _, why)| why.is_some()).map(|(_, w, _)| w.group.as_str()).collect();
        let mut tricks = Vec::new();
        hiding(Path::new(GROUPS), "/user.slice", &look.all.iter().map(|(_, w, _)| w.group.as_str()).collect(), &mut tricks);
        tricks.retain(|g| !groups.contains(g) && may_freeze_group(g, &staying));
        for g in &tricks {
            // Once can be a program that just starts or ends.
            let times = hidden.entry(g.clone()).or_default();
            *times += 1;
            if *times >= 3 && note(paths, "groups", g).is_ok() {
                groups.insert(g.clone());
                let w = Program { unit: g.rsplit('/').next().unwrap_or("").into(), ..Program::default() };
                match freeze_group(g) {
                    Ok(()) => stopped.push(format!("all of {}, it copied itself again and again to get away  ({})", printable(&title(&w)), printable(&w.unit))),
                    Err(e) => eprintln!("spine panic: cannot freeze {g}: {e}"),
                }
            }
        }
        for (p, what, why) in &look.all {
            // Stopped by somebody else (Ctrl+Z, a decoy): that is not ours to undo.
            if why.is_some() || matches!(p.state, 'T' | 't') || groups.contains(&what.group) {
                continue;
            }
            // In its first tenth of a second one look can see half of two programs: what it
            // was, and what it becomes. A shell that is stopped by mistake loses its
            // terminal, so one of THORNS is asked twice. What is foreign is not.
            if what.known && ticks().saturating_sub(p.start) <= hz() / 10 && doubt.insert((p.pid, p.start)) {
                continue;
            }
            // It sleeps inside the kernel, waiting for a file, and stops as soon as it wakes.
            if done.contains(&(p.pid, p.start)) && freeze::will_stop(p.pid) {
                continue;
            }
            let Ok(fd) = freeze::hold(p.pid) else { continue };
            if !Proc::read(p.pid).is_some_and(|q| q.start == p.start) {
                continue;
            }
            // Not in the list = stopped for ever, so the list comes first.
            if done.insert((p.pid, p.start)) && catch::write_down(paths, p.pid, p.start, &what.name).is_err() {
                done.remove(&(p.pid, p.start));
                continue;
            }
            if freeze::signal(&fd, libc::SIGSTOP).is_ok() {
                stopped.push(describe(p, what));
            }
        }
        if (stopped.len() == before && tricks.is_empty() && doubt.len() == doubts) || turns >= 20 {
            return (stopped, look);
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Stopped before its first step (catch.rs), or by a SPINE that was ended meanwhile, and
/// it may go on without being read: part of the desktop, or typed. One that is still on
/// its way to its new program (not yet 'T') has to wait for the next look, or it would be
/// judged by what it was before.
fn release(look: &Look, done: &mut HashSet<(i32, u64)>) {
    let go = look.all.iter().filter(|(p, _, why)| p.state == 'T' && why.is_some_and(|w| w != EXAMINED));
    for (p, w, _) in go {
        if done.remove(&(p.pid, p.start)) {
            freeze::wake(&[Stopped { pid: p.pid, start: p.start, name: w.name.clone() }], libc::SIGCONT);
        }
    }
}

/// Caught as a program of the user, and it belongs to root now (sudo, the one that checks
/// the password of the lock screen): not looked at, so nobody else would let it go on.
fn release_others(new: &[(i32, u64)], look: &Look, done: &mut HashSet<(i32, u64)>) {
    for id in new.iter().filter(|id| !look.all.iter().any(|(p, ..)| (p.pid, p.start) == **id)) {
        let Some(p) = Proc::read(id.0).filter(|p| p.start == id.1 && !is_a_users(p)) else { continue };
        done.remove(id);
        freeze::wake(&[Stopped { pid: p.pid, start: p.start, name: String::new() }], libc::SIGCONT);
    }
}

/// What may go on: programs, and the tickets of what they run.
#[derive(Default)]
struct Cleared(HashMap<String, HashSet<String>>);

impl Cleared {
    /// Which of these were read? Another program of THORNS that does only what it is made
    /// for needs no ticket of its own when one that was read has started it: a new tab of
    /// Firefox. Only to stand in the same group, or to have its name, is not enough.
    fn these(&self, all: &[(Proc, Program, Option<&'static str>)]) -> Vec<bool> {
        let places: HashMap<i32, usize> = all.iter().enumerate().map(|(i, (p, ..))| (p.pid, i)).collect();
        let mut known: Vec<Option<bool>> = vec![None; all.len()];
        let own = |i: usize| {
            let (p, w, why) = &all[i];
            why.is_none() && self.0.get(&w.program).is_some_and(|t| t.contains(&ticket(&w.program, p)))
        };
        for i in 0..all.len() {
            // Up to one that is known already, or that has to have a ticket; then down.
            let mut way = vec![i];
            let read = loop {
                let at = way[way.len() - 1];
                if let Some(k) = known[at] {
                    break k;
                }
                let (p, w, why) = &all[at];
                let up = places.get(&p.parent).copied().filter(|u| all[*u].1.program == w.program && !way.contains(u));
                match up {
                    Some(up) if why.is_none() && w.known && !w.loads && !w.runner && self.0.contains_key(&w.program) => way.push(up),
                    _ => break own(at),
                }
            };
            let mut above = read;
            for at in way.into_iter().rev() {
                above = known[at].unwrap_or(above) || (known[at].is_none() && own(at));
                known[at] = Some(above);
            }
        }
        known.into_iter().map(|k| k == Some(true)).collect()
    }
}

/// What the service that reads has found out so far.
#[derive(Default)]
struct Findings {
    stamp: Option<(u64, i64, i64)>,
    cleared: Cleared,
    /// Told already: "#12", or the name and state of a program.
    told: HashSet<String>,
    /// Were open, and stop again: their windows have to go.
    again: Vec<String>,
}

impl Findings {
    /// True = there is something new. Gives what is worth a line.
    fn read(&mut self, paths: &Paths) -> Vec<String> {
        let file = paths.panic.join("scan");
        let stamp = fs::metadata(&file).ok().map(|m| (m.ino(), m.mtime(), m.mtime_nsec()));
        if stamp.is_none() || stamp == self.stamp {
            return Vec::new();
        }
        let Some(v) = fs::read(&file).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { return Vec::new() };
        self.stamp = stamp;
        let mut lines = Vec::new();
        for p in v["programs"].as_array().into_iter().flatten() {
            let Some(name) = p["name"].as_str() else { continue };
            let tickets: HashSet<String> = p["open"].as_array().into_iter().flatten().filter_map(|t| t.as_str().map(str::to_string)).collect();
            // While it is being read, what was open before stays open. The service may
            // have been ended, and then it knows nothing yet.
            if p["again"] == true {
                if self.cleared.0.remove(name).is_some() {
                    let what = p["because"].as_str().filter(|b| !b.is_empty()).unwrap_or("a folder");
                    lines.push(format!("stops {name} again until this is read, too: {}", printable(what)));
                    self.again.push(name.into());
                }
            } else if p["state"] == "reading" && !tickets.is_empty() {
                self.cleared.0.entry(name.into()).or_default().extend(tickets);
            } else if p["state"] != "reading" {
                self.cleared.0.remove(name);
                if !tickets.is_empty() {
                    self.cleared.0.insert(name.into(), tickets);
                }
            }
        }
        for f in v["found"].as_array().into_iter().flatten().filter(|f| matches!(f[0].as_str(), Some("bad" | "odd" | "mention"))) {
            let (id, path, what) = (f[1].as_u64().unwrap_or(0), f[3].as_str().unwrap_or(""), f[4].as_str().unwrap_or(""));
            if self.told.insert(format!("{id} {path}")) {
                lines.push(format!("found {}{path}  {what}", if id > 0 { format!("#{id}  ") } else { String::new() }));
            }
        }
        for p in v["programs"].as_array().into_iter().flatten() {
            let (name, state) = (p["name"].as_str().unwrap_or(""), p["state"].as_str().unwrap_or(""));
            if state != "reading" {
                let other = if state == "held" { "open" } else { "held" };
                self.told.remove(&format!("{name}={other}"));
                if self.told.insert(format!("{name}={state}")) && state == "held" {
                    let n = p["problems"].as_array().map_or(0, Vec::len);
                    lines.push(format!("keeps {name} shut: {n} of its files need{} your decision", if n == 1 { "s" } else { "" }));
                }
            }
        }
        lines
    }
}

/// Lets go on what was read and is clean: the internet first, then the programs, then
/// their windows. `line`: who may talk already, and why the internet cannot be
/// opened, told once. A new part of a program that is open already is not worth a line.
fn let_go(paths: &Paths, look: &Look, done: &mut HashSet<(i32, u64)>, line: &mut Line, windows: &mpsc::Sender<Windows>) -> Vec<String> {
    let go: Vec<&(Proc, Program, Option<&'static str>)> = look.all.iter().filter(|(_, _, why)| *why == Some(EXAMINED)).collect();
    let groups: BTreeSet<String> = go.iter().map(|(_, w, _)| w.group.clone()).filter(|g| plain(g) && Path::new(GROUPS).join(g.trim_start_matches('/')).exists()).collect();
    let mut lines = line.follow(paths, groups);
    let mut programs: BTreeMap<&str, Vec<Stopped>> = BTreeMap::new();
    for (p, w, _) in go.iter().filter(|(p, ..)| p.state == 'T' && done.contains(&(p.pid, p.start))) {
        programs.entry(&w.program).or_default().push(Stopped { pid: p.pid, start: p.start, name: w.name.clone() });
    }
    for (name, list) in programs {
        let n = freeze::wake(&list, libc::SIGCONT);
        list.iter().for_each(|s| _ = done.remove(&(s.pid, s.start)));
        let part = |p: &Proc, w: &Program| w.program == name && !list.iter().any(|s| s.pid == p.pid);
        if go.iter().any(|(p, w, _)| part(p, w)) {
            continue;
        }
        lines.push(format!("opened {name}, all of it was read, nothing bad was found  ({n} process{})", if n == 1 { "" } else { "es" }));
        // Also those that did not stand still themselves: the window can be theirs.
        let of: Vec<i32> = go.iter().filter(|(_, w, _)| w.program == name).map(|(p, ..)| p.pid).collect();
        let _ = windows.send(Windows::Show(of));
    }
    lines
}

/// Does it carry the name of a part of the desktop without being one? A Flatpak brings
/// its own programs along, also some of these.
fn pretends(p: &Proc, w: &Program) -> bool {
    let name = w.name.as_str();
    let sandbox = || Path::new(&format!("/proc/{}/root/.flatpak-info", p.pid)).exists();
    !w.known && (KEEP.contains(&name) || HELPERS.contains(&name) || CORE.contains(&name)) && !sandbox()
}

/// Who stands still, for the service that reads. And who went on because of it: that
/// service may have been ended, and has to know them again.
fn write_programs(paths: &Paths, look: &Look, last: &mut String) {
    let mut by: BTreeMap<&str, BTreeSet<(i32, u64, bool)>> = BTreeMap::new();
    for (p, w, _) in look.all.iter().filter(|(_, _, why)| why.is_none() || *why == Some(EXAMINED)) {
        by.entry(&w.program).or_default().insert((p.pid, p.start, pretends(p, w)));
    }
    let text = json!(by).to_string();
    if text != *last {
        let tmp = paths.panic.join("programs.tmp");
        if fs::write(&tmp, &text).and_then(|()| fs::rename(&tmp, paths.panic.join("programs"))).is_ok() {
            *last = text;
        }
    }
}

/// Every single process, for the report: name, number, from, why, unit, program.
fn processes(look: &Look, stopped: bool) -> String {
    let mut l: Vec<String> = look
        .all
        .iter()
        .filter(|(_, _, why)| why.is_none() == stopped)
        .map(|(p, w, why)| {
            let exe = p.exe().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
            let from = origin(p, w);
            format!("    {:<20} {:<7} {from:<20} {:<15} {}  {}\n", printable(&w.name), p.pid, why.unwrap_or("frozen"), printable(&w.unit), printable(&exe))
        })
        .collect();
    l.sort();
    l.concat()
}

/// The file the user can read later: what the screen shows, and every process.
fn report(on: &Value, look: &Look) -> String {
    let now = Now { on: on.clone(), ..Now::default() };
    let since = on["since"].as_u64().unwrap_or(0);
    format!(
        "PANIC {}\n\n{}\n\n  EVERY FROZEN PROCESS\n{}\n  EVERY PROCESS THAT GOES ON\n{}\n  SINCE THEN\n",
        util::local_time(since),
        screen::details(&Paint::plain(), &now, 160, false).join("\n"),
        processes(look, true),
        processes(look, false)
    )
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

/// At most so many lines about what happened later: nobody may fill the memory
/// by starting programs again and again.
const LINES_MAX: usize = 500;

/// What happens after the first moment: for the screen and for the report.
struct Diary {
    file: PathBuf,
    report: PathBuf,
    lines: usize,
}

impl Diary {
    fn write(&mut self, what: &str) {
        self.lines += 1;
        let what = match self.lines.cmp(&LINES_MAX) {
            std::cmp::Ordering::Less => what,
            std::cmp::Ordering::Equal => "too much happens, from here on it is not written down any more",
            std::cmp::Ordering::Greater => return,
        };
        let now = util::now();
        let add = |file: &Path, line: String| OpenOptions::new().create(true).append(true).open(file).and_then(|mut f| f.write_all(line.as_bytes()));
        let _ = add(&self.file, format!("{now}\t{what}\n"));
        let _ = add(&self.report, format!("    {}  {what}\n", util::local_time(now)));
    }
}

fn hold_everything(paths: &Paths) -> io::Result<Never> {
    let start = Instant::now();
    if !paths.panic_on.exists() {
        return Err(io::Error::other("nobody has asked for PANIC"));
    }
    let hub = Hub::new(paths.clone());
    // Was it on already? Then somebody has ended SPINE, or it crashed.
    let before = state(paths);
    let since = read(paths.panic_on.clone()).parse().unwrap_or_else(|_| util::now());
    let began = before.as_ref().and_then(|v| v["began"].as_u64()).unwrap_or_else(|| ticks().max(1));
    // What was left from before is undone by the script, not forgotten here.
    fs::create_dir_all(&paths.panic)?;
    let caller = if before.is_some() {
        Caller::from_text(&read(paths.panic.join("caller")))
    } else {
        Caller::of(read(paths.panic.with_extension("caller")).parse().unwrap_or(0))
    };
    let _ = fs::remove_file(paths.panic.with_extension("caller"));
    fs::write(paths.panic.join("caller"), caller.to_text())?;
    let (mut notes, mut steps): (Vec<String>, Vec<Value>) = (Vec::new(), Vec::new());
    let mut step = |what: String| steps.push(json!([format!("+{:.2} s", start.elapsed().as_secs_f64()), what]));

    let mut findings = Findings::default();
    findings.read(paths);
    let mut line = Line { network: paths.panic.join("net").exists(), ..Line::default() };
    // 1. Who talks to whom? In a moment nobody does.
    let talk = if before.is_none() { talks() } else { Vec::new() };
    step(format!("wrote down {} connections", talk.iter().filter(|t| !t.waits).count()));
    // 2. The net first: what is out cannot be taken back.
    let net = if before.is_some() && attempts().is_some() {
        Ok(())
    } else {
        line.follow(paths, BTreeSet::new());
        if line.rules.is_some() { Ok(()) } else { Err(line.trouble.clone()) }
    };
    match &net {
        Ok(()) => step("cut the internet, in both directions".into()),
        Err(e) => notes.push(format!("the internet is NOT cut: {e}")),
    }
    // 3. Programs. First what is foreign for sure, without waiting for anybody; then
    // with the list of THORNS packages.
    let caught = catch::Ear::new(paths)?;
    let mut rules = Rules::new("", began);
    let look = Look::now(&rules, &caller, &findings.cleared);
    let mut done = stopped_before(paths);
    let (mut late, _) = stop_programs(paths, &rules, &caller, &findings.cleared, &mut done);
    let first = done.len();
    if first > 0 {
        step(format!("froze {first} processes"));
    }
    rules = Rules::new(&packages(), began);
    if let Err(e) = rules.save(&paths.panic.join("rules")) {
        notes.push(format!("new programs are only looked for once a second: {e}"));
    }
    let look = if rules.is_empty() { look } else { Look::again(look, &rules) };
    let (more, last) = stop_programs(paths, &rules, &caller, &findings.cleared, &mut done);
    late.extend(more);
    release(&last, &mut done);
    let mut standing = String::new();
    write_programs(paths, &last, &mut standing);
    if done.len() > first {
        step(format!("froze {} more that do not come from THORNS", done.len() - first));
    }
    if rules.is_empty() {
        notes.push("the list of THORNS packages could not be read yet: everything from the Nix store counts as THORNS".into());
    }
    // 4. USB: nobody new, and away with what is not needed.
    let usb = usb_now();
    match &usb {
        None => notes.push("USB was not touched: the system disk was not found".into()),
        Some(plan) => {
            for bus in fs::read_dir(USB)?.flatten().map(|e| e.path().join("authorized_default")).filter(|p| p.exists()) {
                note(paths, "usb", &format!("{} {}", bus.display(), read(bus.clone())))?;
                if let Err(e) = fs::write(&bus, "0") {
                    notes.push(format!("new USB devices are not refused: {e}"));
                }
            }
            step("told the kernel to refuse new USB devices".into());
            for d in &plan.cut {
                match disconnect(paths, d) {
                    Ok(()) => step(format!("switched off {} (USB port {})", d.name, d.id)),
                    Err(e) => notes.push(format!("USB {} is still connected: {e}", d.name)),
                }
            }
        }
    }
    // 5. Bluetooth and windows: nice to have, never a reason to fail.
    let pairing = no_pairing(paths);
    match &pairing {
        Ok(true) => step("closed Bluetooth for new devices".into()),
        Ok(false) => {}
        Err(e) => notes.push(format!("Bluetooth can still be paired: {e}")),
    }
    let keep: Vec<i32> = last.all.iter().filter(|(_, _, why)| why.is_some()).map(|(p, ..)| p.pid).collect();
    let hidden = users().into_iter().map(|u| hide_windows(paths, u, &keep)).filter(|r| r.is_ok()).count() > 0;
    if hidden {
        step("minimised the windows of frozen programs".into());
    }

    let mut on = match before {
        // The first moment is over; only what is true now is new.
        Some(mut v) => {
            v["net"] = json!(net.is_ok());
            v["notes"] = json!(notes);
            // Counted by the script: also when it was ended before it was ready.
            v["ended"] = json!(read(paths.panic.join("ended")).lines().count().max(1));
            v
        }
        None => {
            let mut v = facts(&talk, &look, usb.as_ref());
            for (k, x) in [
                ("since", json!(since)),
                ("began", json!(began)),
                ("net", json!(net.is_ok())),
                ("stopped", json!(done.len())),
                ("pairing", json!(matches!(pairing, Ok(true)))),
                ("hidden", json!(hidden)),
                ("steps", json!(steps)),
                ("notes", json!(notes)),
                ("ended", json!(0)),
            ] {
                v[k] = x;
            }
            match write_report(paths, util::now(), &report(&v, &look)) {
                Ok(f) => v["report"] = json!(f.display().to_string()),
                Err(e) => v["notes"].as_array_mut().into_iter().for_each(|n| n.push(json!(format!("the report was not saved: {e}")))),
            }
            v
        }
    };
    let ended = on["ended"].as_u64().unwrap_or(0);
    let mut diary = Diary { file: paths.panic.join("since"), report: PathBuf::from(on["report"].as_str().unwrap_or("/dev/null")), lines: 0 };
    diary.lines = screen::read_since(&diary.file).len();
    save(paths, &on)?;
    tell_systemd("READY=1");
    if ended > 0 {
        let how = read(paths.panic.join("ended"));
        let how = how.lines().last().unwrap_or("unknown").to_string();
        diary.write(&format!("SPINE was ended ({how}) and came back, everything was still held"));
        // The 1st, 2nd, 4th, 8th ... time: not a flood of notifications.
        if ended.is_power_of_two() {
            hub.emit("high", "spine", &format!("SPINE was ended {ended}x during PANIC and came back"), &format!("How: {how}\nEverything was still held. Was it you? If not, somebody works against it."), None);
        }
        late.iter().for_each(|w| diary.write(&format!("froze {w}")));
    } else {
        hub.emit("info", "action", &format!("PANIC began: {} processes frozen", done.len()), "", None);
    }

    // Drives take as long as it takes to write what is still on its way.
    let mut off: BTreeSet<(String, String)> = refused(Path::new(USB)).into_iter().collect();
    let (tx, removed) = mpsc::channel();
    if let Some(plan) = usb.filter(|p| !p.drives.is_empty()) {
        let paths = paths.clone();
        thread::spawn(move || {
            for (d, at) in &plan.drives {
                let done = remove_drive(&paths, d, at);
                let _ = tx.send(((d.id.clone(), d.name.clone()), done.map_err(|e| e.to_string())));
            }
        });
    }
    let windows = window_keeper(paths);
    let mut round = 0u64;
    // Caught before their first step, or opened: told once each.
    let mut seen: HashSet<String> = HashSet::new();
    // Questions (decide.rs) that somebody was called for, and lines of its diary.
    let mut asked: HashSet<String> = HashSet::new();
    let mut told = if ended > 0 { decide::read(paths)["log"].as_array().map_or(0, Vec::len) } else { 0 };
    loop {
        tell_systemd("WATCHDOG=1");
        // Until it is time for the big look: whoever was caught at his first step.
        let until = Instant::now() + ROUND;
        while let Some(new) = caught.wait(until) {
            done.extend(new.iter().copied());
            if !new.is_empty() {
                findings.read(paths).iter().for_each(|l| diary.write(l));
            }
            let look = if caught.somebody_typed() {
                thread::sleep(Duration::from_millis(5));
                let (stopped, look) = stop_programs(paths, &rules, &caller, &findings.cleared, &mut done);
                stopped.iter().for_each(|w| diary.write(&format!("froze {w}")));
                look
            } else {
                Look::now(&rules, &caller, &findings.cleared)
            };
            release(&look, &mut done);
            release_others(&new, &look, &mut done);
            // The internet first: a program that finds none may give up.
            for w in let_go(paths, &look, &mut done, &mut line, &windows) {
                if !w.starts_with("opened ") || seen.insert(w.clone()) {
                    diary.write(&w);
                }
            }
            write_programs(paths, &look, &mut standing);
            for (p, w, why) in look.all.iter().filter(|(p, ..)| new.contains(&(p.pid, p.start))) {
                // The same one again and again is one line.
                let what = describe(p, w);
                if why.is_none() && p.state == 'T' && seen.len() < LINES_MAX && seen.insert(what.clone()) {
                    diary.write(&format!("froze {what} before its first step"));
                }
            }
            let on_the_way = |(p, _, why): &&(Proc, Program, Option<&'static str>)| p.state != 'T' && *why != Some("typed just now") && new.contains(&(p.pid, p.start));
            caught.again(look.all.iter().filter(on_the_way).map(|(p, ..)| (p.pid, p.start)));
        }
        round += 1;
        let q = decide::read(paths);
        let open = |a: &&Value| a["state"] == "ask" && a["here"] == true;
        let new: Vec<String> = q["asks"].as_array().into_iter().flatten().filter(open).filter_map(|a| a["key"].as_str()).filter(|k| !asked.contains(*k)).map(str::to_string).collect();
        if !new.is_empty() {
            asked.extend(new);
            // Beside this: a desktop that hangs must not keep it from holding.
            let paths = paths.clone();
            thread::spawn(move || call_the_user(&paths));
        }
        let log = q["log"].as_array().map_or(&[][..], Vec::as_slice);
        log.iter().skip(told).filter_map(|l| l[1].as_str()).for_each(|l| diary.write(l));
        told = told.max(log.len());
        findings.read(paths).iter().for_each(|l| diary.write(l));
        let (new, look) = stop_programs(paths, &rules, &caller, &findings.cleared, &mut done);
        release(&look, &mut done);
        new.iter().for_each(|w| diary.write(&format!("froze {w}")));
        let again = std::mem::take(&mut findings.again);
        if !again.is_empty() {
            seen.retain(|w| !again.iter().any(|n| w.starts_with(&format!("opened {n},"))));
            let of: Vec<i32> = look.all.iter().filter(|(_, w, why)| why.is_none() && again.contains(&w.program)).map(|(p, ..)| p.pid).collect();
            let _ = windows.send(Windows::Hide(of));
        }
        write_programs(paths, &look, &mut standing);
        let opened = let_go(paths, &look, &mut done, &mut line, &windows);
        for w in &opened {
            if !w.starts_with("opened ") || seen.insert(w.clone()) {
                diary.write(w);
            }
        }
        // The lists on the screen: after a login everything is different.
        if !new.is_empty() || !opened.is_empty() || round % 10 == 0 {
            let (stopped, frozen, goes) = (json!(look.count(true)), json!(look.frozen()), json!(look.goes()));
            let (talks, waits) = (json!(!line.open.is_empty()), json!(line.waits));
            if (&on["stopped"], &on["frozen"], &on["goes"], &on["talking"], &on["waits"]) != (&stopped, &frozen, &goes, &talks, &waits) {
                (on["stopped"], on["frozen"], on["goes"], on["talking"], on["waits"]) = (stopped, frozen, goes, talks, waits);
                if let Err(e) = save(paths, &on) {
                    eprintln!("spine panic: {e}");
                }
            }
        }
        for (d, result) in removed.try_iter() {
            match result {
                Ok(()) => diary.write(&format!("unmounted and switched off {} (USB port {})", d.1, d.0)),
                Err(_) => diary.write(&format!("left {} connected, it is in use (USB port {})", d.1, d.0)),
            }
            off.insert(d);
        }
        for d in refused(Path::new(USB)) {
            if on["usb"] == true && off.insert(d.clone()) {
                diary.write(&format!("refused {} (USB port {})", d.1, d.0));
            }
        }
        if round % 5 == 0 {
            match attempts() {
                Some(n) => drop(fs::write(paths.panic.join("attempts"), n.to_string())),
                // Only root can do that.
                None => {
                    let again = line.rules.as_ref().map_or_else(|| Err(line.trouble.clone()), |(r, _)| cut_the_net(r));
                    diary.write(if again.is_ok() { "somebody opened the internet, cut it again" } else { "the internet is OPEN and cannot be cut" });
                    hub.emit("high", "spine", "Somebody opened the internet during PANIC", if again.is_ok() { "It is cut again." } else { "It could NOT be cut again." }, Some(("panic-net", 60)));
                }
            }
        }
        // At boot the Nix service may come later than this one.
        if rules.is_empty() && round % 5 == 0 {
            rules = Rules::new(&packages(), began);
            if let Err(e) = rules.save(&paths.panic.join("rules")) {
                eprintln!("spine panic: {e}");
            }
        }
        if round % 60 == 0 {
            catch::tidy(paths);
        }
    }
}

/// What this PANIC has stopped before SPINE was ended.
fn stopped_before(paths: &Paths) -> HashSet<(i32, u64)> {
    let one = |l: &str| l.split_once(' ').and_then(|(pid, r)| Some((pid.parse().ok()?, r.split(' ').next()?.parse().ok()?)));
    read(paths.panic.join("stopped")).lines().filter_map(one).collect()
}

fn save(paths: &Paths, on: &Value) -> io::Result<()> {
    let tmp = paths.panic.join("tmp");
    fs::write(&tmp, on.to_string())?;
    fs::rename(tmp, paths.panic.join("on"))
}

/// What a PANIC finds, for the screen. `SPINE PANIC TEST` shows the same.
fn facts(talk: &[Talk], look: &Look, usb: Option<&Usb>) -> Value {
    let line = |d: &Device| json!([d.id, d.name, kind(d)]);
    let system = |d: &Device| json!([d.id, d.name, if d.classes.iter().any(|c| c == "08") { "disk in use by the system".into() } else { kind(d) }]);
    let empty = Usb::default();
    let u = usb.unwrap_or(&empty);
    json!({
        "talk": talk_list(talk, false, 40),
        "waits": talk_list(talk, true, 40),
        "stopped": look.count(true),
        "frozen": look.frozen(),
        "goes": look.goes(),
        "system": look.system,
        "usb": usb.is_some(),
        "usb_off": u.cut.iter().map(line).chain(u.drives.iter().map(|(d, _)| json!([d.id, d.name, "disk, is unmounted first"]))).collect::<Vec<_>>(),
        "usb_on": u.keep.iter().map(system).collect::<Vec<_>>(),
        "notes": [],
    })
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

/// Everything about it, for the screen.
fn current(paths: &Paths) -> Option<Now> {
    let attempts = read(paths.panic.join("attempts")).parse().unwrap_or(0);
    let scan = fs::read(paths.panic.join("scan")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
    let slow = paths.panic.join("boost-off").exists();
    Some(Now { on: state(paths)?, since: screen::read_since(&paths.panic.join("since")), attempts, scan, asks: decide::read(paths), slow, now: util::now() })
}

/// The details first, the summary last: the end is what stays in view.
fn show_state(n: &Now) {
    let (c, (width, _)) = (Paint::new(), screen::size());
    for l in screen::details(&c, n, width, false).into_iter().chain([String::new()]).chain(screen::summary(&c, n, width)) {
        println!("{l}");
    }
    println!("  LIVE        SPINE PANIC LIVE\n  EVERYTHING  SPINE PANIC SHOW");
}

/// SPINE PANIC [LIVE | TEST | SHOW | OPEN <program> | BOOST ON|OFF]
pub fn command(args: &[String]) -> i32 {
    let paths = Paths::system();
    match args.first().map(|a| a.to_ascii_lowercase()).as_deref() {
        None => start(&paths),
        Some("test") => test(),
        Some("show") => show(&paths),
        Some("open") => open(&paths, &args[1..]),
        Some("boost") => boost(&paths, args.get(1).map(String::as_str)),
        Some("live") => live(&paths, args.get(1).is_some_and(|a| a == "--stay")),
        Some(_) => {
            eprintln!("usage: sudo SPINE PANIC   or   SPINE PANIC LIVE | TEST | SHOW | OPEN <program> | BOOST ON|OFF");
            2
        }
    }
}

/// Somebody sits in front of it: not a script, not a pipe.
fn is_terminal() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

fn start(paths: &Paths) -> i32 {
    if let Some(n) = current(paths) {
        if is_terminal() {
            return live(paths, false);
        }
        show_state(&n);
        return 0;
    }
    if !crate::cli::need_root("PANIC") {
        return 1;
    }
    // From here on it is wanted, whatever happens to this command or to SPINE.
    let wanted = || -> io::Result<()> {
        let mut f = fs::File::create(&paths.panic_on)?;
        write!(f, "{}", util::now())?;
        f.sync_all()
    };
    // A full disk is no way out either: an empty file says the same.
    if let Err(e) = wanted().or_else(|e| if paths.panic_on.exists() { Ok(()) } else { Err(e) }) {
        eprintln!("spine: PANIC did not start, {} cannot be written: {e}", paths.panic_on.display());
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
    let _ = Command::new("systemctl").args(["start", "spine-panic.service"]).status();
    let until = Instant::now() + Duration::from_secs(15);
    while Instant::now() < until {
        if let Some(n) = current(paths) {
            if is_terminal() {
                return live(paths, false);
            }
            show_state(&n);
            return i32::from(n.on["net"] != true);
        }
        thread::sleep(Duration::from_millis(200));
    }
    eprintln!(
        "spine: PANIC IS NOT COMPLETE. It is tried again every second, and what is held already stays held.\n\
         Why:     journalctl -u spine-panic -n 20\n\
         End it:  sudo SPINE HOLD"
    );
    1
}

fn set_boost(paths: &Paths, on: bool) -> io::Result<()> {
    let file = paths.panic.join("boost-off");
    let done = if on { fs::remove_file(&file) } else { fs::write(&file, "") };
    done.or_else(|e| if e.kind() == io::ErrorKind::NotFound && on { Ok(()) } else { Err(e) })
}

/// OFF: the reading stays light until ON, or until PANIC ends (the folder goes away).
fn boost(paths: &Paths, what: Option<&str>) -> i32 {
    let on = match what.map(str::to_ascii_lowercase).as_deref() {
        Some("on") => true,
        Some("off") => false,
        _ => {
            eprintln!("usage: sudo SPINE PANIC BOOST ON   or   sudo SPINE PANIC BOOST OFF");
            return 2;
        }
    };
    if !crate::cli::need_root(&format!("PANIC BOOST {}", if on { "ON" } else { "OFF" })) {
        return 1;
    }
    if current(paths).is_none() {
        println!("PANIC is not on.");
        return 1;
    }
    match set_boost(paths, on) {
        Err(e) => {
            eprintln!("spine: {e}");
            1
        }
        Ok(()) => {
            println!("{}", if on { "BOOST is on: fast while nobody uses the computer, light as soon as you do." } else { "BOOST is off: the reading stays light. What is being read right now is finished first." });
            0
        }
    }
}

/// Lets a program open although nobody can look into some of its files. Counts for
/// these files as they are now, also next time. Never for what was found.
fn open(paths: &Paths, args: &[String]) -> i32 {
    let wanted = args.join(" ").to_lowercase();
    if wanted.is_empty() {
        eprintln!("usage: sudo SPINE PANIC OPEN <program>");
        return 2;
    }
    if !crate::cli::need_root(&format!("PANIC OPEN {}", args.join(" "))) {
        return 1;
    }
    let Some(n) = current(paths) else {
        println!("PANIC is not on.");
        return 1;
    };
    let programs = n.scan["programs"].as_array().cloned().unwrap_or_default();
    let Some(p) = programs.iter().find(|p| p["name"].as_str().is_some_and(|x| x.to_lowercase() == wanted)) else {
        eprintln!("spine: no such program is held. They are: {}", programs.iter().filter(|p| p["state"] == "held").filter_map(|p| p["name"].as_str()).collect::<Vec<_>>().join(", "));
        return 1;
    };
    let name = printable(p["name"].as_str().unwrap_or(""));
    match p["state"].as_str() {
        Some("open") => {
            println!("{name} is open.");
            return 0;
        }
        Some("held") => {}
        _ => {
            eprintln!("spine: {name} is still being read. Wait for the end: SPINE PANIC LIVE");
            return 1;
        }
    }
    let problems = p["problems"].as_array().cloned().unwrap_or_default();
    let (closed, other): (Vec<&Value>, Vec<&Value>) = problems.iter().partition(|x| matches!(x[0].as_str(), Some("closed" | "failed" | "poses")));
    for x in &other {
        let id = x[1].as_u64().unwrap_or(0);
        let what = if id > 0 { format!("#{id}  look at it: SPINE SHOW {id}") } else { "cannot be judged".into() };
        eprintln!("  {}  {}\n      {what}", printable(x[3].as_str().unwrap_or("")), printable(x[4].as_str().unwrap_or("")));
    }
    if !other.is_empty() {
        let decide = other.iter().any(|x| x[1].as_u64().unwrap_or(0) > 0);
        eprintln!("spine: {name} stays shut because of this. {}", if decide { "Decide first: sudo SPINE ALLOW <number> or sudo SPINE QUARANTINE <number>" } else { "It opens when PANIC ends." });
        return 1;
    }
    println!("Nobody can say whether these files of {name} are good:");
    for x in &closed {
        println!("  {:>8}  {}  ({})", screen::bytes(x[5].as_u64().unwrap_or(0)), printable(x[3].as_str().unwrap_or("")), printable(x[4].as_str().unwrap_or("")));
    }
    println!("Everything else of it was read and is clean. Do you know where they come from? Type yes to open {name}:");
    if !crate::quarantine::confirmed() {
        println!("It stays shut.");
        return 1;
    }
    let prints: Vec<&str> = closed.iter().filter_map(|x| x[6].as_str()).collect();
    if let Err(e) = decide::trust(paths, &name, &prints) {
        eprintln!("spine: {e}");
        return 1;
    }
    println!("{name} opens within a few seconds. If one of these files changes, SPINE asks again.");
    0
}

/// The keys of the screen that change something.
fn act(paths: &Paths, what: &Act) -> Result<(), String> {
    match what {
        Act::Boost(on) => set_boost(paths, *on),
        Act::Answer(key, word) => decide::answer(paths, key, word),
    }
    .map_err(|e| e.to_string())
}

/// The same screen as root. True = it was used there and is closed now.
fn live_as_root() -> bool {
    let first = |all: &[&str]| all.iter().find(|p| Path::new(p).exists()).map(PathBuf::from);
    let sudo = first(&["/run/wrappers/bin/sudo"]).unwrap_or_else(|| "sudo".into());
    let own = first(&["/run/current-system/sw/bin/SPINE"]).or_else(|| std::env::current_exe().ok()).unwrap_or_else(|| "SPINE".into());
    println!("This key needs sudo.");
    match Command::new(sudo).arg(own).args(["panic", "live"]).status() {
        Ok(s) => s.success(),
        Err(e) => {
            eprintln!("spine: sudo: {e}");
            false
        }
    }
}

fn live(paths: &Paths, stay: bool) -> i32 {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    if current(paths).is_none() {
        println!("PANIC is not on.");
    } else {
        let used = loop {
            match screen::live(root, || current(paths), |a| act(paths, a)) {
                Ok(End::Closed) => break false,
                Ok(End::Hold) => return crate::cli::set_mode(Mode::Hold),
                // Not the right password: look at it without.
                Ok(End::Root) if live_as_root() => break true,
                Ok(End::Root) => {}
                Err(e) => {
                    eprintln!("spine: {e}");
                    return 1;
                }
            }
        };
        // Said by the other one already.
        if !used && current(paths).is_some() {
            println!("PANIC goes on.   This screen again:  sudo SPINE PANIC      End it:  sudo SPINE HOLD");
        }
    }
    if stay {
        // The window that opened by itself after the login: it becomes a terminal.
        println!("End PANIC:  sudo SPINE HOLD      This view again:  SPINE PANIC LIVE\n");
        let shell = std::env::var_os("SHELL").unwrap_or_else(|| "/run/current-system/sw/bin/bash".into());
        eprintln!("spine: {}", Command::new(shell).exec());
        return 1;
    }
    0
}

/// Ends it, if it is on. Called by SPINE HOLD, WATCH and FIX. False = it is
/// still on.
pub fn leave(paths: &Paths) -> bool {
    if !paths.panic.exists() && !paths.panic_on.exists() {
        return true;
    }
    let was = current(paths);
    let begin = Instant::now();
    // First of all it is not wanted any more: only then the script opens.
    if let Err(e) = fs::remove_file(&paths.panic_on) {
        if e.kind() != io::ErrorKind::NotFound {
            eprintln!("spine: {} cannot be removed: {e}\nPANIC would come back with the next start.", paths.panic_on.display());
        }
    }
    println!("Leaving PANIC ...");
    let _ = Command::new("systemctl").args(["stop", "spine-panic.service"]).status();
    if paths.panic.exists() {
        // systemd did not do it: the same script, by hand.
        let _ = Command::new("spine-panic-open").status();
    }
    if paths.panic.exists() {
        eprintln!("spine: something is still held. Try: sudo spine-panic-open");
        return false;
    }
    if let Some(n) = was {
        let (c, (width, _)) = (Paint::new(), screen::size());
        screen::left(&c, &n, width).iter().for_each(|l| println!("{l}"));
        println!("  REPORT      SPINE PANIC SHOW\n");
        let report = OpenOptions::new().append(true).open(n.on["report"].as_str().unwrap_or(""));
        let _ = report.and_then(|mut f| writeln!(f, "    {}  ended by the user", util::local_time(util::now())));
        // The gate starts again, with the rules of every day.
        let busy = |t: &str| !t.is_empty() && (t.contains("\"strict\":true") || !t.contains("\"ready\":true"));
        while begin.elapsed() < Duration::from_secs(12) && busy(&read(paths.gate.clone())) {
            thread::sleep(Duration::from_millis(300));
        }
        Hub::new(paths.clone()).emit("info", "action", &format!("PANIC ended after {}: {} processes go on", util::span(n.now.saturating_sub(n.on["since"].as_u64().unwrap_or(0))), n.on["stopped"]), "", None);
    }
    true
}

/// What would happen. Changes nothing, needs no root.
fn test() -> i32 {
    let caller = Caller::of(std::process::id() as i32);
    let rules = Rules::new(&packages(), 0);
    let look = Look::now(&rules, &caller, &Cleared::default());
    let usb = usb_now();
    let n = Now { on: facts(&talks(), &look, usb.as_ref()), now: util::now(), ..Now::default() };
    let (c, (width, _)) = (Paint::new(), screen::size());
    screen::details(&c, &n, width, true).iter().for_each(|l| println!("{l}"));
    println!();
    println!("{}", screen::bar(&c, "1;30;43", "ONLY A TEST", "nothing was changed", "", width));
    println!();
    println!("{}", screen::row(&c, "FREEZE", "1;31", &look.count(true).to_string(), "processes, and every new one"));
    println!("{}", screen::row(&c, "LET GO ON", "1;32", &look.count(false).to_string(), "processes: the desktop, terminals, sound"));
    match &usb {
        None => println!("{}", screen::row(&c, "USB", "1;33", "NOT TOUCHED", "the system disk was not found")),
        Some(u) => println!("{}", screen::row(&c, "USB", "1;31", &format!("{} OFF", u.cut.len() + u.drives.len()), "and new devices refused")),
    }
    println!("{}", screen::row(&c, "CUT", "1;31", "INTERNET", "and Bluetooth for new devices"));
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        println!("{}", screen::row(&c, "NOTE", "1;33", "NO SUDO", "some programs cannot be seen, also parts of the desktop"));
    }
    if rules.is_empty() {
        println!("{}", screen::row(&c, "NOTE", "1;33", "NO LIST", "of THORNS packages: everything from the Nix store counts as THORNS"));
    }
    println!("\n  START IT    sudo SPINE PANIC");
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
        Program { name: name.into(), known, slice: slice.into(), unit: unit.into(), service: known, ..Program::default() }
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
            let read = Program { cleared: true, ..p(name, known, slice, unit) };
            assert_eq!(stays(&read), Some(EXAMINED), "{name}");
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
        let shell = Program { script: Some(false), hand: true, ..p("zsh", true, "app.slice", "kitty-1-0.scope") };
        assert_eq!(stays(&shell), Some("shell"));
        assert_eq!(stays(&Program { hand: false, ..shell }), None, "nobody types into it");
        let tool = p("nano", true, "app.slice", "kitty-1-0.scope");
        assert_eq!(stays(&tool), None);
        assert!(stays(&Program { typed: true, ..tool }).is_some());
        assert!(stays(&Program { typed: true, ..script.clone() }).is_some());
        assert_eq!(stays(&Program { typed: true, ..p("x", false, "app.slice", "kitty-1-0.scope") }), None);
        assert!(stays(&Program { caller: true, ..script }).is_some());
    }

    #[test]
    fn what_got_through_on_26_december_does_not_any_more() {
        let (sess, back) = ("session.slice", "background.slice");
        // Everybody can put a program into the place of the desktop.
        for (name, slice, unit) in [("firefox", sess, "x.service"), ("openssl", sess, "y.service"), ("php", back, "plasma-x.service")] {
            assert_eq!(stays(&Program { service: false, ..p(name, true, slice, unit) }), None, "{name}");
        }
        // Into a service of THORNS as well; so nothing there may run others.
        assert_eq!(stays(&Program { runner: true, ..p("ld-linux-x86-64.so.2", true, sess, "plasma-kded6.service") }), None);
        // A terminal that was told what to run, and one that loads foreign code.
        let kitty = Program { service: false, ..p("kitty", true, "app.slice", "app-kitty@1.service") };
        assert_eq!(stays(&kitty), Some("desktop"));
        assert_eq!(stays(&Program { told: true, ..kitty.clone() }), None);
        assert_eq!(stays(&Program { loads: true, ..kitty.clone() }), None);
        assert_eq!(stays(&Program { told: true, cleared: true, ..kitty }), Some(EXAMINED));
        // The panel goes on whatever it loads (that is read), or nobody could see anything.
        let panel = Program { loads: true, ..p("plasmashell", true, sess, "plasma-plasmashell.service") };
        assert_eq!(stays(&panel), Some("desktop"));
        assert_eq!(stays(&Program { service: false, ..panel }), None);
        // Without it nothing could be started for a minute and a half.
        assert!(stays(&Program { generator: true, ..p("systemd-xdg-autostart-generator", true, "", "init.scope") }).is_some());
    }

    #[test]
    fn only_children_of_what_was_read_need_no_ticket() {
        let sleep = || Command::new("sleep").arg("20").stdin(Stdio::null()).spawn().unwrap();
        let mut c = [sleep(), sleep(), sleep()];
        let [a, b, x] = [0, 1, 2].map(|i| c[i].id() as i32);
        let one = |pid: i32, parent: i32, known: bool, runner: bool| {
            (Proc { parent, ..Proc::read(pid).unwrap() }, Program { runner, program: "firefox".into(), ..p("sleep", known, "app.slice", "app-firefox@1.service") }, None)
        };
        thread::sleep(Duration::from_millis(100));
        let read = Cleared(HashMap::from([("firefox".into(), HashSet::from([ticket("firefox", &Proc::read(a).unwrap())]))]));
        // The same file and the same order: the same ticket, so another file is needed.
        let mut other = Command::new("tail").args(["-f", "/dev/null"]).stdin(Stdio::null()).spawn().unwrap();
        thread::sleep(Duration::from_millis(100));
        let o = other.id() as i32;
        assert_eq!(read.these(&[one(a, 2, true, false), one(b, 2, true, false)]), [true, true]);
        assert_eq!(read.these(&[one(a, 2, true, false), one(o, a, true, false)]), [true, true], "a child of it");
        assert_eq!(read.these(&[one(a, 2, true, false), one(o, 2, true, false)]), [true, false], "only the same name");
        assert_eq!(read.these(&[one(a, 2, true, false), one(o, a, false, false)]), [true, false], "a foreign child");
        assert_eq!(read.these(&[one(a, 2, true, false), one(o, a, true, true)]), [true, false], "a child that runs others");
        assert_eq!(read.these(&[one(o, a, true, false), one(x, o, true, false), one(a, x, true, false)]), [true; 3], "never in circles");
        c.iter_mut().chain([&mut other]).for_each(|p| _ = (p.kill(), p.wait()));
    }

    #[test]
    fn its_own_helpers_are_never_stopped() {
        let own = "0::/system.slice/spine-panic.service\n";
        assert!(!of_a_user(&[1000; 4], own) && of_a_user(&[1000; 4], "0::/system.slice/x.service"));
        assert!(of_a_user(&[1000; 4], "0::/user.slice/user-1000.slice/user@1000.service/app.slice/spine-panic.service"));
    }

    #[test]
    fn only_groups_that_were_read_may_talk() {
        let nobody = BTreeSet::new();
        let none = firewall(&[], &[], false, &nobody);
        assert!(!none.contains("cgroupv2") && !none.contains("ct state") && none.contains("policy drop"));
        let g = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox@1.service".to_string();
        let open = firewall(&NETWORK, &[], true, &BTreeSet::from([g.clone()]));
        assert!(open.contains("socket cgroupv2 level 5 \"user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox@1.service\" accept"), "{open}");
        // From the first moment on the tunnel keeps its line, and it alone: also what comes
        // in is for nobody else.
        let sets = [("warp4".to_string(), "set warp4 { type ipv4_addr; elements = { 162.159.198.1 } }".to_string())];
        let first = firewall(&NETWORK, &sets, false, &nobody);
        assert_eq!(first.matches("cgroupv2").count(), 2, "{first}");
        assert!(first.contains("cloudflare-warp.service\" accept") && first.contains("cloudflare-warp.service\" ct state established,related accept"));
        assert!(first.contains("    meta skuid 0 ip daddr @warp4 accept") && first.contains("  set warp4 {"));
        assert!(!first.contains("    ct state established,related accept") && first.matches("policy drop").count() == 3);
        // Somebody was read, the tunnel does not stand: names work, programs wait.
        let waits = firewall(&NETWORK, &sets, true, &nobody);
        assert!(waits.contains("dnscrypt-proxy.service") && !waits.contains("user.slice") && !waits.contains("    ct state established,related accept"));
        // The last word is still no.
        assert!(open.find("cgroupv2") < open.find("reject") && open.matches("policy drop").count() == 3);
        assert!(plain(&g) && plain("/user.slice/a\\x2db.scope"));
        for bad in ["/system.slice/x.service", "/user.slice/x\" accept; accept comment \"", "/user.slice/a b", ""] {
            assert!(!plain(bad), "{bad}");
        }
    }

    #[test]
    fn a_ticket_is_for_one_file_and_one_order() {
        let sh = |what: &str| Command::new("sh").args(["-c", what]).stdin(Stdio::null()).spawn().unwrap();
        let (mut a, mut b, mut c) = (sh("sleep 5; :"), sh("sleep 5; :"), sh("sleep 6; :"));
        thread::sleep(Duration::from_millis(200));
        let of = |c: &std::process::Child, name: &str| ticket(name, &Proc::read(c.id() as i32).unwrap());
        assert_eq!(of(&a, "x"), of(&b, "x"));
        assert_ne!(of(&a, "x"), of(&a, "y"));
        assert_ne!(of(&a, "x"), of(&c, "x"), "another order");
        for p in [&mut a, &mut b, &mut c] {
            let _ = (p.kill(), p.wait());
        }
    }

    #[test]
    fn two_programs_in_one_unit_are_two_programs() {
        let unit = "app-firefox@1.service";
        let proc = |pid: i32, parent: i32| Proc { pid, parent, start: pid as u64, state: 'S', uids: vec![1000; 4], ..Proc::default() };
        let one = |pid, parent, name: &str, unit: &str, why| (proc(pid, parent), p(name, true, "app.slice", unit), why);
        let lutris = "app-flatpak-net.lutris.Lutris-1.scope";
        let mut all = vec![
            one(10, 2, "firefox", unit, None),
            one(11, 10, "firefox-bin", unit, None),
            one(12, 2, "qbittorrent", unit, None),
            one(20, 2, "bwrap", lutris, None),
            one(21, 2, "wineserver", lutris, None),
            one(30, 2, "kitty", "app-kitty@1.service", Some("desktop")),
            one(31, 30, "zsh", "app-kitty@1.service", Some("shell")),
            one(32, 31, "nano", "app-kitty@1.service", None),
        ];
        let parents = all.iter().map(|(p, ..)| (p.pid, p.parent)).collect();
        name_programs(&mut all, &parents);
        let names: Vec<&str> = all.iter().map(|(_, w, _)| w.program.as_str()).collect();
        assert_eq!(names[..5], ["firefox", "firefox", "qbittorrent", "net.lutris.Lutris", "net.lutris.Lutris"]);
        assert_eq!(names[7], "nano");
    }

    #[test]
    fn tells_every_finding_once() {
        let p = Paths::temp("findings");
        fs::create_dir_all(&p.panic).unwrap();
        let mut f = Findings::default();
        assert!(f.read(&p).is_empty());
        let write = |state: &str| fs::write(p.panic.join("scan"), json!({"found": [["bad", 7, "high", "/x", "trojan", 1, ""], ["closed", 0, "low", "/y", "packed", 1, ""]],
            "programs": [{"name": "a", "state": state, "open": ["aa"], "problems": [1]}]}).to_string()).unwrap();
        write("held");
        assert_eq!(f.read(&p), ["found #7  /x  trojan", "keeps a shut: 1 of its files needs your decision"]);
        assert!(f.cleared.0["a"].contains("aa") && f.read(&p).is_empty());
        thread::sleep(Duration::from_millis(15));
        write("open");
        assert!(f.read(&p).is_empty());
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
        assert_eq!(talk_list(&many, false, 2), [json!(["a", ["tcp 1.1.1.0:1", "tcp 1.1.1.1:1", "and 3 more"]])]);
        assert!(talk_list(&many, true, 2).is_empty());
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
        assert_eq!((list[0].classes.join(" "), kind(&list[0]), kind(&list[1])), ("0e".into(), "webcam".into(), "Bluetooth".into()));
        assert_eq!(refused(&bus), [("1-2".to_string(), "without a name".to_string())]);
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
    fn only_the_terminal_is_a_hand_not_the_desktop_above_it() {
        let one = |pid: i32, name: &str, script: Option<bool>| (pid, name.to_string(), script);
        let shell = one(4, "zsh", Some(false));
        let above = [one(3, "kitty", None), one(2, "systemd", None)];
        // Typed: spine <- sudo <- sudo <- zsh <- kitty <- systemd --user
        let typed = [&[one(9, "spine", None), one(8, "sudo", None), one(7, "sudo", None), shell.clone()][..], &above].concat();
        assert_eq!(hand(&typed), BTreeSet::from([9, 8, 7, 4]));
        // Pasted as a box: one more shell, which runs a script.
        let boxed = [&[one(9, "spine", None), one(8, "sudo", None), one(6, "bash", Some(true)), shell][..], &above].concat();
        assert_eq!(hand(&boxed), BTreeSet::from([9, 8, 6, 4]));
        // Without a shell (a menu entry): not the desktop it came from.
        assert_eq!(hand(&[&[one(9, "spine", None), one(8, "sudo", None)][..], &above].concat()), BTreeSet::from([9, 8]));
        assert!(hand(&[]).is_empty());
        let me = std::process::id() as i32;
        let c = Caller::of(me);
        assert!(c.chain.contains_key(&me) && c.hand.contains(&me) && c.has(&Proc::read(me).unwrap()));
        assert!(Caller::of(0).chain.is_empty());
        // SPINE was ended and reads it again; the same number later is somebody else.
        assert_eq!(Caller::from_text(&c.to_text()), c);
        let other = Caller { chain: BTreeMap::from([(me, 1)]), hand: BTreeSet::from([me]) };
        assert!(!other.has(&Proc::read(me).unwrap()));
        assert_eq!(Caller::from_text("x y\n\n5\n"), Caller::default());
    }

    #[test]
    fn a_desktop_may_start_during_panic_but_not_for_long() {
        // PANIC began at 1000 (100 = one second); the login at 5000.
        let at = |oldest, panel, now| arriving(1000, oldest, panel, now, 100);
        assert!(at(Some(5000), None, 5100) && at(Some(5000), Some(5500), 5900));
        assert!(!at(Some(5000), Some(5500), 6100), "the panel is there");
        assert!(!at(Some(5000), None, 14_100), "too slow, or no desktop at all");
        assert!(!at(Some(900), None, 1100), "logged in before PANIC: nothing has to start");
        assert!(!at(None, None, 1100) && !arriving(0, Some(5000), None, 5100, 100));
    }

    #[test]
    fn names_programs_like_the_user_does() {
        let t = |unit: &str, name: &str| title(&Program { name: name.into(), unit: unit.into(), ..Program::default() });
        assert_eq!(t("app-flatpak-net.lutris.Lutris-412.scope", "bwrap"), "net.lutris.Lutris");
        assert_eq!(t("app-firefox@a1b2.service", "Web Content"), "firefox");
        assert_eq!(t("app-org.kde.discover.notifier@autostart.service", "x"), "org.kde.discover.notifier");
        assert_eq!(t("app-kitty\\x2dopen-12.scope", "x"), "kitty-open");
        assert_eq!(t("akonadi_control.service", "mariadbd"), "akonadi_control");
        assert_eq!(t("dbus-:1.2-org.kde.kwalletd6@0.service", "x"), "org.kde.kwalletd6");
        assert_eq!(t("kitty-1-0.scope", "nano"), "nano");
        assert_eq!((t("init.scope", "a"), t("", "b"), t("user@1000.service", "c")), ("a".into(), "b".into(), "c".into()));
        let me = Proc::read(std::process::id() as i32).unwrap();
        let app = Program { unit: "app-flatpak-x-1.scope".into(), ..Program::default() };
        assert_eq!(origin(&me, &app), "Flatpak");
        assert_eq!(origin(&me, &p("x", true, "", "")), "THORNS");
        assert!(describe(&me, &app).contains("(started by "));
    }

    #[test]
    fn only_the_group_of_a_program_is_frozen_as_a_whole() {
        let u = "/user.slice/user-1000.slice/user@1000.service";
        let (app, term) = (format!("{u}/app.slice/app-x-1.scope"), format!("{u}/app.slice/kitty-1-0.scope"));
        let staying = [term.as_str(), "/user.slice/user-1000.slice/session-2.scope"];
        assert!(may_freeze_group(&app, &staying));
        assert!(!may_freeze_group(&term, &staying), "the shell of the user lives there");
        for bad in ["", "/", u, "/system.slice/x.service", "/user.slice", "/user.slice/user-1000.slice", "/user.slice/user-1000.slice/session-2.scope", "/user.slice/user-1000.slice/../../x.scope"] {
            assert!(!may_freeze_group(bad, &staying), "{bad}");
        }
        assert!(!may_freeze_group(&app, &[&format!("{app}/inner.scope")]));
        assert!(may_freeze_group(&app, &[&format!("{app}2")]));
        // 25 Dec 2026: after a restart during PANIC the login screen stayed black.
        for greeter in ["user@175.service/init.scope", "user@175.service/session.slice/dbus-broker.service", "session-c1.scope"] {
            assert!(!may_freeze_group(&format!("/user.slice/user-175.slice/{greeter}"), &[]), "{greeter}");
        }
    }

    #[test]
    fn somebody_is_in_there_and_nobody_was_seen() {
        let root = Paths::temp("groups").panic;
        let put = |g: &str, events: &str, procs: &str| {
            let d = root.join(g);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("cgroup.events"), format!("{events}\nfrozen 0\n")).unwrap();
            fs::write(d.join("cgroup.procs"), procs).unwrap();
        };
        put("user.slice", "populated 1", "");
        put("user.slice/seen.scope", "populated 1", "5\n");
        put("user.slice/empty.scope", "populated 0", "");
        put("user.slice/trick.scope", "populated 1", &format!("{}\n", i32::MAX));
        put("user.slice/root.scope", "populated 1", "1\n");
        let mut out = Vec::new();
        hiding(&root, "/user.slice", &HashSet::from(["/user.slice/seen.scope"]), &mut out);
        assert_eq!(out, ["/user.slice/trick.scope"]);
    }

    #[test]
    fn a_flood_does_not_fill_the_diary() {
        let paths = Paths::temp("diary");
        let mut d = Diary { file: paths.panic.clone(), report: paths.reports.clone(), lines: 0 };
        (0..2000).for_each(|i| d.write(&format!("froze {i}")));
        let lines = screen::read_since(&paths.panic);
        assert_eq!(lines.len(), LINES_MAX);
        assert!(lines[LINES_MAX - 1].1.contains("too much") && lines[0].1 == "froze 0");
        fs::write(&paths.panic, "").unwrap();
    }

    #[test]
    fn knows_what_it_had_stopped_before_it_was_ended() {
        let paths = Paths::temp("again");
        fs::create_dir_all(&paths.panic).unwrap();
        fs::write(paths.panic.join("stopped"), "12 345 bash x\nbroken\n7 8 y\n").unwrap();
        assert_eq!(stopped_before(&paths), HashSet::from([(12, 345), (7, 8)]));
        assert!(current(&paths).is_none());
        save(&paths, &json!({"since": 5})).unwrap();
        assert_eq!(current(&paths).unwrap().on["since"], 5);
    }

    #[test]
    fn a_tool_that_hangs_is_given_up() {
        assert_eq!(tool(Command::new("echo").arg("hi"), 5).unwrap(), "hi");
        assert!(tool(&mut Command::new("false"), 5).is_err() && tool(&mut Command::new("/no/such"), 5).is_err());
        assert!(tool(Command::new("sleep").arg("60"), 1).unwrap_err().to_string().contains("too long"));
        // More than fits into a pipe.
        assert_eq!(tool(Command::new("sh").args(["-c", "yes | head -c 300000"]), 10).unwrap().len(), 299_999);
    }

    #[test]
    fn the_report_is_kept_and_old_ones_go() {
        let paths = Paths::temp("panic-report");
        let text = report(&json!({"notes": ["x"]}), &Look { all: Vec::new(), system: 0 });
        assert!(text.contains("WAS TALKING TO THE INTERNET\n    nobody") && text.contains("PROBLEMS\n    x"));
        for day in 0..25 {
            write_report(&paths, 86_400 * (day + 1), &text).unwrap();
        }
        let left: Vec<_> = fs::read_dir(&paths.reports).unwrap().flatten().collect();
        assert_eq!(left.len(), 20);
        let twice = [0, 1].map(|_| write_report(&paths, 86_400 * 25, &text).unwrap());
        assert!(twice[0] != twice[1] && twice[0].to_string_lossy().ends_with("_2.txt"));
    }
}
