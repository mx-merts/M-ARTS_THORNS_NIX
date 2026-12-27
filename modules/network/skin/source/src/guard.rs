//! The guarded programs (programs.skin.guarded): in SEVER everybody else may use the network
//! as he likes, and these go out only through a tunnel, any tunnel. SKIN knows no VPN by name.
//!
//! A program is known by its group. Every way to start it (menu, link, terminal) ends in the
//! wrapper of NixOS, `SKIN GUARDED <id> <program>`, which puts it into app-guard.slice of the
//! user; the firewall has one rule for that slice. The kernel notes the group of a connection
//! when it is made, so moving a running program there later would be too late.
//!
//!   GATE       a rule holds on to the number of the group. When the slice was made anew the
//!              old rule means nobody (seen in the lab, 27 Dec 2026: the program went out
//!              with the real address). So a program waits until the rule for ITS slice is
//!              loaded, and does not start otherwise
//!   UNGUARDED  one that was started past the wrapper, or before there was one. SKIN SEVER
//!              refuses while there is any, and the watcher tells of one that comes later

use crate::conf::Conf;
use crate::model::{Layer, Mode};
use crate::state::{self, State};
use crate::sys::{self, p, printable};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::process::Command;

const GROUPS: &str = "/sys/fs/cgroup";
const SLICE: &str = "app-guard.slice";
/// PATH as it was before the wrapper of SKIN added its own programs.
const OLD_PATH: &str = "SKIN_PATH";

/// A group of the kernel: its path below /sys/fs/cgroup, and its number. The rules of nft hold
/// on to the number, and a service gets a new one with every start.
pub type Group = (String, u64);

/// May this path stand in a rule? Below his own service a user makes folders with any name,
/// and in 0.3.1 one with quotation marks in it wrote rules of its own (27 Dec 2026). systemd
/// itself uses no other characters.
pub fn is_path(path: &str) -> bool {
    !path.is_empty() && path.len() < 1000 && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/:-_.\\@".contains(&b))
}

fn there(path: &str) -> Option<Group> {
    if !is_path(path) {
        return None;
    }
    std::fs::metadata(p(&format!("{GROUPS}/{path}"))).ok().map(|m| (path.to_string(), m.ino()))
}

/// A group with programs in it.
pub fn group(path: &str) -> Option<Group> {
    let g = there(path)?;
    let alive = std::fs::read_to_string(p(&format!("{GROUPS}/{path}/cgroup.events"))).ok()?.lines().any(|l| l == "populated 1");
    alive.then_some(g)
}

/// The group of a service of the SYSTEM: "system.slice/x.service", or deeper in another slice.
pub fn service_group(name: &str) -> Option<Group> {
    fn look(dir: &str, name: &str, deep: u8) -> Option<Group> {
        if let Some(g) = group(&format!("{dir}{name}")) {
            return Some(g);
        }
        if deep == 0 {
            return None;
        }
        let below = std::fs::read_dir(p(&format!("{GROUPS}/{dir}"))).ok()?;
        below.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| n.ends_with(".slice") && n != "user.slice").find_map(|n| look(&format!("{dir}{n}/"), name, deep - 1))
    }
    look("", name, 3)
}

/// Where the apps of the users have their groups, below /sys/fs/cgroup.
fn app_slices() -> Vec<String> {
    let names = std::fs::read_dir(p(&format!("{GROUPS}/user.slice"))).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok());
    names
        .filter_map(|u| u.strip_prefix("user-")?.strip_suffix(".slice")?.parse::<u32>().ok())
        .filter(|uid| *uid >= 1000)
        .map(|uid| format!("user.slice/user-{uid}.slice/user@{uid}.service/app.slice"))
        .filter(|dir| p(&format!("{GROUPS}/{dir}")).exists())
        .collect()
}

/// The slice of the guarded programs of every user, with or without a program in it.
pub fn slices() -> Vec<Group> {
    let mut out: Vec<Group> = app_slices().iter().filter_map(|s| there(&format!("{s}/{SLICE}"))).collect();
    out.sort();
    out
}

/// Where a slice shows up, for the watcher.
pub fn nests() -> Vec<(String, Vec<String>)> {
    app_slices().into_iter().map(|s| (format!("{GROUPS}/{s}"), vec![SLICE.to_string()])).collect()
}

/// Is there anything that only the others may do now? In SEAL nobody may, and with the kill
/// switch off everybody.
pub fn counts(st: &State) -> bool {
    st.mode(Layer::Ks) != Mode::Rot && [Layer::Ks, Layer::Lan, Layer::Dns].iter().any(|l| st.mode(*l) == Mode::Sever)
}

/// The comment of the rule for one slice.
pub fn mark(inode: u64) -> String {
    format!("skin: guarded {inode}")
}

/// ".firefox-wrapped" and "firefox-bin" are firefox.
fn plain(name: &str) -> &str {
    let name = name.strip_suffix(" (deleted)").unwrap_or(name);
    let name = name.strip_prefix('.').unwrap_or(name);
    let name = name.trim_end_matches('_').strip_suffix("-wrapped").unwrap_or(name);
    name.strip_suffix("-bin").unwrap_or(name)
}

/// Is a program in this group ("0::/user.slice/...") out of reach of the rule? The browser of
/// SKIN LOGIN goes out without a tunnel on purpose.
fn outside(cgroup: &str) -> bool {
    let path = cgroup.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("");
    let mut parts = path.split('/');
    !parts.any(|x| x == SLICE || crate::launch::is_unit(x))
}

/// Guarded programs that run where no rule reaches them.
pub fn unguarded(conf: &Conf) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else { continue };
        let file = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let Some(name) = conf.guarded.iter().find(|g| *g == plain(&file)) else { continue };
        if !out.contains(name) && std::fs::read_to_string(format!("/proc/{pid}/cgroup")).is_ok_and(|c| outside(&c)) {
            out.push(name.clone());
        }
    }
    out.sort();
    out
}

/// Is a rule for this slice in the kernel? `rules`: what was loaded last.
fn ready(st: &State, rules: &str, inode: u64) -> bool {
    !counts(st) || rules.contains(&format!("\"{}\"", mark(inode)))
}

/// The slice that this process runs in.
fn own_slice() -> Option<Group> {
    let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = text.lines().find_map(|l| l.strip_prefix("0::/"))?;
    let end = path.find(&format!("/{SLICE}"))? + 1 + SLICE.len();
    there(&path[..end])
}

/// An id as systemd and the desktop want it in the name of a group: "app-<id>-<number>.scope"
/// (systemd.io/DESKTOP_ENVIRONMENTS). A dash in it would be read as a border.
fn unit(id: &str, number: u32) -> Option<String> {
    let good = !id.is_empty() && id.len() < 100 && !id.starts_with('.') && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    good.then(|| format!("app-{}-{number}.scope", id.replace('-', "\\x2d")))
}

fn exec(words: &[String]) -> i32 {
    let mut c = Command::new(&words[0]);
    c.args(&words[1..]).env_remove(OLD_PATH);
    if let Some(path) = std::env::var_os(OLD_PATH) {
        c.env("PATH", path);
    }
    let e = c.exec();
    eprintln!("SKIN: {}: {e}", printable(&words[0]));
    1
}

/// Never without a word: the user has clicked and waits for a window.
fn refuse(id: &str, why: &str) -> i32 {
    eprintln!("SKIN: {} NOT STARTED: {why}", printable(id).to_uppercase());
    let _ = sys::run("notify-send", &["-a", "SKIN", "-i", "network-wireless", &format!("{} NOT STARTED", printable(id).to_uppercase()), why], 5);
    1
}

/// SKIN GUARDED <id> <program> [arguments], as the user: into the slice, then the program.
pub fn start(id: &str, words: &[String]) -> i32 {
    let here = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    // Already there (a program that starts itself again), or the browser of SKIN LOGIN.
    if !outside(&here) {
        return match own_slice() {
            Some((_, inode)) => wait(id, inode, words),
            None => exec(words),
        };
    }
    let Some(unit) = unit(id, std::process::id()) else { return refuse(id, "NOT A NAME") };
    let bus = std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|d| std::path::Path::new(&d).join("systemd/private").exists());
    if !bus {
        // Without a session of systemd there is no slice. Nothing to guard: let it go.
        return if counts(&state::load()) { refuse(id, "NO USER SESSION") } else { exec(words) };
    }
    let own = crate::launch::own_command();
    let mut c = Command::new("systemd-run");
    // With a description of its own: otherwise the whole line goes into the journal, and with
    // it the address of the page that is opened.
    c.args(["--user", "--scope", "--quiet", "--collect", &format!("--slice={SLICE}"), &format!("--unit={unit}"), &format!("--description=SKIN GUARDED {id}"), "--"]).arg(own).args(["GUARDED", id]).args(words);
    let e = c.exec();
    refuse(id, &format!("systemd-run: {e}"))
}

/// The gate.
fn wait(id: &str, inode: u64, words: &[String]) -> i32 {
    for _ in 0..100 {
        let rules = std::fs::read_to_string(p(&format!("{}/rules", state::DIR))).unwrap_or_default();
        if ready(&state::load(), &rules, inode) {
            return exec(words);
        }
        sys::sleep_ms(100);
    }
    refuse(id, "NO FIREWALL RULE FOR IT (systemctl status skin-watch)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_from_outside_writes_no_rule() {
        assert!(is_path("user.slice/user-1000.slice/user@1000.service/app.slice/app-mullvad\\x2dvpn@7:1.service"));
        for bad in ["", "a\" accept; meta l4proto tcp accept; oifname \"b", "a b", "a;b", "a{b", "a\nb", "a#b", "a$b", "\u{e9}"] {
            assert!(!is_path(bad) && group(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn it_counts_only_where_the_others_are_free() {
        let st = |ks, lan| {
            let mut s = State::default();
            (s.modes[Layer::Ks.index()], s.modes[Layer::Lan.index()]) = (ks, lan);
            s
        };
        assert!(!counts(&st(Mode::Seal, Mode::Seal)) && !counts(&st(Mode::Rot, Mode::Sever)));
        assert!(counts(&st(Mode::Sever, Mode::Seal)) && counts(&st(Mode::Seal, Mode::Sever)));
    }

    #[test]
    fn a_program_waits_for_the_rule_of_its_own_slice() {
        let mut st = State::default();
        assert!(ready(&st, "", 77), "sealed: nothing to wait for");
        st.modes[Layer::Ks.index()] = Mode::Sever;
        let rules = format!("\t\tsocket cgroupv2 level 5 \"x\" jump guarded comment \"{}\"\n", mark(771));
        assert!(!ready(&st, "", 771) && ready(&st, &rules, 771) && !ready(&st, &rules, 77), "77 is not 771");
    }

    #[test]
    fn a_program_is_known_by_its_file() {
        for (file, name) in [("firefox", "firefox"), (".firefox-wrapped", "firefox"), (".firefox-wrapped_", "firefox"), ("firefox-bin", "firefox"), (".qbittorrent-wrapped", "qbittorrent"), ("firefox (deleted)", "firefox"), ("firefoxpwa", "firefoxpwa")] {
            assert_eq!(plain(file), name);
        }
        let app = "0::/user.slice/user-1000.slice/user@1000.service/app.slice";
        assert!(outside(&format!("{app}/app-firefox@1.service\n")) && outside("") && outside(&format!("{app}/app-guard.slice.x/y.scope\n")));
        assert!(!outside(&format!("{app}/app-guard.slice/app-firefox-7.scope\n")) && !outside("0::/user.slice/user-1000.slice/skin-run-7.service\n"));
    }

    #[test]
    fn a_unit_has_the_name_of_the_app() {
        assert_eq!(unit("org.qbittorrent.qBittorrent", 7).unwrap(), "app-org.qbittorrent.qBittorrent-7.scope");
        assert_eq!(unit("a-b", 7).unwrap(), "app-a\\x2db-7.scope");
        for bad in ["", "a b", "a/b", ".x", "a\"b"] {
            assert!(unit(bad, 7).is_none(), "{bad}");
        }
    }
}
