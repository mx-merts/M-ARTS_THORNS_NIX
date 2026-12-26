//! SKIN RUN <program>: one program that goes out beside the tunnel, for as long as it runs.
//! SKIN LOGIN: a browser for the login page of a cafe or a hotel, with the DNS of the
//! network and a profile that is thrown away.
//!
//! The program runs as the user, but its group belongs to the system (a system service in
//! the slice of the user): no other program of his can put itself into it. SPINE PANIC
//! sees and stops it like every program of the user. It starts only after the watcher has
//! opened the way (GATE), so its first packet is not lost.
//!
//! /run/skin/run/<unit>: "<group>\t<login 0|1>\t<name>"

use crate::except::{self, Group};
use crate::facts;
use crate::net;
use crate::state;
use crate::sys::{self, p, printable};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const RUNS: &str = "/run/skin/run";
const RESOLV: &str = "/run/skin/resolv";
/// A login page needs minutes, not hours.
const LOGIN_S: u32 = 600;
const PAGE: &str = "http://neverssl.com";

pub struct Run {
    pub unit: String,
    pub name: String,
    pub login: bool,
    /// None: it is not running (any more).
    pub group: Option<Group>,
}

/// Every program started with SKIN RUN. Files of those that ended are removed.
pub fn runs() -> Vec<Run> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(p(RUNS)).into_iter().flatten().flatten() {
        let unit = e.file_name().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(e.path()).unwrap_or_default();
        let f: Vec<&str> = text.trim_end().splitn(3, '\t').collect();
        let [path, login, name] = f[..] else { continue };
        let group = except::group(path);
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_none_or(|t| t.as_secs() > 30);
        if group.is_none() && old {
            done(&unit);
            continue;
        }
        out.push(Run { unit, name: printable(name), login: login == "1", group });
    }
    out.sort_by(|a, b| a.unit.cmp(&b.unit));
    out
}

pub fn done(unit: &str) {
    if is_unit(unit) {
        let _ = std::fs::remove_file(p(&format!("{RUNS}/{unit}")));
        let _ = std::fs::remove_file(p(&format!("{RESOLV}/{unit}")));
    }
}

fn is_unit(unit: &str) -> bool {
    unit.strip_prefix("skin-run-").and_then(|u| u.strip_suffix(".service")).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Waits (as root, before the program starts) until the watcher has opened the way.
pub fn gate(unit: &str) -> i32 {
    for _ in 0..150 {
        if facts::load().runs.iter().any(|(u, _, open)| u == unit && *open) {
            return 0;
        }
        sys::sleep_ms(100);
    }
    eprintln!("SKIN: the way out was not opened within 15 s");
    1
}

/// This program, with the wrapper of NixOS around it if there is one: that one knows where
/// nft and the others are.
pub fn own_command() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|_| "SKIN".into());
    let outer = exe.with_file_name("SKIN");
    if outer.exists() { outer } else { exe }
}

/// The user behind sudo, and the surroundings of the terminal he typed in. Only what a
/// program needs to find its windows, sound and settings: the list is visible to everyone.
struct Caller {
    uid: u32,
    gid: u32,
    vars: Vec<(String, String)>,
}

fn wanted(key: &str) -> bool {
    const NAMES: [&str; 14] = ["HOME", "USER", "LOGNAME", "SHELL", "PATH", "LANG", "TERM", "COLORTERM", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "LOCALE_ARCHIVE", "MOZ_ENABLE_WAYLAND"];
    const STARTS: [&str; 7] = ["LC_", "XDG_", "QT_", "GDK_", "GTK_", "NIXOS_", "XCURSOR_"];
    NAMES.contains(&key) || STARTS.iter().any(|s| key.starts_with(s))
}

fn caller() -> Option<Caller> {
    let id = |k: &str| std::env::var(k).ok()?.parse::<u32>().ok();
    let (uid, gid) = (id("SUDO_UID").filter(|u| *u >= 1000)?, id("SUDO_GID")?);
    // Upwards from here: sudo first, then the shell of the user.
    let mut pid = std::process::id();
    let mut vars = Vec::new();
    for _ in 0..12 {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let field = |k: &str| status.lines().find_map(|l| l.strip_prefix(k)).and_then(|r| r.split_whitespace().next()?.parse::<u32>().ok());
        if field("Uid:") == Some(uid) {
            let all = std::fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
            let pairs = all.split(|b| *b == 0).filter_map(|v| std::str::from_utf8(v).ok()?.split_once('='));
            vars = pairs.filter(|(k, v)| wanted(k) && !v.chars().any(char::is_control)).map(|(k, v)| (k.to_string(), v.to_string())).collect();
            break;
        }
        pid = field("PPid:").filter(|p| *p > 1)?;
    }
    Some(Caller { uid, gid, vars })
}

fn find(program: &str, path: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let good = |f: &Path| std::fs::metadata(f).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    if program.contains('/') {
        return std::fs::canonicalize(program).ok().filter(|f| good(f));
    }
    path.split(':').filter(|d| d.starts_with('/')).map(|d| Path::new(d).join(program)).find(|f| good(f))
}

/// SKIN RUN <program> [arguments], or SKIN LOGIN (`words` is empty). Err: why not.
pub fn start(words: &[String]) -> Result<i32, String> {
    let login = words.is_empty();
    let who = caller().ok_or("RUN IT WITH SUDO AS YOUR USER")?;
    let path = who.vars.iter().find(|(k, _)| k == "PATH").map(|(_, v)| v.clone()).unwrap_or_default();
    let (name, command) = if login {
        find("firefox", &path).ok_or("NO FIREFOX HERE")?;
        ("LOGIN".to_string(), vec![own_command().display().to_string(), "LOGIN-PAGE".into()])
    } else {
        let file = find(&words[0], &path).ok_or(format!("NO PROGRAM {}", printable(&words[0])))?;
        let mut all = vec![file.display().to_string()];
        all.extend_from_slice(&words[1..]);
        (words[0].rsplit('/').next().unwrap_or("?").to_string(), all)
    };
    let unit = format!("skin-run-{}.service", std::process::id());
    let slice = format!("user-{}.slice", who.uid);
    let own = own_command().display().to_string();
    let mut args: Vec<String> = ["--quiet", "--wait", "--collect", "--same-dir", "--service-type=exec"].map(String::from).to_vec();
    args.push(if std::io::IsTerminal::is_terminal(&std::io::stdin()) && !login { "--pty" } else { "--pipe" }.into());
    args.extend([format!("--unit={unit}"), format!("--uid={}", who.uid), format!("--gid={}", who.gid), format!("--slice={slice}"), format!("--description=SKIN RUN {}", printable(&name))]);
    args.extend(who.vars.iter().map(|(k, v)| format!("--setenv={k}={v}")));
    let mut set = |p: String| args.extend(["-p".to_string(), p]);
    set(format!("ExecStartPre=+{own} GATE {unit}"));
    set(format!("ExecStopPost=+{own} GATE-DONE {unit}"));
    if login {
        let net = net::scan();
        let servers = net.iface.as_deref().map(net::dns_servers).unwrap_or_default();
        if servers.is_empty() {
            return Err("THE NETWORK GIVES NO DNS SERVER".into());
        }
        let file = format!("{RESOLV}/{unit}");
        let text: String = servers.iter().map(|s| format!("nameserver {s}\n")).collect();
        sys::write_atomic(&p(&file), &text)?;
        // Names go straight to the network and not through resolved, which encrypts them.
        set("TemporaryFileSystem=/run/systemd/resolve".into());
        set(format!("BindReadOnlyPaths={file}:/run/systemd/resolve/stub-resolv.conf {file}:/run/systemd/resolve/resolv.conf"));
        set("InaccessiblePaths=-/run/nscd".into());
        set("RuntimeDirectory=skin-login".into());
        set("RuntimeDirectoryMode=0700".into());
        set(format!("RuntimeMaxSec={LOGIN_S}"));
    }
    args.push("--".into());
    args.extend(command);
    sys::write_atomic(&p(&format!("{RUNS}/{unit}")), &format!("user.slice/{slice}/{unit}\t{}\t{}\n", login as u8, printable(&name)))?;
    state::log(&if login { "SKIN LOGIN".into() } else { format!("SKIN RUN {name}") });
    let result = Command::new("systemd-run").args(&args).env_remove("RUNTIME_DIRECTORY").env_remove("STATE_DIRECTORY").status();
    done(&unit);
    result.map(|s| s.code().unwrap_or(1)).map_err(|e| format!("systemd-run: {e}"))
}

/// Inside SKIN LOGIN, as the user: Firefox with a profile that lives as long as the service.
pub fn login_page() -> i32 {
    let Some(dir) = std::env::var_os("RUNTIME_DIRECTORY") else { return 1 };
    let profile = Path::new(&dir).join("profile");
    // Its own encrypted DNS off (5 = by choice of the user), no first-start pages.
    let prefs = [
        ("network.trr.mode", "5"),
        ("network.dns.echconfig.enabled", "false"),
        ("dom.security.https_only_mode", "false"),
        ("dom.security.https_first", "false"),
        ("browser.aboutwelcome.enabled", "false"),
        ("browser.shell.checkDefaultBrowser", "false"),
        ("datareporting.policy.dataSubmissionEnabled", "false"),
        ("toolkit.telemetry.reportingpolicy.firstRun", "false"),
    ];
    let text: String = prefs.iter().map(|(k, v)| format!("user_pref(\"{k}\", {v});\n")).collect();
    if let Err(e) = std::fs::create_dir_all(&profile).and_then(|_| std::fs::write(profile.join("user.js"), text)) {
        eprintln!("SKIN: {e}");
        return 1;
    }
    let e = Command::new("firefox").arg("--no-remote").arg("--profile").arg(&profile).arg(PAGE).exec();
    eprintln!("SKIN: firefox: {e}");
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_harmless_surroundings_are_passed_on() {
        assert!(["PATH", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "LC_TIME"].iter().all(|k| wanted(k)));
        assert!(["LD_PRELOAD", "GITHUB_TOKEN", "SSH_AUTH_SOCK", "BASH_ENV"].iter().all(|k| !wanted(k)));
    }

    #[test]
    fn only_our_own_units_are_removed() {
        assert!(is_unit("skin-run-123.service"));
        for bad in ["skin-run-.service", "../state", "skin-run-1/../../state.service", "x.service"] {
            assert!(!is_unit(bad), "{bad}");
        }
    }

    #[test]
    fn a_program_is_found_like_the_shell_does_it() {
        assert_eq!(find("sh", "/nowhere:relative:/bin"), Some(PathBuf::from("/bin/sh")));
        assert!(find("sh", "relative").is_none() && find("/bin", "/bin").is_none() && find("no-such-thing", "/bin").is_none());
    }
}
