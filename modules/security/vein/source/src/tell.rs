//! In the session of the user (vein-tell): says what the scan has to say, with a sound,
//! and brings the result to the front.

use crate::data::{self, text};
use spine_core::util::{html_escape, printable};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

fn does(name: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(name).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn notify(urgency: &str, icon: &str, title: &str, body: &str) {
    does("notify-send", &["-a", "VEIN", "-u", urgency, "-i", icon, "-t", "0", title, &html_escape(&printable(body))]);
}

/// "1 critical, 2 low"
fn numbers(v: &Value) -> String {
    let names = ["info", "low", "medium", "high", "critical"];
    let n: Vec<u64> = v["found"].as_array().into_iter().flatten().filter_map(Value::as_u64).collect();
    let all: Vec<String> = n.iter().zip(names).rev().filter(|(n, _)| **n > 0).map(|(n, name)| format!("{n} {name}")).collect();
    if all.is_empty() { "Nothing found".into() } else { all.join(", ") }
}

/// KDE does not let a window push itself to the front; a script of KWin may.
fn to_the_front(script: &str) {
    let kwin = |path: &str, rest: &[&str]| {
        let mut a = vec!["--user", "--timeout=3", "--auto-start=no", "call", "org.kde.KWin", path];
        a.extend(rest);
        does("busctl", &a)
    };
    let scripting = "org.kde.kwin.Scripting";
    kwin("/Scripting", &[scripting, "unloadScript", "s", "vein"]);
    let Some(id) = kwin("/Scripting", &[scripting, "loadScript", "ss", script, "vein"]) else { return };
    // It is unloaded next time: `run` comes back before the script was read.
    kwin(&format!("/Scripting/Script{}", id.trim_start_matches("i ")), &["org.kde.kwin.Script", "run"]);
}

/// `vein tell <script for KWin> <sound: done> <sound: critical> <terminal and its options>`
pub fn run(args: &[String]) -> i32 {
    // systemd does not start this again for what is written while it is busy.
    let when = || fs::metadata(data::run("tell.json")).and_then(|m| m.modified()).ok();
    let mut seen = when();
    let mut code = one(args);
    while when() != seen {
        seen = when();
        code = one(args);
    }
    code
}

fn one(args: &[String]) -> i32 {
    let [script, done, critical, terminal @ ..] = args else { return 2 };
    let v = data::load(&data::run("tell.json"));
    if text(&v, "what") == "critical" {
        let locked = if text(&v, "state") == "LOCKED" { "Locked where it is, not moved, not deleted." } else { "It could NOT be locked." };
        notify("critical", "dialog-error", "VEIN: CRITICAL", &format!("{} · {}. {locked}", text(&v, "path"), text(&v, "kind")));
        does("pw-play", &[critical]);
        return 0;
    }
    if text(&v, "what") != "done" {
        return 0;
    }
    let open = fs::read_to_string(data::run("screen")).is_ok_and(|p| Path::new("/proc").join(p.trim()).exists());
    if !open {
        // A unit of its own: this one is over in a second.
        let mut a = vec!["--user", "--collect", "--quiet", "--"];
        a.extend(terminal.iter().map(String::as_str));
        does("systemd-run", &a);
        thread::sleep(Duration::from_millis(1200));
    }
    to_the_front(script);
    notify("normal", "security-high", &format!("VEIN: {} scan finished", text(&v, "target")), &numbers(&v));
    does("pw-play", &[done]);
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_worst_comes_first() {
        assert_eq!(numbers(&json!({"found": [0, 2, 0, 1, 3]})), "3 critical, 1 high, 2 low");
        assert_eq!(numbers(&json!({"found": [0, 0, 0, 0, 0]})), "Nothing found");
    }
}
