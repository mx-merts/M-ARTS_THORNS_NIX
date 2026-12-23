//! NERV NOTIFY: runs once at login (nerv-notify user service). Waits for the
//! boot scan, then shows what is worth knowing. Silent when all is well.
//!
//! NERV WATCH: runs every few minutes (nerv-watch user timer). Only looks for
//! STUCK parts and tells about each one once, when it gets stuck; a part that
//! recovers and sticks again is told about again. It also tells once what NERV
//! RESCUE did at boot. Remembers what it told in $XDG_RUNTIME_DIR/nerv-watch
//! (gone at logout).
//!
//! --DRY prints the notifications instead of sending them.

use crate::model::{Part, State};
use crate::scan::{self, Scan};
use crate::state;
use crate::sys::{self, p};
use std::process::{Command, Stdio};

pub struct Note {
    pub title: String,
    pub body: String,
    /// Stays on screen until closed.
    pub sticky: bool,
    pub icon: &'static str,
}

pub fn build(scan: &Scan) -> Vec<Note> {
    let mut notes = Vec::new();
    let r = &scan.rec;
    if !r.ok() {
        notes.push(Note {
            title: format!("{} DETECTED", r.detected),
            body: format!("{} RECOMMENDED (current: {}) ── reboot and pick it in GRUB", r.recommended, r.current),
            sticky: true,
            icon: "video-display",
        });
    }
    let bound: Vec<&str> = scan.boot.bound.iter().map(|(_, n)| n.as_str()).collect();
    if !bound.is_empty() {
        notes.push(Note {
            title: format!("{} DEVICE{} BOUND AT BOOT", bound.len(), plural(bound.len())),
            body: format!("{} ── run NERV", bound.join(", ")),
            sticky: false,
            icon: "preferences-system",
        });
    }
    let unbound: Vec<String> = scan
        .devices
        .iter()
        .filter(|d| d.state == State::NotBound && d.part != Part::Fingerprint)
        .map(|d| d.name.clone())
        .chain(
            scan.boot
                .failed
                .iter()
                .filter(|(path, _, _)| !scan.devices.iter().any(|d| &d.sys == path))
                .map(|(_, n, _)| n.clone()),
        )
        .collect();
    if !unbound.is_empty() {
        notes.push(Note {
            title: format!("{} DEVICE{} SEEN BUT NOT BOUND", unbound.len(), plural(unbound.len())),
            body: format!("{} ── run NERV", unbound.join(", ")),
            sticky: true,
            icon: "dialog-warning",
        });
    }
    notes.extend(stuck_notes(scan).into_iter().map(|(_, n)| n));
    for fp in scan.of(Part::Fingerprint) {
        notes.push(Note {
            title: "FINGERPRINT READER DETECTED".into(),
            body: format!("{} ── {}", fp.name, fp.note.to_lowercase()),
            sticky: false,
            icon: "fingerprint",
        });
    }
    notes
}

/// One sticky note per STUCK part, keyed by its sysfs path.
pub fn stuck_notes(scan: &Scan) -> Vec<(String, Note)> {
    let mut out = Vec::new();
    for part in Part::ALL {
        for (i, d) in scan.of(part).iter().enumerate().filter(|(_, d)| d.state == State::Stuck) {
            let tag = part.short().unwrap_or(part.name());
            let iface = d.info.iter().find(|(k, _)| k == "INTERFACE").map(|(_, v)| format!(" ({v})")).unwrap_or_default();
            out.push((
                d.sys.display().to_string(),
                Note {
                    title: format!("{} {} STUCK", part.name(), i + 1),
                    body: format!("{}{iface}: link up, nothing received ── sudo NERV {tag} {} RESET", d.name, i + 1),
                    sticky: true,
                    icon: "network-error",
                },
            ));
        }
    }
    out
}

/// One note per network card that NERV RESCUE has reset at boot.
fn rescue_notes(list: &[state::Rescue]) -> Vec<(String, Note)> {
    list.iter()
        .map(|r| {
            let fixed = r.outcome == state::FIXED;
            let note = Note {
                title: format!("ETHERNET {}", if fixed { "WAS STUCK, FIXED" } else { "RESET DID NOT HELP" }),
                body: if fixed {
                    format!("{} ({}): came up receiving nothing ── reset at boot, works again", r.name, r.iface)
                } else {
                    format!("{} ({}): {} ── shut down, wait 10 seconds, start again", r.name, r.iface, r.outcome)
                },
                sticky: !fixed,
                icon: if fixed { "network-wired" } else { "network-error" },
            };
            (format!("rescue {}", r.path.display()), note)
        })
        .collect()
}

/// Notes to send now: stuck parts not told about yet. Returns them and the
/// new "told" list (only parts still stuck stay in it).
pub fn fresh(stuck: Vec<(String, Note)>, told: &[String]) -> (Vec<Note>, Vec<String>) {
    let now: Vec<String> = stuck.iter().map(|(k, _)| k.clone()).collect();
    let notes = stuck.into_iter().filter(|(k, _)| !told.contains(k)).map(|(_, n)| n).collect();
    (notes, now)
}

pub fn watch(dry: bool) -> i32 {
    let file = std::env::var_os("XDG_RUNTIME_DIR")
        .map(|d| std::path::PathBuf::from(d).join("nerv-watch"))
        .unwrap_or_else(|| std::env::temp_dir().join("nerv-watch"));
    let told: Vec<String> = std::fs::read_to_string(&file).unwrap_or_default().lines().map(str::to_string).collect();
    let mut all = stuck_notes(&scan::scan());
    all.extend(rescue_notes(&state::load_rescues()));
    let (notes, now) = fresh(all, &told);
    for n in &notes {
        if dry {
            println!("[{}] {}\n    {}", if n.sticky { "sticky" } else { "normal" }, n.title, n.body);
        } else {
            send(n);
        }
    }
    if dry && notes.is_empty() {
        println!("(nothing stuck, nothing rescued)");
    }
    if !dry {
        let _ = std::fs::write(&file, now.join("\n"));
    }
    0
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "S" }
}

fn send(n: &Note) {
    let expire = if n.sticky { "0" } else { "-1" };
    let _ = Command::new("notify-send")
        .args(["-a", "ƝΞᚱꝞ", "-i", n.icon, "-t", expire, &n.title, &escape(&n.body)])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

pub fn run(dry: bool) -> i32 {
    // The boot scan may still be running right after login.
    let boot_file = p(&format!("{}/boot", state::DIR));
    for _ in 0..45 {
        if boot_file.exists() {
            break;
        }
        sys::sleep_ms(2000);
    }
    let scan = scan::scan();
    let notes = build(&scan);
    for n in &notes {
        if dry {
            println!("[{}] {}\n    {}", if n.sticky { "sticky" } else { "normal" }, n.title, n.body);
        } else {
            send(n);
        }
    }
    if dry && notes.is_empty() {
        println!("(nothing to say: right session, everything bound)");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(t: &str) -> Note {
        Note { title: t.into(), body: String::new(), sticky: true, icon: "x" }
    }

    #[test]
    fn a_rescue_is_told_in_plain_words() {
        let r = |outcome: &str| state::Rescue {
            path: "/sys/eth".into(),
            name: "Realtek RTL8168".into(),
            iface: "enp4s0".into(),
            outcome: outcome.into(),
        };
        let n = rescue_notes(&[r(state::FIXED), r("still receives nothing")]);
        assert_eq!(n[0].1.title, "ETHERNET WAS STUCK, FIXED");
        assert!(!n[0].1.sticky && n[1].1.sticky);
        assert!(n[1].1.body.contains("still receives nothing"));
    }

    #[test]
    fn watch_tells_once_and_again_after_recovery() {
        let stuck = || vec![("/sys/eth".to_string(), note("ETHERNET 1 STUCK"))];
        let (n, told) = fresh(stuck(), &[]);
        assert_eq!(n.len(), 1);
        let (n, told) = fresh(stuck(), &told);
        assert!(n.is_empty()); // already told
        let (n, told) = fresh(vec![], &told);
        assert!(n.is_empty() && told.is_empty()); // recovered
        let (n, _) = fresh(stuck(), &told);
        assert_eq!(n.len(), 1); // stuck again: told again
    }
}
