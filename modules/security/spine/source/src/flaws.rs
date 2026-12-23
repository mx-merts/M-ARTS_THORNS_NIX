//! FLAWS: things that are not an attack but should not go unnoticed. The last
//! shutdown was not clean, or a service has failed. When it is over, the entry
//! is marked as solved and leaves the report.

use crate::event::{open_flaws, read_events, str_of, u64_of, Hub};
use crate::paths::Paths;
use crate::util::local_time;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;

const NOT_CLEAN: &str = "The last shutdown was not clean";
const FAILED: &str = "Service failed: ";

fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_string()
}

/// When this boot began (seconds since 1970); 0 = unknown.
fn boot_time() -> u64 {
    let stat = fs::read_to_string("/proc/stat").unwrap_or_default();
    stat.lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok()).unwrap_or(0)
}

/// Call once at start, BEFORE state.json is written again. While the daemon
/// runs, `alive` holds this boot's id; stopping the service (also at shutdown)
/// removes it. If another boot's id is still there, that boot was cut off.
/// Not seen: power lost in the last seconds of a shutdown.
pub fn check_last_shutdown(paths: &Paths, hub: &Hub) -> io::Result<bool> {
    check(paths, hub, &boot_id(), boot_time())
}

fn check(paths: &Paths, hub: &Hub, boot: &str, booted: u64) -> io::Result<bool> {
    let left = fs::read_to_string(&paths.alive).unwrap_or_default();
    let cut = !left.trim().is_empty() && left.trim() != boot;
    // Said about an earlier boot: since then there was at least one more
    // shutdown, and it is judged here.
    hub.solve(|e| str_of(e, "title") == NOT_CLEAN && u64_of(e, "ts") < booted);
    if cut {
        let seen = fs::read(&paths.state)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .map(|v| u64_of(&v, "heartbeat"))
            .filter(|t| *t > 0)
            .map_or("time unknown".to_string(), |t| format!("last sign of life: {}", local_time(t)));
        hub.emit(
            "medium",
            "system",
            NOT_CLEAN,
            &format!("power cut, forced power-off, or the SSD was disconnected; {seen}"),
            None,
        );
    }
    let mut f = OpenOptions::new().create(true).write(true).truncate(true).mode(0o640).open(&paths.alive)?;
    writeln!(f, "{boot}")?;
    f.sync_all()?;
    if let Some(dir) = paths.alive.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(cut)
}

/// Reports a service that is failed in two checks in a row (a minute apart), so
/// one that recovers by itself stays quiet. It is solved when two checks in a
/// row no longer show it.
pub struct FailedUnits {
    before: BTreeSet<String>,
    told: BTreeSet<String>,
}

#[derive(Default, Debug, PartialEq, Eq)]
struct Change {
    failed: Vec<String>,
    solved: Vec<String>,
}

impl FailedUnits {
    /// Goes on where the last run stopped: a service it reported is not reported
    /// again, and may have been repaired by a restart.
    pub fn new(paths: &Paths) -> Self {
        let events = read_events(&paths.events).unwrap_or_default();
        let told: BTreeSet<String> =
            open_flaws(&events).iter().filter_map(|e| str_of(e, "title").strip_prefix(FAILED)).map(str::to_string).collect();
        FailedUnits { before: told.clone(), told }
    }

    pub fn poll(&mut self, hub: &Hub) {
        let out = Command::new("systemctl")
            .args(["list-units", "--state=failed", "--plain", "--no-legend", "--full", "--no-pager"])
            .output();
        let Ok(o) = out else { return };
        if !o.status.success() {
            return;
        }
        let change = self.step(&String::from_utf8_lossy(&o.stdout));
        if !change.solved.is_empty() {
            hub.solve(|e| str_of(e, "title").strip_prefix(FAILED).is_some_and(|u| change.solved.iter().any(|s| s == u)));
        }
        for u in change.failed {
            hub.emit("medium", "system", &format!("{FAILED}{u}"), &format!("systemctl status {u}"), None);
        }
    }

    fn step(&mut self, text: &str) -> Change {
        let now: BTreeSet<String> =
            text.lines().filter_map(|l| l.split_whitespace().next()).map(str::to_string).collect();
        let twice = |u: &&String| now.contains(*u) == self.before.contains(*u);
        let c = Change {
            failed: now.difference(&self.told).filter(twice).cloned().collect(),
            solved: self.told.difference(&now).filter(twice).cloned().collect(),
        };
        self.told.extend(c.failed.iter().cloned());
        self.told.retain(|u| !c.solved.contains(u)); // may be reported again later
        self.before = now;
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::book_of;
    use crate::util;

    #[test]
    fn notices_a_cut_boot_once() {
        let p = Paths::temp("alive");
        let hub = Hub::new(p.clone());
        assert!(!check(&p, &hub, "boot-1", 0).unwrap()); // first start ever
        assert!(!check(&p, &hub, "boot-1", 0).unwrap()); // restarted in the same boot
        fs::write(&p.state, r#"{"heartbeat":1797955722}"#).unwrap();
        assert!(check(&p, &hub, "boot-2", 0).unwrap()); // never stopped: cut off
        fs::remove_file(&p.alive).unwrap(); // clean stop
        assert!(!check(&p, &hub, "boot-3", 0).unwrap());
        fs::write(&p.alive, "\0\0\0").unwrap(); // damaged by the cut itself
        fs::write(&p.state, "\0\0").unwrap();
        assert!(check(&p, &hub, "boot-4", 0).unwrap());
        let ev = read_events(&p.events).unwrap();
        assert_eq!(ev.len(), 2);
        assert!(ev.iter().all(|e| book_of(e) == "flaws"));
        assert!(str_of(&ev[0], "detail").contains("2026-12-2"));
        assert!(str_of(&ev[1], "detail").contains("time unknown"));
    }

    #[test]
    fn a_cut_is_solved_by_a_later_boot() {
        let p = Paths::temp("cutsolved");
        let hub = Hub::new(p.clone());
        let open = || open_flaws(&read_events(&p.events).unwrap_or_default()).len();
        fs::write(&p.alive, "boot-1").unwrap();
        assert!(check(&p, &hub, "boot-2", util::now() - 60).unwrap());
        assert_eq!(open(), 1);
        fs::remove_file(&p.alive).unwrap(); // the service restarts in the same boot
        assert!(!check(&p, &hub, "boot-2", util::now() - 60).unwrap());
        assert_eq!(open(), 1);
        fs::remove_file(&p.alive).unwrap();
        assert!(!check(&p, &hub, "boot-3", util::now() + 60).unwrap());
        assert_eq!(open(), 0);
    }

    #[test]
    fn reports_lasting_failures_and_their_end_once() {
        let p = Paths::temp("units");
        let mut f = FailedUnits::new(&p);
        let a = "a.service loaded failed failed Some thing\n";
        let failed = Change { failed: vec!["a.service".into()], ..Change::default() };
        let solved = Change { solved: vec!["a.service".into()], ..Change::default() };
        let quiet = Change::default();
        assert_eq!(f.step(a), quiet); // could still recover
        assert_eq!(f.step(""), quiet); // it did
        assert_eq!(f.step(a), quiet);
        assert_eq!(f.step(a), failed);
        assert_eq!(f.step(a), quiet);
        assert_eq!(f.step(""), quiet); // could be just a restart
        assert_eq!(f.step(a), quiet);
        assert_eq!(f.step(""), quiet);
        assert_eq!(f.step(""), solved);
        assert_eq!(f.step(""), quiet);
        assert_eq!(f.step(a), quiet);
        assert_eq!(f.step(a), failed); // failed again after being fixed
    }

    #[test]
    fn remembers_what_the_last_run_reported() {
        let p = Paths::temp("unitlog");
        let hub = Hub::new(p.clone());
        for u in ["a.service", "b.service"] {
            hub.emit("medium", "system", &format!("{FAILED}{u}"), "", None);
        }
        let mut f = FailedUnits::new(&p);
        let b = "b.service loaded failed failed Other\n";
        assert_eq!(f.step(b), Change::default());
        assert_eq!(f.step(b), Change { solved: vec!["a.service".into()], ..Change::default() });
        assert_eq!(f.step(b), Change::default(), "b is already in the book");
    }
}
