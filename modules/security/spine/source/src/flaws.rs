//! FLAWS: things that are not an attack but should not go unnoticed. The last
//! shutdown was not clean, or a service has failed.

use crate::event::{u64_of, Hub};
use crate::paths::Paths;
use crate::util::local_time;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;

fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_string()
}

/// Call once at start, BEFORE state.json is written again. While the daemon
/// runs, `alive` holds this boot's id; stopping the service (also at shutdown)
/// removes it. If another boot's id is still there, that boot was cut off.
/// Not seen: power lost in the last seconds of a shutdown.
pub fn check_last_shutdown(paths: &Paths, hub: &Hub) -> io::Result<bool> {
    check(paths, hub, &boot_id())
}

fn check(paths: &Paths, hub: &Hub, boot: &str) -> io::Result<bool> {
    let left = fs::read_to_string(&paths.alive).unwrap_or_default();
    let cut = !left.trim().is_empty() && left.trim() != boot;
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
            "The last shutdown was not clean",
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

/// Reports a service that is failed in two checks in a row (a minute apart),
/// so one that recovers by itself stays quiet.
#[derive(Default)]
pub struct FailedUnits {
    before: BTreeSet<String>,
    told: BTreeSet<String>,
}

impl FailedUnits {
    pub fn poll(&mut self, hub: &Hub) {
        let out = Command::new("systemctl")
            .args(["list-units", "--state=failed", "--plain", "--no-legend", "--full", "--no-pager"])
            .output();
        if let Ok(o) = out {
            if o.status.success() {
                for u in self.step(&String::from_utf8_lossy(&o.stdout)) {
                    hub.emit("medium", "system", &format!("Service failed: {u}"), &format!("systemctl status {u}"), None);
                }
            }
        }
    }

    fn step(&mut self, text: &str) -> Vec<String> {
        let now: BTreeSet<String> =
            text.lines().filter_map(|l| l.split_whitespace().next()).map(str::to_string).collect();
        self.told.retain(|u| now.contains(u)); // fixed: may be reported again later
        let new: Vec<String> =
            now.iter().filter(|u| self.before.contains(*u) && !self.told.contains(*u)).cloned().collect();
        self.told.extend(new.iter().cloned());
        self.before = now;
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{book_of, read_events, str_of};

    #[test]
    fn notices_a_cut_boot_once() {
        let p = Paths::temp("alive");
        let hub = Hub::new(p.clone());
        assert!(!check(&p, &hub, "boot-1").unwrap()); // first start ever
        assert!(!check(&p, &hub, "boot-1").unwrap()); // restarted in the same boot
        fs::write(&p.state, r#"{"heartbeat":1797955722}"#).unwrap();
        assert!(check(&p, &hub, "boot-2").unwrap()); // never stopped: cut off
        fs::remove_file(&p.alive).unwrap(); // clean stop
        assert!(!check(&p, &hub, "boot-3").unwrap());
        fs::write(&p.alive, "\0\0\0").unwrap(); // damaged by the cut itself
        fs::write(&p.state, "\0\0").unwrap();
        assert!(check(&p, &hub, "boot-4").unwrap());
        let ev = read_events(&p.events).unwrap();
        assert_eq!(ev.len(), 2);
        assert!(ev.iter().all(|e| book_of(e) == "flaws"));
        assert!(str_of(&ev[0], "detail").contains("2026-12-2"));
        assert!(str_of(&ev[1], "detail").contains("time unknown"));
    }

    #[test]
    fn reports_lasting_failures_once() {
        let mut f = FailedUnits::default();
        let a = "a.service loaded failed failed Some thing\n";
        assert!(f.step(a).is_empty()); // could still recover
        assert_eq!(f.step(a), ["a.service"]);
        assert!(f.step(a).is_empty());
        assert!(f.step("").is_empty());
        assert!(f.step(a).is_empty());
        assert_eq!(f.step(a), ["a.service"]); // failed again after being fixed
    }
}
