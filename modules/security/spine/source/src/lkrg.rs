//! LKRG (Linux Kernel Runtime Guard) messages: follows the kernel log and
//! reports LKRG detections. LKRG runs in log-only mode on THORNS
//! (modules/security/lkrg.nix), so these events are the only place a detected
//! kernel exploit attempt becomes visible.
//!
//! The kernel log is read where it is born (/dev/kmsg). Until 0.3 a journalctl
//! followed it instead, and with the one for ClamAV it kept 58 MB of journal
//! mapped all day (23 Dec 2026).
//!
//! Message prefixes (lkrg src/modules/print_log/p_lkrg_print_log.h):
//!   "LKRG: ALERT: ..."  a detected violation or attack     -> critical
//!   "LKRG: FATAL: ..."  LKRG itself failed fatally          -> medium
//!   "LKRG: FAULT: ..."  an LKRG error                       -> medium
//!   "LKRG: DYING: ..."  LKRG is being unloaded              -> medium
//!   "LKRG: STATE: ..."  a setting was changed at runtime   -> low
//!                       (e.g. "Changing 'kint_enforce' from 0 to 2")
//! Everything else (ALIVE/ISSUE/WATCH/DEBUG) is ignored.
//!
//! Known false alarm on every S3 sleep (LKRG 1.0.1): while suspending, the
//! kernel points current->thread.sp of the task that started the sleep
//! (systemd-sleep) at a temporary stack (arch/x86/kernel/acpi/sleep.c), and
//! LKRG reports that as a corrupted stack. Those exact messages, for that
//! process, are "info" ONLY between "PM: suspend entry (deep)" and
//! "PM: suspend exit". A process can rename itself to "systemd-sleep", so the
//! name alone is never enough; any other alert during sleep stays "critical".

use crate::event::Hub;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::thread;
use std::time::Duration;

/// The text of one record: "6,1234,5678901,-;LKRG: ...\n SUBSYSTEM=...". Only the
/// kernel's own: root can write to /dev/kmsg too, but never as facility 0.
fn message(record: &str) -> Option<&str> {
    let (head, text) = record.split_once(';')?;
    let level: u32 = head.split(',').next()?.parse().ok()?;
    (level >> 3 == 0).then(|| text.lines().next().unwrap_or("").trim())
}

/// (severity, title, detail) for a kernel message, if it is an LKRG message
/// worth reporting.
fn classify(msg: &str) -> Option<(&'static str, &'static str, String)> {
    let rest = msg.strip_prefix("LKRG: ")?;
    let (kind, detail) = rest.split_once(": ").unwrap_or((rest, ""));
    let detail = detail.trim().to_string();
    match kind {
        "ALERT" => Some(("critical", "LKRG: kernel integrity violation / exploit attempt", detail)),
        "FATAL" => Some(("medium", "LKRG fatal error", detail)),
        "FAULT" => Some(("medium", "LKRG error", detail)),
        "DYING" => Some(("medium", "LKRG is being unloaded", detail)),
        "STATE" => Some(("low", "LKRG setting changed", detail)),
        _ => None,
    }
}

/// Where the kernel log is relative to a suspend. Starts (and restarts) as
/// "awake", so a missed "entry" line can only cause an extra alarm.
#[derive(Default)]
struct Sleep {
    deep: bool,
}

impl Sleep {
    /// Feed every kernel message, in order.
    fn track(&mut self, msg: &str) {
        match msg {
            "PM: suspend entry (deep)" => self.deep = true,
            m if m.starts_with("PM: suspend entry") || m == "PM: suspend exit" => self.deep = false,
            _ => {}
        }
    }

    /// Is this ALERT detail the known S3 false alarm?
    fn explains(&self, detail: &str) -> bool {
        const KNOWN: [&str; 3] = [
            "DETECT: Task: Stack base invalid for pid ",
            "DETECT: Task: Stack size mismatch for pid ",
            "ALLOW: Task: pCFI validation failed for pid ",
        ];
        self.deep
            && KNOWN.iter().filter_map(|k| detail.strip_prefix(k)).any(|rest| {
                rest.strip_suffix(", name systemd-sleep")
                    .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
            })
    }
}

fn follow(hub: &Hub) -> io::Result<()> {
    let mut log = File::open("/dev/kmsg")?;
    log.seek(SeekFrom::End(0))?;
    let mut sleep = Sleep::default();
    let mut buf = [0u8; 8192]; // the kernel's own limit for one record
    loop {
        // One read, one record; it waits until there is one.
        let n = match log.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            // Overwritten before it was read: go on with the oldest one left.
            Err(e) if e.raw_os_error() == Some(libc::EPIPE) => continue,
            Err(e) => return Err(e),
        };
        let record = String::from_utf8_lossy(&buf[..n]);
        let Some(msg) = message(&record) else { continue };
        sleep.track(msg);
        if let Some((mut sev, mut title, detail)) = classify(msg) {
            if sev == "critical" && sleep.explains(&detail) {
                sev = "info";
                title = "LKRG: known false alarm during sleep";
            }
            let dk = format!("lkrg|{sev}|{detail}");
            hub.emit(sev, "lkrg", title, &detail, Some((&dk, 600)));
        }
    }
}

/// Never returns: opens the kernel log again if reading it ever fails.
pub fn run(hub: &Hub) {
    loop {
        let why = follow(hub).map_or_else(|e| e.to_string(), |()| "it ended".into());
        hub.emit("medium", "spine", "SPINE cannot read the kernel log", &why, Some(("kmsg-error", 3600)));
        thread::sleep(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_kernel_records_only() {
        let lkrg = "1,2170,98123456,-;LKRG: ALERT: DETECT: Kernel: x; y\n SUBSYSTEM=module\n DEVICE=+m\n";
        assert_eq!(message(lkrg), Some("LKRG: ALERT: DETECT: Kernel: x; y"));
        assert_eq!(message("6,1,2,c;PM: suspend exit\n"), Some("PM: suspend exit"));
        assert_eq!(message("12,2171,98123457,-;LKRG: ALERT: written by a program\n"), None);
        assert_eq!(message("x,1,2,-;LKRG: ALERT: y"), None);
        assert_eq!(message("no separator"), None);
        assert_eq!(message(""), None);
    }

    #[test]
    fn classifies_lkrg_messages() {
        let (sev, _, d) = classify("LKRG: ALERT: DETECT: Task: Credentials corruption for pid 1234").unwrap();
        assert_eq!(sev, "critical");
        assert_eq!(d, "DETECT: Task: Credentials corruption for pid 1234");
        assert_eq!(classify("LKRG: DYING: LKRG unloaded").unwrap().0, "medium");
        assert_eq!(classify("LKRG: FAULT: something").unwrap().0, "medium");
        assert_eq!(classify("LKRG: STATE: Changing 'kint_enforce' from 0 (log) to 2 (panic)").unwrap().0, "low");
    }

    #[test]
    fn sleep_false_alarm_only_inside_deep_suspend() {
        let base = "DETECT: Task: Stack base invalid for pid 81061, name systemd-sleep";
        let size = "DETECT: Task: Stack size mismatch for pid 81061, name systemd-sleep";
        let pcfi = "ALLOW: Task: pCFI validation failed for pid 81061, name systemd-sleep";
        let mut s = Sleep::default();
        assert!(!s.explains(base)); // awake: stays critical
        s.track("PM: suspend entry (deep)");
        for d in [base, size, pcfi] {
            assert!(s.explains(d), "{d}");
            // classify() must hand over exactly this text
            assert_eq!(classify(&format!("LKRG: ALERT: {d}")).unwrap().2, d);
        }
        s.track("usb 1-1: reset high-speed USB device"); // unrelated line
        assert!(s.explains(base));
        s.track("PM: suspend exit");
        assert!(!s.explains(base));
        s.track("PM: suspend entry (s2idle)"); // the cause exists only in S3
        assert!(!s.explains(base));
    }

    #[test]
    fn real_alerts_during_sleep_stay_crit() {
        let mut s = Sleep::default();
        s.track("PM: suspend entry (deep)");
        for d in [
            "DETECT: Task: Stack base invalid for pid 1234, name bash",
            "DETECT: Task: Stack base invalid for pid 1234, name systemd-sleepy",
            "DETECT: Task: Stack base invalid for pid 1, name x, name systemd-sleep",
            "DETECT: Task: Stack base invalid for pid , name systemd-sleep",
            "DETECT: Task: Stack pointer misaligned for pid 1234, name systemd-sleep",
            "DETECT: Task: Credentials corruption for pid 1234, name systemd-sleep",
            "DETECT: Kernel: _stext hash changed unexpectedly",
        ] {
            assert!(!s.explains(d), "{d}");
        }
    }

    #[test]
    fn ignores_everything_else() {
        assert!(classify("LKRG: ALIVE: System is clean").is_none());
        assert!(classify("LKRG: ISSUE: minor").is_none());
        assert!(classify("usb 1-1: new high-speed USB device").is_none());
        assert!(classify("a program says LKRG: ALERT: x").is_none());
        assert!(classify("").is_none());
    }
}
