//! LKRG (Linux Kernel Runtime Guard) messages: follows the kernel log in the
//! journal and reports LKRG detections. LKRG runs in log-only mode on THORNS
//! (modules/security/lkrg.nix), so these events are the only place a detected
//! kernel exploit attempt becomes visible.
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
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

/// (severity, title, detail) for a kernel journal JSON line, if it is an
/// LKRG message worth reporting.
pub fn classify(line: &str) -> Option<(&'static str, &'static str, String)> {
    let v: Value = serde_json::from_str(line).ok()?;
    let msg = v.get("MESSAGE")?.as_str()?.trim(); // binary messages are arrays: skipped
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
    /// Feed every kernel journal line, in order.
    fn track(&mut self, line: &str) {
        let Ok(v) = serde_json::from_str::<Value>(line) else { return };
        let Some(msg) = v.get("MESSAGE").and_then(Value::as_str) else { return };
        match msg.trim() {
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

/// Never returns: restarts journalctl if it ever exits.
pub fn run(hub: &Hub) {
    loop {
        let mut cmd = Command::new("journalctl");
        cmd.args(["-k", "-f", "-n", "0", "-o", "json"]);
        cmd.stdout(Stdio::piped()).stderr(Stdio::null());
        if let Ok(mut child) = cmd.spawn() {
            if let Some(out) = child.stdout.take() {
                let mut sleep = Sleep::default();
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    sleep.track(&line);
                    if let Some((mut sev, mut title, detail)) = classify(&line) {
                        if sev == "critical" && sleep.explains(&detail) {
                            sev = "info";
                            title = "LKRG: known false alarm during sleep";
                        }
                        let dk = format!("lkrg|{sev}|{detail}");
                        hub.emit(sev, "lkrg", title, &detail, Some((&dk, 600)));
                    }
                }
            }
            let _ = child.wait();
        }
        thread::sleep(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn j(msg: &str) -> String {
        serde_json::json!({ "MESSAGE": msg, "_TRANSPORT": "kernel" }).to_string()
    }

    #[test]
    fn classifies_lkrg_messages() {
        let (sev, _, d) = classify(&j("LKRG: ALERT: DETECT: Task: Credentials corruption for pid 1234")).unwrap();
        assert_eq!(sev, "critical");
        assert_eq!(d, "DETECT: Task: Credentials corruption for pid 1234");
        assert_eq!(classify(&j("LKRG: DYING: LKRG unloaded")).unwrap().0, "medium");
        assert_eq!(classify(&j("LKRG: FAULT: something")).unwrap().0, "medium");
        assert_eq!(classify(&j("LKRG: STATE: Changing 'kint_enforce' from 0 (log) to 2 (panic)")).unwrap().0, "low");
    }

    #[test]
    fn sleep_false_alarm_only_inside_deep_suspend() {
        let base = "DETECT: Task: Stack base invalid for pid 81061, name systemd-sleep";
        let size = "DETECT: Task: Stack size mismatch for pid 81061, name systemd-sleep";
        let pcfi = "ALLOW: Task: pCFI validation failed for pid 81061, name systemd-sleep";
        let mut s = Sleep::default();
        assert!(!s.explains(base)); // awake: stays critical
        s.track(&j("PM: suspend entry (deep)"));
        for d in [base, size, pcfi] {
            assert!(s.explains(d), "{d}");
            // classify() must hand over exactly this text
            assert_eq!(classify(&j(&format!("LKRG: ALERT: {d}"))).unwrap().2, d);
        }
        s.track(&j("usb 1-1: reset high-speed USB device")); // unrelated line
        s.track("not json");
        assert!(s.explains(base));
        s.track(&j("PM: suspend exit"));
        assert!(!s.explains(base));
        s.track(&j("PM: suspend entry (s2idle)")); // the cause exists only in S3
        assert!(!s.explains(base));
    }

    #[test]
    fn real_alerts_during_sleep_stay_crit() {
        let mut s = Sleep::default();
        s.track(&j("PM: suspend entry (deep)"));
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
        assert!(classify(&j("LKRG: ALIVE: System is clean")).is_none());
        assert!(classify(&j("LKRG: ISSUE: minor")).is_none());
        assert!(classify(&j("usb 1-1: new high-speed USB device")).is_none());
        assert!(classify("not json").is_none());
        assert!(classify(r#"{"MESSAGE":[76,75]}"#).is_none());
    }
}
