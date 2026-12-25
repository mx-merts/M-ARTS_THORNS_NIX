//! ClamAV detections from the journal: CSCAN and everything else that asks
//! clamd ("<path>: <signature> FOUND").
//!
//! One infected file is mentioned several times: clamd and its client both log
//! it, and the gate records it as well. So a line waits a few seconds before it
//! is written: the gate knows more (blocked or not) and should come first.
//!
//! The journal is asked twice a minute (3 ms each time) instead of being followed
//! by a journalctl that runs all day. Nothing waits for these lines: whatever is
//! opened in the guarded folders was judged by the gate long before.

use crate::event::{Hub, Threat};
use crate::grade;
use crate::util;
use crate::witness::cannot_see;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const UNITS: [&str; 1] = ["clamav-daemon.service"];
const ASK: Duration = Duration::from_secs(30);
const WAIT: Duration = Duration::from_secs(4);
/// clamd may log only "fd[12]"; the client's line with the path is close by.
const NEAR: Duration = Duration::from_secs(15);

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Hit {
    pub path: Option<String>,
    pub name: String,
    /// When ClamAV wrote it, not when it is read here.
    pub at: u64,
}

/// Returns the detection in this journal entry, if it is one.
fn detection(v: &Value) -> Option<Hit> {
    let msg = v.get("MESSAGE")?.as_str()?.trim(); // binary messages are arrays: skipped
    let (path, name) = msg.strip_suffix(" FOUND")?.rsplit_once(": ")?;
    if cannot_see(name).is_some() {
        return None; // not a virus: ClamAV could not look inside
    }
    if path.starts_with("/memfd:spine") {
        return None; // a piece of a file that SPINE has cut and reports itself
    }
    let path = path.starts_with('/').then(|| path.to_string());
    let at = v.get("__REALTIME_TIMESTAMP").and_then(Value::as_str).and_then(|t| t.parse::<u64>().ok());
    Some(Hit { path, name: name.to_string(), at: at.map_or_else(util::now, |us| us / 1_000_000) })
}

/// Decides which waiting lines are due: a line without a path is dropped when
/// the same signature was, or is about to be, reported with one.
#[derive(Default)]
struct Merger {
    waiting: VecDeque<(Instant, Hit)>,
    with_path: HashMap<String, Instant>,
}

impl Merger {
    fn add(&mut self, now: Instant, h: Hit) {
        if h.path.is_some() {
            self.with_path.insert(h.name.clone(), now);
            self.with_path.retain(|_, t| now.duration_since(*t) < NEAR);
        }
        self.waiting.push_back((now + WAIT, h));
    }

    fn due(&mut self, now: Instant) -> Vec<Hit> {
        let mut out: Vec<Hit> = Vec::new();
        while self.waiting.front().is_some_and(|(t, _)| *t <= now) {
            let Some((_, h)) = self.waiting.pop_front() else { break };
            let named = self.with_path.get(&h.name).is_some_and(|t| now.duration_since(*t) < NEAR);
            if (h.path.is_some() || !named) && !out.iter().any(|o| (&o.path, &o.name) == (&h.path, &h.name)) {
                out.push(h);
            }
        }
        out
    }
}

fn record(hub: &Hub, h: Hit) {
    let (grade, kind) = grade::of_signature(&h.name);
    let t = Threat {
        path: h.path,
        says: vec![("ClamAV".into(), h.name)],
        grade,
        kind: kind.into(),
        held: false,
        odd: false,
        sha256: None,
        at: h.at,
    };
    if let Err(e) = hub.threat(&t) {
        eprintln!("spine: cannot record a threat: {e}");
    }
}

/// Reads what is new in the journal. `after` is the last entry seen.
struct Journal {
    after: Option<String>,
}

impl Journal {
    fn entries(args: &[&str]) -> io::Result<Vec<Value>> {
        let out = Command::new("journalctl").args(["-q", "-o", "json"]).args(args).stderr(Stdio::null()).output()?;
        if !out.status.success() {
            return Err(io::Error::other(format!("journalctl: {}", out.status)));
        }
        Ok(String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| serde_json::from_str(l).ok()).collect())
    }

    fn cursor(v: &Value) -> Option<String> {
        v.get("__CURSOR").and_then(Value::as_str).map(str::to_string)
    }

    fn new_hits(&mut self) -> io::Result<Vec<Hit>> {
        let Some(after) = &self.after else {
            // First time: start at the end, whoever wrote the last entry.
            self.after = Self::entries(&["-n", "1"])?.last().and_then(Self::cursor);
            return Ok(Vec::new());
        };
        let mut args = vec!["--after-cursor", after.as_str()];
        for u in UNITS {
            args.extend(["-u", u]);
        }
        let new = Self::entries(&args)?;
        if let Some(c) = new.last().and_then(Self::cursor) {
            self.after = Some(c);
        }
        Ok(new.iter().filter_map(detection).collect())
    }
}

/// Never returns.
pub fn run(hub: &Hub) {
    let mut journal = Journal { after: None };
    let mut m = Merger::default();
    loop {
        match journal.new_hits() {
            Ok(hits) => hits.into_iter().for_each(|h| m.add(Instant::now(), h)),
            Err(e) => {
                hub.emit("medium", "spine", "SPINE cannot read the journal", &e.to_string(), Some(("journal-error", 3600)));
            }
        }
        for h in m.due(Instant::now()) {
            record(hub, h);
        }
        thread::sleep(if m.waiting.is_empty() { ASK } else { WAIT });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(path: Option<&str>, name: &str) -> Hit {
        Hit { path: path.map(String::from), name: name.into(), at: 7 }
    }

    fn detection(line: &str) -> Option<Hit> {
        super::detection(&serde_json::from_str(line).ok()?)
    }

    #[test]
    fn recognises_detections_only() {
        let line = r#"{"MESSAGE":"/home/m-arts/Downloads/eicar.test: Eicar-Test-Signature FOUND","_PID":"1","__REALTIME_TIMESTAMP":"7900000"}"#;
        assert_eq!(
            detection(line).unwrap(),
            hit(Some("/home/m-arts/Downloads/eicar.test"), "Eicar-Test-Signature")
        );
        let fd = r#"{"MESSAGE":"fd[12]: Win.Trojan.A-1 FOUND","__REALTIME_TIMESTAMP":"7000001"}"#;
        assert_eq!(detection(fd).unwrap(), hit(None, "Win.Trojan.A-1"));
        assert!(detection(r#"{"MESSAGE":"SelfCheck: Database status OK."}"#).is_none());
        assert!(detection(r#"{"MESSAGE":"/x.zip: Heuristics.Encrypted.Zip FOUND"}"#).is_none());
        assert!(detection(r#"{"MESSAGE":"/memfd:spine (deleted): Win.Trojan.X-1 FOUND"}"#).is_none());
        assert!(detection(r#"{"MESSAGE":[1,2,3]}"#).is_none());
        assert!(detection("not json").is_none());
        assert!(detection(r#"{"MESSAGE":"Infected files: 1"}"#).is_none());
    }

    #[test]
    fn merges_lines_about_the_same_file() {
        let t = Instant::now();
        let s = Duration::from_secs;
        let mut m = Merger::default();
        m.add(t, hit(None, "A")); // clamd
        m.add(t + s(1), hit(Some("/d/a"), "A")); // its client
        m.add(t + s(1), hit(Some("/d/a"), "A")); // and once more
        m.add(t + s(1), hit(None, "B")); // nobody knows the path
        assert!(m.due(t + s(3)).is_empty());
        assert!(m.due(t + s(4)).is_empty()); // the first line: explained by the second
        assert_eq!(m.due(t + s(5)), vec![hit(Some("/d/a"), "A"), hit(None, "B")]);
        assert!(m.due(t + s(60)).is_empty());
    }
}
