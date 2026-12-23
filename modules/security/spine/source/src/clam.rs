//! ClamAV detections from the journal: the on-access scanner (clamonacc), the
//! weekly scan and everything else that asks clamd ("<path>: <signature> FOUND").
//!
//! One infected file is mentioned several times: clamd and its client both log
//! it, and the gate records it as well. So a line waits a few seconds before it
//! is written: the gate knows more (blocked or not) and should come first.

use crate::event::{Hub, Threat};
use crate::grade;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

const UNITS: [&str; 3] = [
    "clamav-daemon.service",
    "clamav-clamonacc.service",
    "clamav-weekly-scan.service",
];
const WAIT: Duration = Duration::from_secs(4);
/// clamd may log only "fd[12]"; the client's line with the path is close by.
const NEAR: Duration = Duration::from_secs(15);

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Hit {
    pub path: Option<String>,
    pub name: String,
}

/// Returns the detection in this journal JSON line, if it is one.
pub fn detection(line: &str) -> Option<Hit> {
    let v: Value = serde_json::from_str(line).ok()?;
    let msg = v.get("MESSAGE")?.as_str()?.trim(); // binary messages are arrays: skipped
    let (path, name) = msg.strip_suffix(" FOUND")?.rsplit_once(": ")?;
    let path = path.starts_with('/').then(|| path.to_string());
    Some(Hit { path, name: name.to_string() })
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
            if (h.path.is_some() || !named) && !out.contains(&h) {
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
        sha256: None,
    };
    if let Err(e) = hub.threat(&t) {
        eprintln!("spine: cannot record a threat: {e}");
    }
}

/// Never returns: restarts journalctl if it ever exits.
pub fn run(hub: &Hub) {
    let (tx, rx) = mpsc::channel::<Hit>();
    thread::spawn(move || follow(&tx));
    let mut m = Merger::default();
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(h) => m.add(Instant::now(), h),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        for h in m.due(Instant::now()) {
            record(hub, h);
        }
    }
}

fn follow(tx: &mpsc::Sender<Hit>) {
    loop {
        let mut cmd = Command::new("journalctl");
        cmd.args(["-f", "-n", "0", "-o", "json"]);
        for u in UNITS {
            cmd.args(["-u", u]);
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::null());
        if let Ok(mut child) = cmd.spawn() {
            if let Some(out) = child.stdout.take() {
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    if let Some(h) = detection(&line) {
                        if tx.send(h).is_err() {
                            return;
                        }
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

    fn hit(path: Option<&str>, name: &str) -> Hit {
        Hit { path: path.map(String::from), name: name.into() }
    }

    #[test]
    fn recognises_detections_only() {
        let line = r#"{"MESSAGE":"/home/m-arts/Downloads/eicar.test: Eicar-Test-Signature FOUND","_PID":"1"}"#;
        assert_eq!(
            detection(line).unwrap(),
            hit(Some("/home/m-arts/Downloads/eicar.test"), "Eicar-Test-Signature")
        );
        assert_eq!(detection(r#"{"MESSAGE":"fd[12]: Win.Trojan.A-1 FOUND"}"#).unwrap(), hit(None, "Win.Trojan.A-1"));
        assert!(detection(r#"{"MESSAGE":"SelfCheck: Database status OK."}"#).is_none());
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
