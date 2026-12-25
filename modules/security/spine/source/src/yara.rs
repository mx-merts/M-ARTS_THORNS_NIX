//! The third witness: YARA. ClamAV recognises a virus it has seen before; a YARA
//! rule describes what a whole family looks like. The rules are the "core" set
//! of YARA Forge, the one its makers chose for few false alarms.
//!
//! The rules themselves say how sure they are, and SPINE listens to that:
//!   - score 75 and more: a hard match. The file is not opened, but the grade is
//!     one step lower than for a virus ClamAV knows
//!   - a lower score, or "SUSP" in the name: only suspicious. It is reported and
//!     opens as usual
//!
//! The engine is another process (engine.rs). YARA is an additional opinion:
//! without rules, or when the engine fails, the other witnesses decide as if it
//! did not exist, and the trouble is reported as a flaw.

use crate::grade;
use crate::witness::{ask, Key, Opinion, Witness};
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, File};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const SURE: i64 = 75;
/// After a failure nobody asks for this long: the engine may be starting anew.
const PAUSE: Duration = Duration::from_secs(5);
/// Single failures happen; this many in a row are reported.
const BROKEN: u32 = 3;
const CLEAN_MAX: usize = 100_000;

/// What `yara-build` wrote next to the compiled rules.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Info {
    pub rules: u64,
    pub made: String,
}

#[derive(Default)]
struct Inner {
    info: Option<Info>,
    stamp: Option<(u64, i64, i64)>,
    /// Files these rules found clean. ClamAV gets new signatures every hour and
    /// its answers are then forgotten; these stay, so the engine can sleep.
    clean: HashSet<u64>,
    failures: u32,
    why: String,
    not_before: Option<Instant>,
    /// Files passed without YARA; they get another look once it works again.
    missed: bool,
    again: bool,
}

pub struct Yara {
    pub socket: PathBuf,
    /// The .json next to the compiled rules.
    pub info: PathBuf,
    now: Mutex<Inner>,
}

fn fingerprint(k: &Key) -> u64 {
    let mut h = DefaultHasher::new();
    k.hash(&mut h);
    h.finish()
}

impl Yara {
    pub fn new(socket: PathBuf, info: PathBuf) -> Self {
        Yara { socket, info, now: Mutex::default() }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.now.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// None = there are no rules.
    pub fn info(&self) -> Option<Info> {
        self.lock().info.clone()
    }

    /// Why it does not work, if that is more than a hiccup.
    pub fn trouble(&self) -> Option<String> {
        let n = self.lock();
        (n.failures >= BROKEN).then(|| n.why.clone())
    }

    /// True = answers given before are old: there are other rules, or YARA works
    /// again after files had to pass without it.
    pub fn refresh(&self) -> bool {
        let stamp = fs::metadata(&self.info).ok().map(|m| (m.ino(), m.mtime(), m.mtime_nsec()));
        let mut n = self.lock();
        let again = std::mem::take(&mut n.again);
        if n.stamp == stamp {
            return again;
        }
        let v: Option<Value> = fs::read(&self.info).ok().and_then(|b| serde_json::from_slice(&b).ok());
        let info = v.map(|v| Info {
            rules: v["rules"].as_u64().unwrap_or(0),
            made: v["made"].as_str().unwrap_or("").to_string(),
        });
        *n = Inner { info, stamp, ..Inner::default() };
        true
    }

    fn failed(&self, why: String) -> Opinion {
        let mut n = self.lock();
        n.failures += 1;
        n.why = why;
        n.not_before = Some(Instant::now() + PAUSE);
        n.missed = true;
        Opinion::Clean
    }
}

/// "OK", or "score rule" lines, or "ERROR why" (engine.rs).
pub fn read_reply(r: &str) -> Result<Opinion, String> {
    if r == "OK" {
        return Ok(Opinion::Clean);
    }
    if let Some(why) = r.strip_prefix("ERROR ") {
        return Err(why.to_string());
    }
    let mut hits = Vec::new();
    for l in r.lines() {
        let (score, rule) = l.split_once(' ').ok_or_else(|| format!("strange answer: {l}"))?;
        let score: i64 = score.parse().map_err(|_| format!("strange answer: {l}"))?;
        hits.push((score >= SURE && !rule.to_ascii_uppercase().contains("SUSP"), score, rule));
    }
    // The surest rule speaks for all; the name decides ties, so that the same
    // file always gets the same answer.
    hits.sort_by(|a, b| (b.0, b.1).cmp(&(a.0, a.1)).then(a.2.cmp(b.2)));
    let Some((sure, _, rule)) = hits.first() else { return Err("empty answer".into()) };
    let name = rule.to_string();
    Ok(if *sure {
        let (g, kind) = grade::of_signature(&name);
        Opinion::Bad { grade: grade::lower(g), kind, name }
    } else {
        Opinion::Odd { grade: "low", kind: "suspicious content", name }
    })
}

impl Witness for Arc<Yara> {
    fn name(&self) -> &'static str {
        "YARA"
    }

    /// Nobody has to wait for it.
    fn ready(&self) -> bool {
        true
    }

    fn slow(&self) -> bool {
        true
    }

    fn examine(&self, file: &File, timeout: Duration) -> Opinion {
        let key = || file.metadata().map(|m| fingerprint(&Key::of(&m))).ok();
        let before = key();
        {
            let mut n = self.lock();
            if n.info.is_none() || before.is_some_and(|k| n.clean.contains(&k)) {
                return Opinion::Clean;
            }
            if n.not_before.is_some_and(|t| Instant::now() < t) {
                n.missed = true;
                return Opinion::Clean;
            }
        }
        let opinion = ask(&self.socket, b"", Some(file), timeout).map_err(|e| e.to_string()).and_then(|r| read_reply(&r));
        let opinion = match opinion {
            Ok(o) => o,
            Err(e) => return self.failed(e),
        };
        let mut n = self.lock();
        n.failures = 0;
        n.not_before = None;
        n.again |= std::mem::take(&mut n.missed);
        if let (Opinion::Clean, Some(k)) = (&opinion, before) {
            // Changed while it was being read: the answer is about something else.
            if key() == before {
                if n.clean.len() >= CLEAN_MAX {
                    n.clean = HashSet::new();
                }
                n.clean.insert(k);
            }
        }
        opinion
    }

    fn strictly(&self, file: &File, timeout: Duration) -> Opinion {
        if self.lock().info.is_none() {
            return Opinion::Clean; // there are no rules: then it is no witness
        }
        let said = ask(&self.socket, b"", Some(file), timeout).map_err(|e| e.to_string());
        said.and_then(|r| read_reply(&r)).unwrap_or_else(Opinion::NoAnswer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    #[test]
    fn sure_rules_block_and_suspicious_ones_only_tell() {
        assert_eq!(read_reply("OK"), Ok(Opinion::Clean));
        assert_eq!(
            read_reply("70 X_SUSP_Script\n75 ELASTIC_Linux_Trojan_Mirai_1\n80 A_SUSP_B"),
            Ok(Opinion::Bad { name: "ELASTIC_Linux_Trojan_Mirai_1".into(), grade: "medium", kind: "trojan or similar malware" })
        );
        for only_odd in ["70 SIGNATURE_BASE_MAL_Driver", "90 SIGNATURE_BASE_SUSP_X"] {
            assert!(matches!(read_reply(only_odd), Ok(Opinion::Odd { grade: "low", .. })), "{only_odd}");
        }
        // The order of the answer does not matter.
        assert_eq!(read_reply("75 B\n75 A"), read_reply("75 A\n75 B"));
        for bad in ["ERROR no rules", "", "75", "x y", "75 A\nrubbish"] {
            assert!(read_reply(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn asks_once_per_file_and_survives_a_broken_engine() {
        let p = Paths::temp("yara");
        let (sock, file) = (p.mode.clone(), p.state.clone());
        fs::write(&file, "x").unwrap();
        let y = Arc::new(Yara::new(sock.clone(), p.gate.clone()));
        let look = |y: &Arc<Yara>| y.examine(&File::open(&file).unwrap(), Duration::from_secs(5));
        assert_eq!(look(&y), Opinion::Clean); // no rules: not even asked
        assert!(y.trouble().is_none() && !y.refresh());
        fs::write(&p.gate, r#"{"rules":5088,"made":"2026-12-20"}"#).unwrap();
        assert!(y.refresh() && !y.refresh());
        assert_eq!(y.info(), Some(Info { rules: 5088, made: "2026-12-20".into() }));

        for _ in 0..BROKEN {
            assert!(y.trouble().is_none());
            assert_eq!(look(&y), Opinion::Clean); // nobody listens
            assert_eq!(look(&y), Opinion::Clean); // pause: does not count
            y.lock().not_before = None;
        }
        assert!(y.trouble().is_some());

        let l = UnixListener::bind(&sock).unwrap();
        let engine = std::thread::spawn(move || {
            for answer in ["OK\0", "75 A_Ransom\0"] {
                let (mut s, _) = l.accept().unwrap();
                s.read_exact(&mut [0u8; 1]).unwrap();
                s.write_all(answer.as_bytes()).unwrap();
            }
        });
        assert_eq!(look(&y), Opinion::Clean);
        assert!(y.trouble().is_none());
        assert!(y.refresh() && !y.refresh(), "the files that passed get another look");
        assert_eq!(look(&y), Opinion::Clean); // remembered: the engine is not asked
        std::thread::sleep(Duration::from_millis(15));
        fs::write(&file, "y").unwrap(); // changed
        assert!(matches!(look(&y), Opinion::Bad { grade: "medium", .. }));
        engine.join().unwrap();
    }
}
