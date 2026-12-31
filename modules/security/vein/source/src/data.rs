//! What VEIN writes down: settings, the state of a running scan, and the logs.

use serde_json::{json, Value};
use spine_core::freeze::{self, Stopped};
use spine_core::{allow, lock, paths::Paths};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

pub const LIB: &str = "/var/lib/vein";
pub const RUN: &str = "/run/vein";
/// So many logs are kept.
const LOGS: usize = 30;

pub fn load(p: &Path) -> Value {
    fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

/// All of it or nothing: a reader never sees half a file.
pub fn save(p: &Path, v: &Value) -> io::Result<()> {
    let tmp = p.with_extension("tmp");
    fs::write(&tmp, v.to_string())?;
    fs::rename(tmp, p)
}

pub fn lib(name: &str) -> PathBuf {
    Path::new(LIB).join(name)
}

pub fn run(name: &str) -> PathBuf {
    Path::new(RUN).join(name)
}

pub fn text(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}

pub fn num(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or(0)
}

pub fn cpus() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get())
}

/// How fast files may be read; 0 = no limit.
pub const DISK: [(&str, u64); 3] = [("100 MB/s", 100), ("400 MB/s", 400), ("NO LIMIT", 0)];
pub const MEMORY: [u64; 5] = [1, 2, 3, 4, 6];
pub const HEAT: [u64; 5] = [75, 80, 85, 90, 95];

/// What ACCELERATE may use, and what is never scanned.
#[derive(Clone, PartialEq, Debug)]
pub struct Settings {
    pub exclude: Vec<PathBuf>,
    pub threads: usize,
    /// Places in MEMORY, DISK and HEAT.
    pub memory: usize,
    pub disk: usize,
    pub heat: usize,
    /// Also read what was clean and has not changed.
    pub again: bool,
}

impl Settings {
    pub fn load() -> Settings {
        Settings::from(&load(&lib("settings.json")))
    }

    fn from(v: &Value) -> Settings {
        let at = |k: &str, len: usize, otherwise: usize| v[k].as_u64().map_or(otherwise, |n| (n as usize).min(len - 1));
        Settings {
            exclude: v["exclude"].as_array().into_iter().flatten().filter_map(Value::as_str).map(PathBuf::from).collect(),
            threads: v["threads"].as_u64().map_or(cpus(), |n| (n as usize).clamp(1, cpus())),
            memory: at("memory", MEMORY.len(), 3),
            disk: at("disk", DISK.len(), 2),
            heat: at("heat", HEAT.len(), 3),
            again: v["again"].as_bool().unwrap_or(false),
        }
    }

    pub fn json(&self) -> Value {
        json!({"exclude": self.exclude, "threads": self.threads, "memory": self.memory, "disk": self.disk, "heat": self.heat, "again": self.again})
    }

    pub fn save(&self) -> io::Result<()> {
        save(&lib("settings.json"), &self.json())
    }
}

pub const TARGETS: [(&str, &str); 5] = [
    ("FULL", "the whole system and connected drives"),
    ("SPOT", "one file or folder, asks which one"),
    ("ROOT", "/ without /home and /boot"),
    ("HOME", "/home"),
    ("BOOT", "/boot"),
];

/// Newest first.
pub fn logs() -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = fs::read_dir(lib("logs")).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "json")).collect();
    all.sort_unstable_by(|a, b| b.cmp(a));
    all
}

pub fn write_log(v: &Value) -> io::Result<()> {
    save(&lib("logs").join(format!("{:012}.json", num(v, "from"))), v)?;
    logs().into_iter().skip(LOGS).for_each(|p| drop(fs::remove_file(p)));
    Ok(())
}

/// Shuts one file where it lies: the gate refuses it to every program. What runs from it
/// is stopped, not ended. Gives what was stopped.
pub fn shut(path: &Path, file: &File, sha256: &str, why: &str) -> io::Result<Vec<Stopped>> {
    lock::add(&Paths::system().locked, path, file, Some(sha256.to_string()), &format!("VEIN: {why}"), 0)?;
    let mut done: Vec<Stopped> = Vec::new();
    for p in freeze::everybody() {
        let own = p.exe().is_some_and(|e| e == path) || (p.script() == Some(true) && p.args().iter().any(|a| Path::new(a) == path));
        // Root and the desktop are never stopped (freeze.rs).
        let Some(owner) = p.uids.first().filter(|u| own && **u != 0) else { continue };
        if let freeze::Outcome::Frozen(list) = freeze::freeze(p.pid, *owner, &done, &[]) {
            done.extend(list);
        }
    }
    Ok(done)
}

/// A decision of the user about finding `n` of a log.
pub fn decide(log: &Path, n: usize, what: &str) -> Result<(), String> {
    let mut v = load(log);
    let f = v["found"].get(n).cloned().ok_or("no such entry")?;
    let path = PathBuf::from(text(&f, "path"));
    let list = Paths::system().locked;
    let say = |e: io::Error| e.to_string();
    // The file that was found, or another one that has its name now?
    let same = || {
        let (file, _) = lock::open(&path).map_err(say)?;
        let sum = allow::sha256(&file).map_err(say)?;
        if sum == text(&f, "sha256") { Ok(file) } else { Err("the file has changed since then, scan it again".to_string()) }
    };
    let wake = || {
        let one = |s: &Value| Some(Stopped { pid: s[0].as_i64()? as i32, start: s[1].as_u64()?, name: String::new() });
        freeze::wake(&f["stopped"].as_array().into_iter().flatten().filter_map(one).collect::<Vec<_>>(), libc::SIGCONT);
    };
    let state = match what {
        "lock" => {
            let stopped = shut(&path, &same()?, &text(&f, "sha256"), &text(&f, "what")).map_err(say)?;
            v["found"][n]["stopped"] = json!(stopped.iter().map(|s| json!([s.pid, s.start])).collect::<Vec<_>>());
            "LOCKED"
        }
        "unlock" => {
            lock::remove(&list, &path).map_err(say)?;
            wake();
            "UNLOCKED"
        }
        "delete" => {
            same()?;
            fs::remove_file(&path).map_err(say)?;
            lock::remove(&list, &path).map_err(say)?;
            "DELETED"
        }
        "exclude" => {
            let mut s = Settings::load();
            if !s.exclude.contains(&path) {
                s.exclude.push(path.clone());
                s.save().map_err(say)?;
            }
            lock::remove(&list, &path).map_err(say)?;
            wake();
            "EXCLUDED"
        }
        _ => return Err(format!("unknown: {what}")),
    };
    v["found"][n]["state"] = json!(state);
    save(log, &v).map_err(say)
}

/// "3.8 GB"
pub fn size(n: u64) -> String {
    let (mut x, mut unit) = (n as f64, "B");
    for u in ["KB", "MB", "GB", "TB"] {
        if x < 1000.0 {
            break;
        }
        (x, unit) = (x / 1024.0, u);
    }
    if unit == "B" || x >= 100.0 { format!("{x:.0} {unit}") } else { format!("{x:.1} {unit}") }
}

/// 987,310
pub fn count(n: u64) -> String {
    let s = n.to_string();
    let head = s.len() % 3;
    s.char_indices().map(|(i, c)| if i > 0 && i % 3 == head { format!(",{c}") } else { c.to_string() }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_settings() {
        assert_eq!((count(7), count(987310), count(1234567)), ("7".into(), "987,310".into(), "1,234,567".into()));
        assert_eq!((size(12), size(4_300_000), size(3 << 30)), ("12 B".into(), "4.1 MB".into(), "3.0 GB".into()));
        let mut s = Settings::from(&json!({"threads": 9999, "disk": 77, "heat": 0}));
        assert_eq!((s.threads, s.disk, s.heat, s.memory, s.again), (cpus(), 2, 0, 3, false));
        s.exclude.push("/a b".into());
        assert_eq!(Settings::from(&s.json()), s);
    }
}
