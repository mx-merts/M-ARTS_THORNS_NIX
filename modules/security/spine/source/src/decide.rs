//! PANIC asks. A program stays shut because of a file: malware was found in it, or
//! nobody can say what it is. Only the user can decide about that, so this makes a
//! question out of it, and `SPINE PANIC` shows it (screen.rs).
//!
//! The clock of a question runs here and not in the terminal: nobody may be looking.
//! Without an answer the files go into quarantine. Nothing is deleted there, and
//! `sudo SPINE RESTORE <number>` brings them back.
//!
//! Careful, because nobody has looked at it:
//!   - a file that a program holds open, or that is not in a home folder or on a
//!     drive, is not moved; the program stays shut
//!   - after LIMIT files in one PANIC nothing more is moved by itself: a scanner that
//!     is wrong must not empty a home folder
//!
//! `spine panic-decide` is a service of its own: the one that reads hostile files all
//! day cannot write to a home folder, and the one that holds everything must not
//! wait until 40 GB have been read for the quarantine.

use crate::cli;
use crate::event::{Hub, Recorded, Threat};
use crate::freeze::{self, proc_file};
use crate::memory::{Memory, Print};
use crate::paths::Paths;
use crate::quarantine::{Places, Quarantine};
use crate::sweep;
use crate::util;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// So many files are moved without an answer, in one PANIC.
const LIMIT: usize = 10;
/// Seconds a question may be away (its program is looked at again) and still go on
/// with the same clock.
const AWAY: u64 = 20;
const ROUND: Duration = Duration::from_millis(500);

/// One file of a question.
#[derive(Clone, Debug, PartialEq)]
struct Part {
    path: String,
    size: u64,
    /// Number in the book THREATS, 0 = none.
    id: u64,
    print: String,
}

/// What the screen shows, and what an answer is about.
#[derive(Clone, Debug)]
struct Ask {
    /// Made from everything below: an answer never counts for other files than the
    /// ones that were shown.
    key: String,
    /// malware, or only something nobody can judge.
    virus: bool,
    programs: Vec<String>,
    why: String,
    files: Vec<Part>,
    /// What can be done about it: trust, quarantine.
    trust: bool,
    lock: bool,
    /// ask, moving, wait (decided, the reader looks again), keep, stuck
    state: &'static str,
    note: String,
    left: f64,
    /// Seconds since the reader has named it last.
    away: f64,
    /// Seconds in the state "wait".
    waits: f64,
}

fn key(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| {
        h.update(p.as_bytes());
        h.update([0]);
    });
    h.finalize()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Everything that keeps a program shut, as questions. What nobody can judge is one
/// question for each program, every find is one of its own. Two programs with the same
/// files (Firefox and its crash helper) are one question.
fn questions(scan: &Value, wait: f64) -> Vec<Ask> {
    let mut all: Vec<Ask> = Vec::new();
    for p in scan["programs"].as_array().into_iter().flatten().filter(|p| p["state"] == "held") {
        let name = p["name"].as_str().unwrap_or("?");
        let mut put = |kind: &str, why: String, files: Vec<Part>| {
            let virus = matches!(kind, "bad" | "odd" | "mention");
            let mut id = vec![kind, why.as_str()];
            files.iter().for_each(|f| id.extend([f.path.as_str(), f.print.as_str()]));
            let key = key(&id);
            if let Some(a) = all.iter_mut().find(|a| a.key == key) {
                if !a.programs.iter().any(|n| n == name) {
                    a.programs.push(name.into());
                }
                return;
            }
            let known = files.iter().all(|f| Print::parse(&f.print).is_some());
            let numbers = files.iter().all(|f| f.id > 0);
            all.push(Ask {
                key,
                virus: kind == "bad",
                programs: vec![name.into()],
                why,
                trust: known && (!virus || numbers),
                // The file of a program that borrows a name is running right now.
                lock: known && kind != "poses" && (!virus || numbers),
                files,
                state: "ask",
                note: String::new(),
                left: wait,
                away: 0.0,
                waits: 0.0,
            });
        };
        let mut unclear: Vec<(String, Part)> = Vec::new();
        for x in p["problems"].as_array().into_iter().flatten() {
            let text = |i: usize| x[i].as_str().unwrap_or("").to_string();
            let part = Part { path: text(3), size: x[5].as_u64().unwrap_or(0), id: x[1].as_u64().unwrap_or(0), print: text(6) };
            match x[0].as_str().unwrap_or("") {
                "closed" | "failed" => unclear.push((text(4), part)),
                "poses" => put("poses", text(4), vec![part]),
                "odd" => put("odd", format!("suspicious: {}", text(4)), vec![part]),
                "bad" if part.id > 0 => put("bad", format!("malware: {}", text(4)), vec![part]),
                kind => put(kind, text(4), vec![part]),
            }
        }
        if !unclear.is_empty() {
            unclear.sort_by(|a, b| a.1.path.cmp(&b.1.path));
            let mut whys: Vec<String> = unclear.iter().map(|(w, _)| w.trim_start_matches("SPINE: ").to_string()).collect();
            whys.sort();
            whys.dedup();
            let why = if whys.len() == 1 { whys.remove(0) } else { "packed, encrypted, or a scanner gives up".into() };
            put("closed", format!("cannot be read ({why})"), unclear.into_iter().map(|(_, f)| f).collect());
        }
    }
    all
}

/// "https+++www.example.com^partitionKey=x" -> "www.example.com": Firefox keeps the
/// files of a web page in a folder with its name, and theirs says nothing.
fn website(path: &str) -> Option<String> {
    let folder = path.split_once("/storage/default/")?.1.split('/').next()?;
    let host = folder.split_once("+++")?.1.split(['^', '+']).next()?;
    (!host.is_empty()).then(|| host.to_string())
}

/// "15 Dec"
fn day(ts: i64) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let t = util::local_time(ts.max(0) as u64);
    let month = t.get(5..7).and_then(|m| m.parse::<usize>().ok()).and_then(|m| MONTHS.get(m.wrapping_sub(1)));
    month.map_or(String::new(), |m| format!("{} {m}", t[8..10].trim_start_matches('0')))
}

impl Ask {
    fn json(&self) -> Value {
        let files: Vec<Value> = self.files.iter().map(|f| {
            let when = fs::symlink_metadata(&f.path).map_or(String::new(), |m| day(m.mtime()));
            json!([f.path, f.size, f.id, website(&f.path).unwrap_or_default(), when])
        }).collect();
        json!({"key": self.key, "virus": self.virus, "programs": self.programs, "why": self.why, "files": files,
            "trust": self.trust, "lock": self.lock, "state": self.state, "note": self.note, "left": self.left as u64, "here": self.away == 0.0})
    }
}

/// The program that has this file open, or runs it. SPINE and the virus scanner are
/// reading it, that does not count, and neither does what belongs to root.
fn holder(path: &Path) -> Option<String> {
    let id = |m: fs::Metadata| (m.dev(), m.ino());
    let own = fs::symlink_metadata(path).ok().map(id)?;
    for p in freeze::everybody() {
        let name = proc_file(p.pid, "comm").unwrap_or_default().trim().to_string();
        if p.uids.contains(&0) || matches!(name.as_str(), "spine" | "clamd") || p.pid == std::process::id() as i32 {
            continue;
        }
        let same = |link: PathBuf| fs::metadata(link).ok().map(id) == Some(own);
        let fds = fs::read_dir(format!("/proc/{}/fd", p.pid)).into_iter().flatten().flatten();
        // By number too: a program can see the same file at another path.
        if same(format!("/proc/{}/exe", p.pid).into()) || fds.map(|f| f.path()).any(same) || sweep::files_of(&p).contains(path) {
            return Some(name);
        }
    }
    None
}

/// Counts for these files as they are now, also next time.
pub fn trust(paths: &Paths, name: &str, prints: &[&str]) -> io::Result<()> {
    let accepted = Memory::new(&paths.accepted);
    prints.iter().filter_map(|p| Print::parse(p)).for_each(|p| accepted.add(p));
    accepted.save()?;
    Hub::new(paths.clone()).emit("info", "action", &format!("Opened {name} in PANIC, {} of its files were not judged", prints.len()), "", None);
    Ok(())
}

/// The questions as the screen and the service that holds everything read them.
pub fn read(paths: &Paths) -> Value {
    fs::read(paths.panic.join("questions")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

/// An answer from the screen: trust, quarantine, keep; and "again" for all that were
/// put off.
pub fn answer(paths: &Paths, key: &str, word: &str) -> io::Result<()> {
    let dir = paths.panic.join("answers");
    // Only root may answer. The folder above is gone when PANIC is over.
    DirBuilder::new().mode(0o700).create(&dir).or_else(|e| if e.kind() == ErrorKind::AlreadyExists { Ok(()) } else { Err(e) })?;
    let tmp = paths.panic.join("answer.tmp");
    let mut f = OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(word.as_bytes())?;
    fs::rename(&tmp, dir.join(key))
}

struct Desk {
    paths: Paths,
    hub: Hub,
    quarantine: Quarantine,
    wait: f64,
    asks: Vec<Ask>,
    /// Files that were moved without an answer.
    moved: usize,
    /// All that were moved, for the way back.
    ids: Vec<u64>,
    /// (time, what), for the report.
    log: Vec<(u64, String)>,
}

impl Desk {
    fn new(paths: Paths, wait: f64) -> Desk {
        let (hub, quarantine) = (Hub::new(paths.clone()), Quarantine::new(paths.clone()));
        let mut d = Desk { hub, quarantine, wait, asks: Vec::new(), moved: 0, ids: Vec::new(), log: Vec::new(), paths };
        d.load();
        d
    }

    /// It was ended and is back: the same questions, the same clocks.
    fn load(&mut self) {
        let v = read(&self.paths);
        self.moved = v["moved"].as_u64().unwrap_or(0) as usize;
        self.ids = v["ids"].as_array().into_iter().flatten().filter_map(Value::as_u64).collect();
        self.log = v["log"].as_array().into_iter().flatten().filter_map(|l| Some((l[0].as_u64()?, l[1].as_str()?.to_string()))).collect();
        for a in v["asks"].as_array().into_iter().flatten() {
            let text = |k: &str| a[k].as_str().unwrap_or("").to_string();
            // "moving" was cut off: the quarantine finishes or undoes that itself.
            let state = match a["state"].as_str() {
                Some("keep") => "keep",
                Some("stuck") => "stuck",
                Some("wait" | "moving") => "wait",
                _ => "ask",
            };
            // The rest of it comes from the reader, by its key.
            self.asks.push(Ask {
                key: text("key"), virus: false, programs: Vec::new(), why: String::new(), files: Vec::new(), trust: false, lock: false,
                state, note: text("note"), left: a["left"].as_f64().unwrap_or(self.wait), away: 0.0, waits: 0.0,
            });
        }
    }

    fn save(&self) {
        let v = json!({"asks": self.asks.iter().map(Ask::json).collect::<Vec<_>>(), "moved": self.moved, "ids": self.ids, "log": self.log});
        let tmp = self.paths.panic.join("questions.tmp");
        // The folder goes away when PANIC ends.
        let _ = fs::write(&tmp, v.to_string()).and_then(|()| fs::rename(&tmp, self.paths.panic.join("questions")));
    }

    fn say(&mut self, what: String) {
        self.log.push((util::now(), what));
    }

    /// `passed`: seconds since the last time, without those the computer slept.
    fn round(&mut self, scan: &Value, places: &Places, passed: f64) {
        // Moved or deleted a moment ago, and the reader does not know it yet.
        let gone = |q: &Ask| q.lock && q.files.iter().all(|f| fs::symlink_metadata(&f.path).is_err());
        let all: Vec<Ask> = questions(scan, self.wait).into_iter().filter(|q| !gone(q)).collect();
        let mut new = Vec::new();
        self.asks.iter_mut().filter(|a| !all.iter().any(|q| q.key == a.key)).for_each(|a| a.away += passed);
        for q in all {
            match self.asks.iter_mut().find(|a| a.key == q.key) {
                None => {
                    new.push(format!("{}: {}", q.programs.join(", "), q.why));
                    self.say(format!("asked about {}", new[new.len() - 1]));
                    self.asks.push(q);
                }
                Some(a) => {
                    let back = a.away > AWAY as f64 && a.state == "ask";
                    // "wait", and the reader has looked again since: it did not help.
                    let (state, note) = match a.state {
                        "wait" if a.waits + passed > AWAY as f64 => ("stuck", "still not clean".into()),
                        s => (s, std::mem::take(&mut a.note)),
                    };
                    let waits = if state == "wait" { a.waits + passed } else { 0.0 };
                    *a = Ask { state, note, waits, left: if back { self.wait } else { a.left }, ..q };
                }
            }
        }
        if !new.is_empty() {
            self.hub.emit("medium", "action", if new.len() == 1 { "PANIC has a question" } else { "PANIC has questions" }, &format!("{}\nAnswer: sudo SPINE PANIC", new.join("\n")), None);
        }
        self.answers(places);
        for i in 0..self.asks.len() {
            let a = &mut self.asks[i];
            // Not named right now: its program is looked at again, or is open.
            if a.state != "ask" || a.away > 0.0 || !a.lock {
                continue;
            }
            a.left = (a.left - passed).max(0.0);
            if a.left <= 0.0 {
                self.time_is_up(i, places);
            }
        }
        self.save();
    }

    fn answers(&mut self, places: &Places) {
        let dir = self.paths.panic.join("answers");
        for f in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let word = fs::read_to_string(f.path()).unwrap_or_default();
            let _ = fs::remove_file(f.path());
            let name = f.file_name().to_string_lossy().into_owned();
            if word == "again" {
                for a in self.asks.iter_mut().filter(|a| matches!(a.state, "keep" | "stuck")) {
                    (a.state, a.left) = ("ask", self.wait);
                    a.note.clear();
                }
                continue;
            }
            let Some(i) = self.asks.iter().position(|a| a.key == name && a.state == "ask") else { continue };
            let who = self.asks[i].programs.join(", ");
            match word.as_str() {
                "keep" => {
                    self.asks[i].state = "keep";
                    self.say(format!("you keep {who} shut"));
                }
                "trust" if self.asks[i].trust => self.trust(i, &who),
                "quarantine" if self.asks[i].lock => self.lock_away(i, &who, places, true),
                _ => {}
            }
        }
    }

    fn trust(&mut self, i: usize, who: &str) {
        let a = &self.asks[i];
        let done = if a.files.iter().any(|f| f.id > 0) {
            a.files.iter().try_for_each(|f| cli::set_allowed(&self.paths, f.id, true).map(drop))
        } else {
            let prints: Vec<&str> = a.files.iter().map(|f| f.print.as_str()).collect();
            trust(&self.paths, who, &prints).map_err(|e| e.to_string())
        };
        let a = &mut self.asks[i];
        match done {
            Ok(()) => {
                a.state = "wait";
                let what = format!("you trust {}", a.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>().join(", "));
                self.say(what);
            }
            Err(e) => (a.state, a.note) = ("stuck", e),
        }
    }

    /// Nobody has answered.
    fn time_is_up(&mut self, i: usize, places: &Places) {
        let a = &self.asks[i];
        let who = a.programs.join(", ");
        let mut why = None;
        if self.moved + a.files.len() > LIMIT {
            why = Some(format!("more than {LIMIT} files, not moved by itself"));
        }
        for f in &a.files {
            if places.base(Path::new(&f.path)).is_none() {
                why = Some("not in a home folder, not moved".into());
            } else if let Some(p) = holder(Path::new(&f.path)) {
                why = Some(format!("{} has it open, not moved", util::printable(&p)));
            }
        }
        match why {
            Some(w) => {
                self.say(format!("nobody answered about {who}, it stays shut: {w}"));
                (self.asks[i].state, self.asks[i].note) = ("stuck", w);
            }
            None => self.lock_away(i, &who, places, false),
        }
    }

    fn lock_away(&mut self, i: usize, who: &str, places: &Places, asked: bool) {
        self.asks[i].state = "moving";
        self.save(); // a big file takes a while
        let files = self.asks[i].files.clone();
        let mut done = Vec::new();
        let mut failed = None;
        for f in &files {
            match self.take(f, &self.asks[i].why, places) {
                Ok(id) => done.push((id, f)),
                Err(e) if e.kind() == ErrorKind::NotFound => {} // gone meanwhile
                Err(e) => failed = Some(e.to_string()),
            }
        }
        self.ids.extend(done.iter().map(|(id, _)| id));
        for (id, f) in &done {
            self.say(format!("{} #{id} into quarantine: {}", if asked { "you put" } else { "nobody answered, moved" }, f.path));
        }
        if !asked {
            self.moved += done.len();
            if !done.is_empty() {
                let back: Vec<String> = done.iter().map(|(id, f)| format!("{}\n  sudo SPINE RESTORE {id}", f.path)).collect();
                self.hub.emit("low", "action", &format!("PANIC moved {} of {who} to quarantine, nobody answered", if done.len() == 1 { "a file".into() } else { format!("{} files", done.len()) }),
                    &format!("Nothing was deleted. Bring it back:\n{}", back.join("\n")), None);
            }
        }
        let a = &mut self.asks[i];
        match failed {
            Some(e) => (a.state, a.note) = ("stuck", e),
            None => a.state = "wait",
        }
    }

    /// Only this file, never its folder.
    fn take(&self, f: &Part, why: &str, places: &Places) -> io::Result<u64> {
        let mut id = f.id;
        if id == 0 {
            // Is it still the file that was shown? (Finds have a sum, that is
            // compared when they are moved.)
            let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&f.path)?;
            let m = file.metadata()?;
            if !m.is_file() || Print::of(&file, &m).to_text() != f.print {
                return Err(io::Error::other("it was changed since it was read"));
            }
            let says = vec![("SPINE".to_string(), why.to_string())];
            let t = Threat { path: Some(f.path.clone()), says, grade: "low", kind: "cannot be judged".into(), held: false, odd: true, sha256: None, at: util::now() };
            id = match self.hub.threat(&t)? {
                Recorded::New(i) | Recorded::NowHeld(i) | Recorded::Known(i) => i,
                Recorded::Dropped => return Err(io::Error::other("too many finds in one hour")),
            };
        }
        self.quarantine.take(id, places, true).map(|_| id)
    }
}

/// After RESTORE: PANIC does not ask about this file again.
pub fn is_back(paths: &Paths, file: &Path) {
    let known = File::open(file).and_then(|f| f.metadata().map(|m| (Print::of(&f, &m), m)));
    if let Ok((print, m)) = known {
        if m.is_file() {
            let accepted = Memory::new(&paths.accepted);
            accepted.add(print);
            if let Err(e) = accepted.save() {
                eprintln!("spine: PANIC will ask about it again: {e}");
            }
        }
    }
}

/// `spine panic-decide --wait <seconds>`
pub fn run(args: &[String]) -> i32 {
    let wait = match args {
        [flag, n] if flag == "--wait" => n.parse::<u32>().ok().filter(|n| *n > 0),
        _ => None,
    };
    let Some(wait) = wait else {
        eprintln!("usage: spine panic-decide --wait <seconds>");
        return 2;
    };
    let paths = Paths::system();
    // PANIC itself comes first; this is started together with it.
    while paths.panic_on.exists() && !paths.panic.join("on").exists() {
        thread::sleep(Duration::from_millis(200));
    }
    let mut desk = Desk::new(paths.clone(), f64::from(wait));
    let mut last = Instant::now();
    while paths.panic_on.exists() {
        let scan = fs::read(paths.panic.join("scan")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
        // Instant stands still while the computer sleeps.
        // While a big file is moved the clocks of the other questions stand still too.
        let passed = last.elapsed().as_secs_f64().min(5.0);
        last = Instant::now();
        desk.round(&scan, &cli::places_now(&paths), passed);
        thread::sleep(ROUND);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    struct World {
        desk: Desk,
        places: Places,
        home: PathBuf,
        paths: Paths,
    }

    fn world(tag: &str) -> World {
        let paths = Paths::temp(tag);
        let dir = paths.state.parent().unwrap().canonicalize().unwrap();
        let home = dir.join("home/me");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&paths.panic).unwrap();
        World { desk: Desk::new(paths.clone(), 100.0), places: Places { homes: dir.join("home"), folders: Vec::new(), drives: Vec::new() }, home, paths }
    }

    impl World {
        fn file(&self, name: &str) -> (String, String) {
            let p = self.home.join(name);
            fs::write(&p, name).unwrap();
            let f = File::open(&p).unwrap();
            (p.display().to_string(), Print::of(&f, &f.metadata().unwrap()).to_text())
        }

        fn closed(&self, names: &[&str]) -> Vec<Value> {
            names.iter().map(|n| { let (p, print) = self.file(n); json!(["closed", 0, "low", p, "SPINE: packed or encrypted", 5, print]) }).collect()
        }

        fn bad(&self, name: &str) -> Value {
            let (p, print) = self.file(name);
            let sha256 = crate::allow::sha256(&File::open(&p).unwrap()).unwrap();
            let t = Threat { path: Some(p.clone()), says: vec![("ClamAV".into(), "Win.Trojan.X".into())], grade: "high", kind: "trojan".into(), held: false, odd: false, sha256: Some(sha256), at: util::now() };
            let Ok(Recorded::New(id)) = self.desk.hub.threat(&t) else { panic!("not new") };
            json!(["bad", id, "high", p, "trojan (Win.Trojan.X)", 5, print])
        }

        fn state(&self, i: usize) -> &str {
            self.desk.asks[i].state
        }

        fn say(&mut self, i: usize, word: &str, scan: &Value) {
            answer(&self.paths, &self.desk.asks[i].key.clone(), word).unwrap();
            self.desk.round(scan, &self.places, 1.0);
        }
    }

    fn held(name: &str, problems: Vec<Value>) -> Value {
        json!({"name": name, "state": "held", "problems": problems})
    }

    #[test]
    fn every_reason_is_a_question() {
        let w = world("ask");
        let mut firefox = w.closed(&["a", "b"]);
        firefox.push(w.bad("x"));
        let gone = json!(["bad", 0, "high", "/nix/store/x", "not what Nix has built", 0, ""]);
        let poses = json!(["poses", 0, "low", "/home/me/kwin", "borrowed", 0, firefox[0][6]]);
        let scan = json!({"programs": [held("firefox", firefox.clone()), held("game", vec![firefox[2].clone(), gone, poses]), {"name": "kate", "state": "open", "problems": []}]});
        let q = questions(&scan, 9.0);
        let short: Vec<(String, usize, bool, bool, bool)> = q.iter().map(|a| (a.programs.join("+"), a.files.len(), a.virus, a.trust, a.lock)).collect();
        assert_eq!(short, vec![
            ("firefox+game".into(), 1, true, true, true),
            ("firefox".into(), 2, false, true, true),
            ("game".into(), 1, true, false, false),
            ("game".into(), 1, false, true, false),
        ]);
        assert_eq!(q[1].why, "cannot be read (packed or encrypted)");
        // The same files, the same question.
        let two = json!({"programs": [held("crashhelper", firefox[..2].to_vec()), held("firefox", firefox[..2].to_vec())]});
        let two = questions(&two, 9.0);
        assert_eq!((two.len(), two[0].programs.join("+"), &two[0].key), (1, "crashhelper+firefox".into(), &q[1].key));
        // Another file, another question: an old answer does not count for it.
        let more = json!({"programs": [held("firefox", w.closed(&["a", "b", "c"]))]});
        assert_ne!(questions(&more, 9.0)[0].key, q[1].key);
        assert_eq!(website("/home/me/.config/mozilla/firefox/x/storage/default/https+++www.example.com^partitionKey=1/fs/AB/C").as_deref(), Some("www.example.com"));
        assert_eq!((website("/home/me/x"), website("/a/storage/default/moz-extension+++12-ab/x")), (None, Some("12-ab".into())));
        assert!(day(1_765_800_000).ends_with(" Dec"), "{}", day(1_765_800_000));
    }

    #[test]
    fn without_an_answer_it_goes_into_quarantine() {
        let mut w = world("askclock");
        let bad = w.bad("x");
        let scan = json!({"programs": [held("firefox", w.closed(&["a", "b"])), held("tool", vec![bad.clone()])]});
        w.desk.round(&scan, &w.places, 1.0);
        assert_eq!((w.state(0), w.desk.asks[0].left), ("ask", 99.0));
        // Its program is looked at again for a moment: the clock goes on, and stands
        // still meanwhile. After a long time it begins again.
        w.desk.round(&json!({}), &w.places, 10.0);
        w.desk.round(&scan, &w.places, 9.0);
        assert_eq!(w.desk.asks[0].left, 90.0);
        // Ended and started again.
        w.desk = Desk::new(w.paths.clone(), 100.0);
        w.desk.round(&scan, &w.places, 10.0);
        assert_eq!((w.desk.asks.len(), w.desk.asks[0].left, w.state(0)), (2, 80.0, "ask"));
        w.desk.round(&json!({}), &w.places, 30.0);
        w.desk.round(&scan, &w.places, 1.0);
        assert_eq!(w.desk.asks[0].left, 99.0);
        // Only the first one is answered.
        w.say(1, "keep", &scan);
        w.desk.round(&scan, &w.places, 98.0);
        assert_eq!((w.state(0), w.state(1)), ("wait", "keep"));
        assert!(!w.home.join("a").exists() && !w.home.join("b").exists() && w.home.join("x").exists());
        assert_eq!((w.desk.moved, w.desk.ids.len()), (2, 2));
        let v = read(&w.paths);
        assert!(v["log"].as_array().unwrap().iter().any(|l| l[1].as_str().unwrap().contains("nobody answered, moved #2 into quarantine")), "{v}");
        // The reader still names one of them, alone: that is no new question.
        let late = json!({"programs": [held("firefox", vec![scan["programs"][0]["problems"][1].clone()])]});
        w.desk.round(&late, &w.places, 1.0);
        assert_eq!(w.desk.asks.len(), 2);
        // It comes back, and is not asked about again.
        let d = w.desk.quarantine.restore(w.desk.ids[0], &w.places).unwrap();
        is_back(&w.paths, &d.to);
        let (_, now) = { let f = File::open(&d.to).unwrap(); let m = f.metadata().unwrap(); (0, Print::of(&f, &m)) };
        assert!(w.home.join("a").exists() && Memory::new(&w.paths.accepted).has(&now, 9));
    }

    #[test]
    fn what_is_in_use_or_too_much_stays_where_it_is() {
        let mut w = world("askuse");
        let names: Vec<String> = (0..LIMIT + 1).map(|i| format!("f{i:02}")).collect();
        let many = w.closed(&names.iter().map(String::as_str).collect::<Vec<_>>());
        let elsewhere = w.paths.state.with_file_name("other");
        fs::write(&elsewhere, "x").unwrap();
        let f = File::open(&elsewhere).unwrap();
        let out = json!(["closed", 0, "low", elsewhere.display().to_string(), "x", 1, Print::of(&f, &f.metadata().unwrap()).to_text()]);
        let scan = json!({"programs": [held("many", many), held("out", vec![out])]});
        w.desk.round(&scan, &w.places, 1.0);
        w.desk.round(&scan, &w.places, 100.0);
        assert_eq!((w.state(0), w.state(1)), ("stuck", "stuck"));
        assert!(w.desk.asks[0].note.contains("more than 10") && w.desk.asks[1].note.contains("not in a home"), "{:?}", w.desk.asks);
        assert!(names.iter().all(|n| w.home.join(n).exists()));
        // The user may: that is an answer.
        let key = "all";
        answer(&w.paths, key, "again").unwrap();
        w.desk.round(&scan, &w.places, 1.0);
        assert_eq!(w.state(0), "ask");
        w.say(0, "quarantine", &scan);
        assert_eq!((w.state(0), w.desk.moved, w.desk.ids.len()), ("wait", 0, LIMIT + 1));
        assert!(names.iter().all(|n| !w.home.join(n).exists()));
        // SPINE itself does not count as somebody who has it open, others do.
        let (p, _) = w.file("open");
        let _own = File::open(&p).unwrap();
        assert_eq!(holder(Path::new(&p)), None);
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        let mut c = Command::new("sleep");
        if root {
            use std::os::unix::process::CommandExt;
            c.uid(65534);
        }
        let mut c = c.arg("9").stdin(File::open(&p).unwrap()).spawn().unwrap();
        thread::sleep(Duration::from_millis(200));
        assert_eq!(holder(Path::new(&p)).as_deref(), Some("sleep"));
        c.kill().unwrap();
        c.wait().unwrap();
    }

    #[test]
    fn an_answer_counts_only_for_what_was_shown() {
        let mut w = world("asktrust");
        let bad = w.bad("x");
        let scan = json!({"programs": [held("firefox", w.closed(&["a"])), held("tool", vec![bad.clone()])]});
        w.desk.round(&scan, &w.places, 1.0);
        answer(&w.paths, "0123456789abcdef", "quarantine").unwrap();
        answer(&w.paths, "rubbish", "x").unwrap();
        w.desk.round(&scan, &w.places, 1.0);
        assert_eq!((w.state(0), w.state(1)), ("ask", "ask"));
        assert_eq!(fs::read_dir(w.paths.panic.join("answers")).unwrap().count(), 0);
        w.say(0, "trust", &scan);
        w.say(1, "trust", &scan);
        assert_eq!((w.state(0), w.state(1)), ("wait", "wait"));
        let print = scan["programs"][0]["problems"][0][6].as_str().and_then(Print::parse).unwrap();
        assert!(Memory::new(&w.paths.accepted).has(&print, 9));
        assert_eq!(crate::allow::read(&w.paths.allowed).len(), 1);
        // Still named long after that: it did not help.
        w.desk.round(&scan, &w.places, 15.0);
        w.desk.round(&scan, &w.places, 15.0);
        assert_eq!((w.state(0), w.desk.asks[0].note.as_str()), ("stuck", "still not clean"));
        // Changed after it was shown: not that file any more.
        let scan = json!({"programs": [held("firefox", w.closed(&["b"]))]});
        w.desk.round(&scan, &w.places, 1.0);
        fs::write(w.home.join("b"), "something else").unwrap();
        w.say(2, "quarantine", &scan);
        assert_eq!((w.state(2), w.desk.asks[2].note.as_str()), ("stuck", "it was changed since it was read"));
        assert!(w.home.join("b").exists());
    }
}
