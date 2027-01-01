//! The event log: one JSON object per line in /var/lib/spine/events.jsonl.
//! `Hub` is the single place events are written, with de-duplication.
//!
//! The books are views of this one log. An entry that belongs to a book has a
//! "book" (threats, actions, flaws), and threats and flaws have a number
//! ("id"); LOG shows everything. Lines from before 0.3 have neither: their book
//! is worked out from the source.
//!
//! Every line is forced to disk before the write counts as done. Until 0.2 a
//! power cut could leave a run of zero bytes glued to the front of the next
//! line, and that line was then silently skipped; such lines are read again.

use crate::grade;
use crate::paths::Paths;
use crate::util;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, OpenOptionsExt};
use std::path::Path;
use std::sync::Mutex;

/// The same file with the same signature is the same threat for this long.
const SAME_THREAT: u64 = 7 * 86_400;
/// A zip bomb of infected files must not fill the log or the screen.
const THREATS_PER_HOUR: usize = 200;

#[derive(Default)]
struct Inner {
    last_seen: HashMap<String, u64>,
    suppressed: u64,
    module_loads: u64,
    threat_times: Vec<u64>,
}

pub struct Hub {
    paths: Paths,
    inner: Mutex<Inner>,
}

/// A file (or something without a path) that a witness calls malware.
pub struct Threat {
    pub path: Option<String>,
    /// (witness, what it said)
    pub says: Vec<(String, String)>,
    pub grade: &'static str,
    pub kind: String,
    /// Opening it is refused.
    pub held: bool,
    /// Only suspicious: told, never refused.
    pub odd: bool,
    pub sha256: Option<String>,
    /// When the witness said so. The journal is read up to half a minute later.
    pub at: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Recorded {
    New(u64),
    /// Was only reported before, is blocked now.
    NowHeld(u64),
    Known(u64),
    Dropped,
}

pub fn str_of<'a>(e: &'a Value, k: &str) -> &'a str {
    e.get(k).and_then(Value::as_str).unwrap_or("")
}

pub fn u64_of(e: &Value, k: &str) -> u64 {
    e.get(k).and_then(Value::as_u64).unwrap_or(0)
}

/// Which book does an entry belong to? "" = only the log.
pub fn book_of(e: &Value) -> &str {
    if let Some(b) = e.get("book").and_then(Value::as_str) {
        return b;
    }
    if e.get("ref").is_some() {
        return "";
    }
    book_for(str_of(e, "src"), str_of(e, "sev"), str_of(e, "title"))
}

fn book_for(src: &str, sev: &str, title: &str) -> &'static str {
    let serious = grade::rank(sev) >= grade::rank("medium");
    match src {
        "clamav" | "decoy" => "threats",
        "lkrg" if serious => "threats",
        "changes" if serious => "threats",
        // thorns-aide, until 0.7 a tool of its own. Its old lines are still in the log.
        "aide" if title.starts_with("AIDE: ") => "threats",
        s if s.starts_with("audit:") && serious => "threats",
        "action" => "actions",
        "aide" | "kernel" | "system" => "flaws",
        "spine" if serious => "flaws",
        _ => "",
    }
}

/// Holds the log lock until dropped; every writer (daemon, gate, command line)
/// takes it, so ids are unique and trimming never loses a line.
pub struct Lock(#[allow(dead_code)] File);

pub fn lock(events: &Path) -> io::Result<Lock> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(events.with_extension("lock"))?;
    loop {
        // SAFETY: flock on a file descriptor we own.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(Lock(f));
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Appends one line and waits until it is on the disk. Call with the lock held.
fn append(path: &Path, rec: &Value) -> io::Result<()> {
    let is_new = !path.exists();
    let mut f = OpenOptions::new().create(true).read(true).append(true).mode(0o640).open(path)?;
    if is_new {
        let _ = chown(path, Some(0), util::wheel_gid()); // readable by the wheel group
    }
    let mut line = rec.to_string();
    line.push('\n');
    // A power cut can leave half a line (or zero bytes) at the end: start on a
    // fresh line, so the damage stays there.
    if f.metadata()?.len() > 0 {
        let mut last = [0u8; 1];
        f.seek(SeekFrom::End(-1))?;
        f.read_exact(&mut last)?;
        if last[0] != b'\n' {
            line.insert(0, '\n');
        }
    }
    f.write_all(line.as_bytes())?;
    f.sync_data()
}

fn next_id(events: &[Value]) -> u64 {
    events.iter().map(|e| u64_of(e, "id")).max().unwrap_or(0) + 1
}

impl Hub {
    pub fn new(paths: Paths) -> Self {
        Hub { paths, inner: Mutex::new(Inner::default()) }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Appends one event. `dedupe` is (key, window in seconds): an event with
    /// the same key inside the window is dropped and only counted.
    pub fn try_emit(
        &self,
        sev: &str,
        src: &str,
        title: &str,
        detail: &str,
        dedupe: Option<(&str, u64)>,
    ) -> io::Result<()> {
        self.put(sev, src, title, detail, dedupe, "").map(|_| ())
    }

    /// Appends one event and gives its number (0 = it has none). `status`: the
    /// state it starts with, "" = none. "{id}" in the detail becomes the number.
    pub fn put(
        &self,
        sev: &str,
        src: &str,
        title: &str,
        detail: &str,
        dedupe: Option<(&str, u64)>,
        status: &str,
    ) -> io::Result<u64> {
        let now = util::now();
        if let Some((key, window)) = dedupe {
            let mut inner = self.inner();
            if let Some(prev) = inner.last_seen.get(key) {
                if now.saturating_sub(*prev) < window {
                    inner.suppressed += 1;
                    return Ok(0);
                }
            }
            inner.last_seen.insert(key.to_string(), now);
            if inner.last_seen.len() > 2000 {
                inner.last_seen.retain(|_, v| now.saturating_sub(*v) <= 86400);
            }
        }
        let sev = grade::normal(sev).unwrap_or("medium");
        let mut rec = json!({"ts": now, "sev": sev, "src": src, "title": title, "detail": detail});
        let book = book_for(src, sev, title);
        let _guard = lock(&self.paths.events)?;
        if !book.is_empty() {
            rec["book"] = json!(book);
        }
        // Only what can be looked up (SPINE SHOW) or decided gets a number.
        let mut id = 0;
        if matches!(book, "threats" | "flaws") {
            id = next_id(&read_events(&self.paths.events).unwrap_or_default());
            rec["id"] = json!(id);
            rec["detail"] = json!(detail.replace("{id}", &id.to_string()));
        }
        if !status.is_empty() {
            rec["status"] = json!(status);
        }
        append(&self.paths.events, &rec)?;
        Ok(id)
    }

    /// Like `try_emit`, but a write failure is only logged (daemon use).
    pub fn emit(&self, sev: &str, src: &str, title: &str, detail: &str, dedupe: Option<(&str, u64)>) {
        if let Err(e) = self.try_emit(sev, src, title, detail, dedupe) {
            eprintln!("spine: cannot write event: {e}");
        }
    }

    /// Words in a file that is no program, like a list or the history of a shell: such
    /// a file changes all the time. Once for a file and what it says is enough.
    pub fn mention(&self, t: &Threat) -> io::Result<Recorded> {
        let known = threats(&read_events(&self.paths.events).unwrap_or_default()).into_iter().rev().find(|old| {
            old.id > 0
                && Some(old.path.as_str()) == t.path.as_deref()
                && old.says.iter().any(|(_, n)| t.says.iter().any(|(_, m)| m == n))
                && !matches!(old.status.as_str(), "quarantined" | "deleted")
        });
        known.map_or_else(|| self.threat(t), |old| Ok(Recorded::Known(old.id)))
    }

    /// Records a threat once. Two services can meet the same file (the gate and
    /// ClamAV's own scanner), so the log decides whether it is already known.
    pub fn threat(&self, t: &Threat) -> io::Result<Recorded> {
        let now = util::now();
        let _guard = lock(&self.paths.events)?;
        let events = read_events(&self.paths.events).unwrap_or_default();
        let names: Vec<&str> = t.says.iter().map(|(_, n)| n.as_str()).collect();
        for old in threats(&events).into_iter().rev() {
            if old.id == 0 || old.path != t.path.as_deref().unwrap_or("") {
                continue;
            }
            if !old.says.iter().any(|(_, n)| names.contains(&n.as_str())) {
                continue;
            }
            let same_content = match (&t.sha256, old.sha256.as_str()) {
                (Some(new), known) if !known.is_empty() => new == known,
                _ => true,
            };
            if !same_content {
                continue;
            }
            // Only suspicious before, malware now (or the other way round).
            if old.odd != t.odd {
                continue;
            }
            // An old line of the journal about a file that has been dealt with
            // since: no new threat. (Within the same second only the gate knows.)
            let dealt_with = matches!(old.status.as_str(), "cleared" | "quarantined" | "deleted");
            if dealt_with && (t.at < old.changed || (t.at == old.changed && t.sha256.is_none())) {
                return Ok(Recorded::Known(old.id));
            }
            // Allowed by the user: never report this content again.
            if old.status == "allowed" {
                return Ok(Recorded::Known(old.id));
            }
            if dealt_with || now.saturating_sub(old.ts) > SAME_THREAT {
                break; // back again: a new entry
            }
            if t.held && old.status == "open" {
                let mut up = json!({"ts": now, "sev": "info", "src": "spine", "ref": old.id, "status": "held",
                    "title": format!("Threat #{} is blocked now", old.id), "detail": old.path});
                if let Some(s) = &t.sha256 {
                    up["sha256"] = json!(s);
                }
                append(&self.paths.events, &up)?;
                return Ok(Recorded::NowHeld(old.id));
            }
            return Ok(Recorded::Known(old.id));
        }

        let mut flood = false;
        {
            let mut inner = self.inner();
            inner.threat_times.retain(|x| now.saturating_sub(*x) < 3600);
            if inner.threat_times.len() > THREATS_PER_HOUR {
                inner.suppressed += 1;
                return Ok(Recorded::Dropped);
            }
            inner.threat_times.push(now);
            if inner.threat_times.len() > THREATS_PER_HOUR {
                flood = true;
            }
        }
        let id = next_id(&events);
        let (word, status) = match (t.odd, t.held) {
            (true, _) => ("Suspicious", "suspect"),
            (_, true) => ("Blocked", "held"),
            _ => ("Found, NOT blocked", "open"),
        };
        if flood {
            append(&self.paths.events, &json!({"ts": now, "sev": "high", "src": "clamav", "book": "threats", "id": id,
                "title": format!("More than {THREATS_PER_HOUR} infected files in an hour"),
                "detail": "single files are no longer listed; blocking goes on. Details: sudo journalctl -u clamav-daemon"}))?;
            return Ok(Recorded::Dropped);
        }
        let file = t.path.as_deref().and_then(|p| p.rsplit('/').next()).unwrap_or("(no file name)");
        let mut detail = t.kind.clone();
        if let Some(p) = &t.path {
            detail.push_str(&format!("\n{p}"));
        }
        for (who, what) in &t.says {
            detail.push_str(&format!("\n{who}: {what}"));
        }
        let mut rec = Map::new();
        for (k, v) in [
            ("ts", json!(now)),
            ("sev", json!(t.grade)),
            ("src", json!("clamav")),
            ("book", json!("threats")),
            ("id", json!(id)),
            ("title", json!(format!("{word}: {file}"))),
            ("detail", json!(format!("{detail}{}\nSPINE SHOW {id}", if t.odd { "\nNot blocked: this is only a hint" } else { "" }))),
            ("kind", json!(t.kind)),
            ("status", json!(status)),
            ("says", json!(t.says)),
        ] {
            rec.insert(k.into(), v);
        }
        if t.odd {
            rec.insert("odd".into(), json!(true));
        }
        if let Some(p) = &t.path {
            rec.insert("path".into(), json!(p));
        }
        if let Some(s) = &t.sha256 {
            rec.insert("sha256".into(), json!(s));
        }
        append(&self.paths.events, &Value::Object(rec))?;
        Ok(Recorded::New(id))
    }

    /// A flaw is over: marks every open one that `fixed` recognises.
    pub fn solve(&self, fixed: impl Fn(&Value) -> bool) {
        let events = read_events(&self.paths.events).unwrap_or_default();
        for e in open_flaws(&events).into_iter().filter(|e| fixed(e)) {
            let id = u64_of(e, "id");
            if let Err(e) = self.set_status(id, "solved", &format!("#{id} solved: {}", str_of(e, "title")), None) {
                eprintln!("spine: cannot write event: {e}");
            }
        }
    }

    /// Something new about an entry: a threat is "allowed", "held" (again) or
    /// "cleared", a flaw "solved" or "cleared".
    pub fn set_status(&self, id: u64, status: &str, title: &str, sha256: Option<&str>) -> io::Result<()> {
        let _guard = lock(&self.paths.events)?;
        let mut rec = json!({"ts": util::now(), "sev": "info", "src": "spine", "ref": id, "status": status,
            "title": title, "detail": ""});
        if let Some(s) = sha256 {
            rec["sha256"] = json!(s);
        }
        append(&self.paths.events, &rec)
    }

    pub fn count_module_load(&self) {
        self.inner().module_loads += 1;
    }

    /// (duplicates suppressed, kernel module loads seen)
    pub fn stats(&self) -> (u64, u64) {
        let inner = self.inner();
        (inner.suppressed, inner.module_loads)
    }
}

/// One entry of the THREATS book, with later status changes folded in.
#[derive(Clone, Debug)]
pub struct ThreatView {
    /// 0 for entries from before 0.3.
    pub id: u64,
    pub ts: u64,
    /// When its status changed last.
    pub changed: u64,
    pub sev: &'static str,
    pub title: String,
    pub detail: String,
    pub kind: String,
    pub path: String,
    pub sha256: String,
    pub says: Vec<(String, String)>,
    /// open, held, suspect, allowed, cleared, quarantined, deleted, frozen (a
    /// program), or "seen" (not a file: nothing to block)
    pub status: String,
    pub odd: bool,
}

pub fn threats(events: &[Value]) -> Vec<ThreatView> {
    let mut out: Vec<ThreatView> = Vec::new();
    let mut at: HashMap<u64, usize> = HashMap::new();
    for e in events {
        if let Some(id) = e.get("ref").and_then(Value::as_u64) {
            if let Some(t) = at.get(&id).and_then(|i| out.get_mut(*i)) {
                t.status = str_of(e, "status").to_string();
                t.changed = u64_of(e, "ts");
                if !str_of(e, "sha256").is_empty() {
                    t.sha256 = str_of(e, "sha256").to_string();
                }
            }
            continue;
        }
        if book_of(e) != "threats" {
            continue;
        }
        let id = u64_of(e, "id");
        let says = e
            .get("says")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|p| Some((p.get(0)?.as_str()?.to_string(), p.get(1)?.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let status = match str_of(e, "status") {
            "" => "seen",
            s => s,
        };
        if id > 0 {
            at.insert(id, out.len());
        }
        out.push(ThreatView {
            id,
            ts: u64_of(e, "ts"),
            changed: u64_of(e, "ts"),
            sev: grade::normal(str_of(e, "sev")).unwrap_or("medium"),
            title: str_of(e, "title").into(),
            detail: str_of(e, "detail").into(),
            kind: str_of(e, "kind").into(),
            path: str_of(e, "path").into(),
            sha256: str_of(e, "sha256").into(),
            says,
            status: status.into(),
            odd: e.get("odd").and_then(Value::as_bool).unwrap_or(false),
        });
    }
    out
}

/// The newest status of every entry that got one after it was written.
pub fn statuses(events: &[Value]) -> HashMap<u64, &str> {
    events.iter().filter_map(|e| Some((e.get("ref")?.as_u64()?, str_of(e, "status")))).collect()
}

/// Flaws nobody has solved or cleared. Those from before 0.3 have no number and
/// cannot be marked, so only the book shows them.
pub fn open_flaws(events: &[Value]) -> Vec<&Value> {
    let done = statuses(events);
    events
        .iter()
        .filter(|e| book_of(e) == "flaws" && u64_of(e, "id") > 0 && !done.contains_key(&u64_of(e, "id")))
        .collect()
}

/// One log line -> event. Zero bytes left by a power cut are skipped.
pub fn parse_line(line: &str) -> Option<Value> {
    serde_json::from_str(line.trim_matches(|c: char| c == '\0' || c.is_whitespace())).ok()
}

pub fn read_events(path: &Path) -> io::Result<Vec<Value>> {
    let bytes = fs::read(path)?;
    Ok(String::from_utf8_lossy(&bytes).lines().filter_map(parse_line).collect())
}

/// Keeps the log bounded: above 10000 lines, keep the newest 5000, plus every
/// older line that belongs to a book. The new file replaces the old one in one
/// step, so a power cut leaves either the old log or the new one, never half.
pub fn trim_events(path: &Path) -> io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let _guard = lock(path)?;
    let bytes = fs::read(path)?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= 10_000 {
        return Ok(());
    }
    let cut = lines.len() - 5_000;
    let mut keep = String::new();
    for (i, l) in lines.iter().enumerate() {
        let wanted = i >= cut
            || parse_line(l).is_some_and(|e| !book_of(&e).is_empty() || e.get("ref").is_some());
        if wanted {
            keep.push_str(l);
            keep.push('\n');
        }
    }
    let tmp = path.with_extension("jsonl.tmp");
    let mut f = OpenOptions::new().create(true).write(true).truncate(true).mode(0o640).open(&tmp)?;
    f.write_all(keep.as_bytes())?;
    f.sync_all()?;
    let _ = chown(&tmp, Some(0), util::wheel_gid());
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn virus(path: &str, held: bool) -> Threat {
        Threat {
            path: Some(path.into()),
            says: vec![("ClamAV".into(), "Win.Trojan.X-1".into())],
            grade: "high",
            kind: "trojan".into(),
            held,
            odd: false,
            sha256: held.then(|| "aa".to_string()),
            at: util::now(),
        }
    }

    #[test]
    fn writes_valid_json_lines_and_dedupes() {
        let p = Paths::temp("event");
        let hub = Hub::new(p.clone());
        hub.try_emit("warn", "t", "Title \"q\"", "détail <x>", Some(("k", 600))).unwrap();
        hub.try_emit("warn", "t", "Title", "again", Some(("k", 600))).unwrap();
        hub.try_emit("warn", "t", "Other", "x", Some(("k2", 600))).unwrap();
        hub.try_emit("info", "t", "No dedupe", "x", None).unwrap();
        hub.try_emit("info", "t", "No dedupe", "x", None).unwrap();
        let ev = read_events(&p.events).unwrap();
        assert_eq!(ev.len(), 4);
        assert_eq!(ev[0]["title"], "Title \"q\"");
        assert_eq!(ev[0]["detail"], "détail <x>");
        assert_eq!(ev[0]["sev"], "medium"); // old name, stored as the new one
        assert_eq!(hub.stats().0, 1);
    }

    #[test]
    fn reads_lines_behind_zero_bytes_and_isolates_new_damage() {
        let p = Paths::temp("nul");
        // Seen on 22 Dec 2026: zero bytes glued to the front of a good line.
        fs::write(&p.events, b"{\"title\":\"a\"}\n\0\0\0\0{\"title\":\"b\"}\n{\"title\":\"half").unwrap();
        let hub = Hub::new(p.clone());
        hub.try_emit("info", "t", "after the cut", "", None).unwrap();
        let titles: Vec<String> =
            read_events(&p.events).unwrap().iter().map(|e| str_of(e, "title").to_string()).collect();
        assert_eq!(titles, ["a", "b", "after the cut"]);
        // Zero bytes at the very end, without a newline
        let mut f = OpenOptions::new().append(true).open(&p.events).unwrap();
        f.write_all(&[0; 64]).unwrap();
        hub.try_emit("info", "t", "and again", "", None).unwrap();
        assert_eq!(read_events(&p.events).unwrap().len(), 4);
    }

    #[test]
    fn books_get_ids_and_old_lines_find_their_book() {
        let p = Paths::temp("books");
        fs::write(&p.events, "{\"sev\":\"crit\",\"src\":\"clamav\",\"title\":\"Malware detected\"}\n\
            {\"sev\":\"notice\",\"src\":\"audit:boot\",\"title\":\"Boot partition changed\"}\n").unwrap();
        let hub = Hub::new(p.clone());
        hub.emit("warn", "kernel", "Kernel update pending", "", None);
        hub.emit("info", "spine", "SPINE daemon started", "", None);
        hub.emit("medium", "audit:autostart", "Autostart entry changed", "", None);
        hub.emit("warn", "aide", "AIDE: boot changed since baseline", "", None);
        hub.emit("info", "action", "Mode changed", "", None);
        hub.emit("warn", "aide", "AIDE has no boot baseline", "", None);
        hub.emit("medium", "changes", "3 changes among what starts at login", "", None);
        hub.emit("info", "changes", "CHANGES knows every file now", "", None);
        let ev = read_events(&p.events).unwrap();
        let books: Vec<&str> = ev.iter().map(book_of).collect();
        assert_eq!(books, ["threats", "", "flaws", "", "threats", "threats", "actions", "flaws", "threats", ""]);
        let ids: Vec<u64> = ev.iter().map(|e| u64_of(e, "id")).collect();
        assert_eq!(ids, [0, 0, 1, 0, 2, 3, 0, 4, 5, 0]);
    }

    #[test]
    fn one_threat_per_file_and_status_changes() {
        let p = Paths::temp("threat");
        let (daemon, gate) = (Hub::new(p.clone()), Hub::new(p.clone()));
        assert_eq!(daemon.threat(&virus("/d/a.exe", false)).unwrap(), Recorded::New(1));
        assert_eq!(gate.threat(&virus("/d/a.exe", true)).unwrap(), Recorded::NowHeld(1));
        assert_eq!(gate.threat(&virus("/d/a.exe", true)).unwrap(), Recorded::Known(1));
        assert_eq!(daemon.threat(&virus("/d/a.exe", false)).unwrap(), Recorded::Known(1));
        assert_eq!(gate.threat(&virus("/d/b.exe", true)).unwrap(), Recorded::New(2));
        let v = threats(&read_events(&p.events).unwrap());
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].status.as_str(), v[0].sha256.as_str()), ("held", "aa"));

        gate.set_status(1, "allowed", "x", Some("aa")).unwrap();
        assert_eq!(daemon.threat(&virus("/d/a.exe", false)).unwrap(), Recorded::Known(1));
        // Same path and signature, different content: not what the user allowed.
        let mut other = virus("/d/a.exe", true);
        other.sha256 = Some("bb".into());
        assert_eq!(gate.threat(&other).unwrap(), Recorded::New(3));
        // Cleared and back again: a new entry.
        gate.set_status(2, "cleared", "x", None).unwrap();
        assert_eq!(gate.threat(&virus("/d/b.exe", true)).unwrap(), Recorded::New(4));
    }

    #[test]
    fn a_mention_is_told_once() {
        let p = Paths::temp("mention");
        let hub = Hub::new(p.clone());
        let says = |name: &str, sum: char| Threat { says: vec![("ClamAV".into(), name.into())], sha256: Some(sum.to_string().repeat(64)), ..virus("/home/me/.zsh_history", false) };
        assert_eq!(hub.mention(&says("Phishing.1", 'a')).unwrap(), Recorded::New(1));
        // The history grows, and says the same. Dealt with: also then.
        assert_eq!(hub.mention(&says("Phishing.1", 'b')).unwrap(), Recorded::Known(1));
        hub.set_status(1, "cleared", "x", None).unwrap();
        assert_eq!(hub.mention(&says("Phishing.1", 'c')).unwrap(), Recorded::Known(1));
        // Something else is news, and a real find is one every time the content changes.
        assert_eq!(hub.mention(&says("Phishing.2", 'c')).unwrap(), Recorded::New(2));
        assert_eq!(hub.threat(&says("Phishing.2", 'd')).unwrap(), Recorded::New(3));
    }

    #[test]
    fn an_old_line_of_the_journal_is_no_new_threat() {
        // 24 Dec 2026: #19 went into quarantine, and half a minute later the line
        // ClamAV had written before made it #20 as well.
        for done in ["quarantined", "deleted", "cleared"] {
            let p = Paths::temp("late");
            let hub = Hub::new(p.clone());
            let early = |held| Threat { at: util::now() - 20, ..virus("/d/a.exe", held) };
            assert_eq!(hub.threat(&early(true)).unwrap(), Recorded::New(1));
            hub.set_status(1, done, "x", None).unwrap();
            assert_eq!(hub.threat(&early(false)).unwrap(), Recorded::Known(1), "{done}");
            assert_eq!(threats(&read_events(&p.events).unwrap())[0].status, done);
            // Back again, seen now: that is a new one.
            let later = Threat { at: util::now() + 5, ..virus("/d/a.exe", false) };
            assert_eq!(hub.threat(&later).unwrap(), Recorded::New(2), "{done}");
        }
    }

    #[test]
    fn put_gives_the_number_and_the_state() {
        let p = Paths::temp("put");
        let hub = Hub::new(p.clone());
        assert_eq!(hub.put("critical", "decoy", "A", "sudo SPINE THAW {id}", None, "frozen").unwrap(), 1);
        assert_eq!(hub.put("info", "action", "B", "{id}", None, "").unwrap(), 0);
        let ev = read_events(&p.events).unwrap();
        assert_eq!((str_of(&ev[0], "detail"), str_of(&ev[1], "detail")), ("sudo SPINE THAW 1", "{id}"));
        assert_eq!(threats(&ev)[0].status, "frozen");
    }

    #[test]
    fn solved_flaws_are_no_longer_open() {
        let p = Paths::temp("solve");
        fs::write(&p.events, "{\"sev\":\"medium\",\"src\":\"kernel\",\"title\":\"old, no number\"}\n").unwrap();
        let hub = Hub::new(p.clone());
        hub.emit("medium", "kernel", "Kernel update pending", "", None);
        hub.emit("medium", "system", "Service failed: a.service", "", None);
        hub.emit("medium", "audit:autostart", "a threat, not a flaw", "", None);
        let open = |p: &Paths| -> Vec<u64> {
            open_flaws(&read_events(&p.events).unwrap()).iter().map(|e| u64_of(e, "id")).collect()
        };
        assert_eq!(open(&p), [1, 2]);
        hub.solve(|e| str_of(e, "src") == "kernel");
        hub.solve(|e| str_of(e, "src") == "kernel"); // nothing left to mark
        assert_eq!(open(&p), [2]);
        hub.set_status(2, "cleared", "x", None).unwrap();
        assert!(open(&p).is_empty());
        let ev = read_events(&p.events).unwrap();
        assert_eq!(ev.len(), 6);
        assert_eq!((statuses(&ev)[&1], statuses(&ev)[&2]), ("solved", "cleared"));
        // A flaw that comes back is a new entry.
        hub.emit("medium", "kernel", "Kernel update pending", "", None);
        assert_eq!(open(&p), [4]);
    }

    #[test]
    fn suspicious_is_not_malware() {
        let p = Paths::temp("odd");
        let hub = Hub::new(p.clone());
        let odd = || Threat { odd: true, grade: "low", sha256: Some("aa".into()), ..virus("/d/a.sh", false) };
        assert_eq!(hub.threat(&odd()).unwrap(), Recorded::New(1));
        assert_eq!(hub.threat(&odd()).unwrap(), Recorded::Known(1));
        // New signatures call it malware: that is another entry.
        assert_eq!(hub.threat(&virus("/d/a.sh", true)).unwrap(), Recorded::New(2));
        assert_eq!(hub.threat(&odd()).unwrap(), Recorded::Known(1));
        let ev = read_events(&p.events).unwrap();
        assert_eq!(str_of(&ev[0], "title"), "Suspicious: a.sh");
        let v = threats(&ev);
        assert_eq!((v[0].status.as_str(), v[0].odd, v[1].odd), ("suspect", true, false));
    }

    #[test]
    fn a_flood_is_cut_off_with_one_summary() {
        let p = Paths::temp("flood");
        let hub = Hub::new(p.clone());
        for i in 0..THREATS_PER_HOUR + 50 {
            hub.threat(&virus(&format!("/d/{i}"), true)).unwrap();
        }
        let v = threats(&read_events(&p.events).unwrap());
        assert_eq!(v.len(), THREATS_PER_HOUR + 1);
        assert!(v.last().unwrap().title.starts_with("More than"));
    }

    #[test]
    fn trims_only_above_the_limit_and_keeps_books() {
        let p = Paths::temp("trim");
        let mut body = String::from("{\"src\":\"clamav\",\"sev\":\"high\",\"id\":7,\"book\":\"threats\"}\n");
        body.extend((0..10_001).map(|i| format!("{{\"n\":{i}}}\n")));
        fs::write(&p.events, body).unwrap();
        trim_events(&p.events).unwrap();
        let ev = read_events(&p.events).unwrap();
        assert_eq!(ev.len(), 5_001);
        assert_eq!(ev[0]["id"], 7); // old, but a threat
        assert_eq!(ev[5_000]["n"], 10_000);
        trim_events(&p.events).unwrap(); // now small: untouched
        assert_eq!(read_events(&p.events).unwrap().len(), 5_001);
    }
}
