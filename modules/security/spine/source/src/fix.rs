//! FIX: what HOLD blocks and what is surely malware goes into quarantine by
//! itself.
//!
//! The gate only drops a request (/run/spine/fix/<number>); systemd then starts
//! `spine fix-worker`, which moves the files and ends. So nothing runs while
//! there is nothing to do, and the gate, which reads hostile files all day, still
//! cannot write to a home folder.
//!
//! Careful on purpose, because a scanner can be wrong:
//!   - only what is surely malware (`sure`), and only in the guarded folders;
//!     never on a USB drive, never what only the weekly scan found
//!   - it waits until a download or an unpacking is over
//!   - after LIMIT files in an hour it stops: a broken signature list must not
//!     empty the Downloads folder. `sudo SPINE FIX` lets it go on.

use crate::event::{open_flaws, read_events, str_of, u64_of, Hub, ThreatView};
use crate::grade;
use crate::mode::{self, Mode};
use crate::paths::Paths;
use crate::quarantine::{extent, Done, Places, Quarantine};
use crate::util::now;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

const ROUND: Duration = Duration::from_secs(2);
/// A download that takes longer is left alone; when it is complete, the gate
/// examines it again anyway.
const PATIENCE: Duration = Duration::from_secs(3600);
const LIMIT: usize = 10;
const HOUR: u64 = 3600;
const MOVED: &str = "FIX moved #";
const FAILED: &str = "FIX could not move #";
pub const STOPPED: &str = "FIX stopped itself: too many files in one hour";

/// Is this surely malware, and not only unwanted, suspicious or a mention?
pub fn sure(says: &[(String, String)], sev: &str, kind: &str) -> bool {
    if kind == "harmless test file" {
        return true; // EICAR: so that everybody can try this out
    }
    // URLhaus only says that an address of a malware site is written in the file:
    // that is also true for a chat log. "Heuristics" are guesses of ClamAV.
    let real = |(who, what): &(String, String)| who != "URLhaus" && !what.starts_with("Heuristics.");
    grade::rank(sev) >= grade::rank("medium") && says.iter().any(real)
}

/// Would FIX move this threat? (Known without a sum = found by the weekly scan.)
pub fn wanted(t: &ThreatView, folders: &[PathBuf]) -> bool {
    matches!(t.status.as_str(), "held" | "open")
        && !t.odd
        && !t.sha256.is_empty()
        && folders.iter().any(|f| Path::new(&t.path).starts_with(f))
        && sure(&t.says, t.sev, &t.kind)
}

/// Leaves a request for the worker.
pub fn request(paths: &Paths, id: u64) -> io::Result<()> {
    fs::create_dir_all(&paths.fix)?;
    fs::write(paths.fix.join(id.to_string()), "")
}

fn requests(paths: &Paths) -> Vec<u64> {
    let list = fs::read_dir(&paths.fix).into_iter().flatten().flatten();
    let mut ids: Vec<u64> = list.filter_map(|f| f.file_name().to_str()?.parse().ok()).collect();
    ids.sort_unstable();
    ids
}

/// Removes whatever lies there: systemd starts the worker again and again while
/// the folder is not empty.
fn drop_all(paths: &Paths) {
    for f in fs::read_dir(&paths.fix).into_iter().flatten().flatten() {
        let _ = fs::remove_file(f.path());
    }
}

/// How many files FIX moved in the last hour, or since it was turned on.
fn moved_lately(events: &[Value], since: u64) -> usize {
    events.iter().filter(|e| u64_of(e, "ts") >= since && str_of(e, "src") == "action" && str_of(e, "title").starts_with(MOVED)).count()
}

struct Worker {
    paths: Paths,
    hub: Hub,
    quarantine: Quarantine,
    places: Places,
    first_asked: HashMap<u64, Instant>,
}

impl Worker {
    fn new(paths: Paths, places: Places) -> Self {
        let (hub, quarantine) = (Hub::new(paths.clone()), Quarantine::by_itself(paths.clone()));
        Worker { paths, hub, quarantine, places, first_asked: HashMap::new() }
    }

    /// One look at every request. False = nothing left to do.
    fn round(&mut self) -> bool {
        if mode::read(&self.paths.mode) != Mode::Fix || self.paths.fix_stopped.exists() {
            drop_all(&self.paths);
            return false;
        }
        for id in requests(&self.paths) {
            let over = match self.quarantine.threats().iter().find(|t| t.id == id && wanted(t, &self.places.folders)) {
                Some(t) => self.handle(t),
                None => true, // allowed, moved or deleted meanwhile
            };
            if over {
                let _ = fs::remove_file(self.paths.fix.join(id.to_string()));
                self.first_asked.remove(&id);
            }
            if self.paths.fix_stopped.exists() {
                drop_all(&self.paths);
                return false;
            }
        }
        // Something that is not a request would keep systemd busy.
        if requests(&self.paths).is_empty() {
            drop_all(&self.paths);
            return false;
        }
        true
    }

    /// True = this request is done with.
    fn handle(&mut self, t: &ThreatView) -> bool {
        let name = t.path.rsplit('/').next().unwrap_or_default();
        let failed = |e: &io::Error| {
            // Gone meanwhile: nothing to report.
            let title = format!("{FAILED}{} {name}", t.id);
            let events = read_events(&self.paths.events).unwrap_or_default();
            if e.kind() != ErrorKind::NotFound && !open_flaws(&events).iter().any(|f| str_of(f, "title") == title) {
                self.hub.emit("medium", "system", &title, &format!("{}\n{e}\nIt stays blocked where it is", t.path), None);
            }
        };
        match self.quarantine.is_quiet(t, &self.places) {
            Ok(true) => {}
            Ok(false) => {
                return self.first_asked.entry(t.id).or_insert_with(Instant::now).elapsed() > PATIENCE;
            }
            Err(e) => {
                failed(&e);
                return true;
            }
        }
        let on = fs::metadata(&self.paths.mode).map_or(0, |m| m.mtime().max(0) as u64);
        let events = read_events(&self.paths.events).unwrap_or_default();
        if moved_lately(&events, on.max(now().saturating_sub(HOUR))) >= LIMIT {
            if let Err(e) = fs::write(&self.paths.fix_stopped, "") {
                eprintln!("spine fix: cannot write {}: {e}", self.paths.fix_stopped.display());
            }
            self.hub.emit("high", "system", STOPPED, &format!(
                "{LIMIT} files were moved to quarantine. Perhaps a scanner is wrong: look at them (SPINE QUARANTINE).\n\
                 Malware is still blocked, but no longer moved. Go on: sudo SPINE FIX"), None);
            return true;
        }
        match self.quarantine.take(t.id, &self.places, false) {
            Ok(d) => {
                self.tell(name, &d);
                // It works now: an older failure with one of these is over.
                self.hub.solve(|f| d.entry.threats.iter().any(|(id, _)| str_of(f, "title").starts_with(&format!("{FAILED}{id} "))));
            }
            Err(e) => failed(&e),
        }
        true
    }

    fn tell(&self, name: &str, d: &Done) {
        let e = &d.entry;
        let mut detail = format!("{}  ({})\n", e.from.display(), extent(e));
        for (pid, program) in &d.running {
            detail += &format!("STILL RUNNING: {program} (process {pid}). Stop it: sudo kill {pid}\n");
        }
        detail += &format!("Nothing was deleted. False alarm? sudo SPINE RESTORE {}", e.id);
        let sev = if d.running.is_empty() { "low" } else { "high" };
        self.hub.emit(sev, "action", &format!("{MOVED}{} to quarantine: {name}", e.id), &detail, None);
    }
}

/// `spine fix-worker --folder <guarded folder>...`
pub fn run(args: &[String]) -> i32 {
    let mut folders = Vec::new();
    for pair in args.chunks(2) {
        match pair {
            [flag, f] if flag == "--folder" => folders.push(PathBuf::from(f)),
            _ => {
                eprintln!("usage: spine fix-worker --folder <folder>...");
                return 2;
            }
        }
    }
    // Sent if a program wants to write in the moment we ask whether one does.
    // SAFETY: SIG_IGN has no preconditions.
    unsafe { libc::signal(libc::SIGIO, libc::SIG_IGN) };
    let mut w = Worker::new(Paths::system(), Places { homes: "/home".into(), folders, drives: Vec::new() });
    while w.round() {
        thread::sleep(ROUND);
    }
    // If a request could not be removed, systemd starts this again at once.
    if fs::read_dir(&w.paths.fix).is_ok_and(|mut d| d.next().is_some()) {
        thread::sleep(ROUND);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allow;
    use crate::event::{Recorded, Threat};
    use std::fs::{File, OpenOptions};
    use std::time::SystemTime;

    fn says(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn only_what_is_surely_malware() {
        let trojan = says(&[("ClamAV", "Win.Trojan.X-1")]);
        assert!(sure(&trojan, "high", "trojan or similar malware"));
        assert!(sure(&trojan, "medium", "crypto miner"));
        assert!(!sure(&says(&[("ClamAV", "PUA.Win.Tool.Y-1")]), "low", "unwanted program"));
        assert!(!sure(&says(&[("URLhaus", "http://a.example/x")]), "medium", "contains the address of a malware site"));
        assert!(!sure(&says(&[("ClamAV", "Heuristics.Phishing.Email.SpoofedDomain")]), "medium", "phishing or scam"));
        assert!(sure(&says(&[("URLhaus", "http://a.example/x"), ("YARA", "ELASTIC_Trojan")]), "high", "trojan"));
        assert!(sure(&says(&[("ClamAV", "Eicar-Test-Signature")]), "low", "harmless test file"));
    }

    struct World {
        paths: Paths,
        down: PathBuf,
        hub: Hub,
        w: Worker,
    }

    fn world(tag: &str) -> World {
        let paths = Paths::temp(tag);
        let dir = paths.state.parent().unwrap().canonicalize().unwrap();
        let down = dir.join("home/me/Downloads");
        fs::create_dir_all(&down).unwrap();
        mode::write(&paths.mode, Mode::Fix).unwrap();
        let places = Places { homes: dir.join("home"), folders: vec![down.clone()], drives: Vec::new() };
        World { down, hub: Hub::new(paths.clone()), w: Worker::new(paths.clone(), places), paths }
    }

    impl World {
        /// A virus that has been lying there for a while (or is brand new).
        fn virus(&self, name: &str, odd: bool, asked: bool) -> u64 {
            let p = self.down.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, name).unwrap();
            let t = Threat {
                path: Some(p.to_string_lossy().into_owned()),
                says: says(&[("ClamAV", &format!("Win.Trojan.{name}"))]),
                grade: "high",
                kind: "trojan or similar malware".into(),
                held: !odd,
                odd,
                sha256: Some(allow::sha256(&File::open(&p).unwrap()).unwrap()),
                at: now(),
            };
            let Ok(Recorded::New(id)) = self.hub.threat(&t) else { panic!("not new") };
            if asked {
                request(&self.paths, id).unwrap();
            }
            id
        }

        fn state(&self, id: u64) -> String {
            self.w.quarantine.threats().into_iter().find(|t| t.id == id).unwrap().status
        }

        fn titles(&self) -> Vec<String> {
            read_events(&self.paths.events).unwrap().iter().map(|e| str_of(e, "title").to_string()).collect()
        }
    }

    #[test]
    fn moves_waits_and_ends() {
        let mut w = world("fixmove");
        assert!(!w.w.round(), "nothing asked");
        let (id, odd) = (w.virus("a.exe", false, true), w.virus("b.sh", true, true));
        // Just arrived: it may still grow. The suspicious one is not moved at all.
        assert!(w.w.round());
        assert_eq!((w.state(id).as_str(), requests(&w.paths).as_slice()), ("held", [id].as_slice()));
        w.w.quarantine.quiet = Duration::ZERO;
        w.hub.emit("medium", "system", &format!("{FAILED}{id} a.exe"), "", None); // an earlier try
        w.hub.emit("medium", "system", &format!("{FAILED}{id}9 other.exe"), "", None);
        // Somebody still writes to it.
        let writer = OpenOptions::new().append(true).open(w.down.join("a.exe")).unwrap();
        assert!(w.w.round());
        assert_eq!(w.state(id), "held");
        drop(writer);
        assert!(!w.w.round());
        assert_eq!((w.state(id).as_str(), w.state(odd).as_str()), ("quarantined", "suspect"));
        assert!(!w.down.join("a.exe").exists() && w.down.join("b.sh").exists());
        assert!(w.titles().contains(&format!("FIX moved #{id} to quarantine: a.exe")), "{:?}", w.titles());
        let events = read_events(&w.paths.events).unwrap();
        assert_eq!(open_flaws(&events).len(), 1, "only the other failure is still open");
    }

    #[test]
    fn respects_the_mode_and_the_user() {
        let mut w = world("fixmode");
        w.w.quarantine.quiet = Duration::ZERO;
        let id = w.virus("a.exe", false, true);
        mode::write(&w.paths.mode, Mode::Hold).unwrap();
        assert!(!w.w.round());
        assert!(w.down.join("a.exe").exists() && requests(&w.paths).is_empty());
        mode::write(&w.paths.mode, Mode::Fix).unwrap();
        w.hub.set_status(id, "allowed", "x", None).unwrap();
        request(&w.paths, id).unwrap();
        request(&w.paths, 999).unwrap();
        fs::write(w.paths.fix.join("rubbish"), "").unwrap();
        assert!(!w.w.round());
        assert!(w.down.join("a.exe").exists());
        assert_eq!(fs::read_dir(&w.paths.fix).unwrap().count(), 0, "or systemd would start it for ever");
        // Gone meanwhile: no complaint.
        let id = w.virus("c.exe", false, true);
        fs::remove_file(w.down.join("c.exe")).unwrap();
        assert!(!w.w.round());
        assert_eq!(w.state(id), "held");
        assert!(!w.titles().iter().any(|t| t.starts_with("FIX could not")), "{:?}", w.titles());
    }

    #[test]
    fn stops_when_it_is_too_much() {
        let mut w = world("fixlimit");
        w.w.quarantine.quiet = Duration::ZERO;
        let ids: Vec<u64> = (0..LIMIT + 3).map(|i| w.virus(&format!("{i}.exe"), false, true)).collect();
        assert!(!w.w.round());
        let count = |w: &World, s: &str| ids.iter().filter(|i| w.state(**i) == s).count();
        assert_eq!((count(&w, "quarantined"), count(&w, "held")), (LIMIT, 3));
        assert!(w.paths.fix_stopped.exists() && requests(&w.paths).is_empty());
        assert_eq!(w.titles().iter().filter(|t| *t == STOPPED).count(), 1);
        // It stays stopped until the user turns FIX on again.
        ids.iter().for_each(|i| request(&w.paths, *i).unwrap());
        assert!(!w.w.round());
        assert_eq!(count(&w, "held"), 3);
        fs::remove_file(&w.paths.fix_stopped).unwrap();
        mode::write(&w.paths.mode, Mode::Fix).unwrap();
        let later = SystemTime::now() + Duration::from_secs(5);
        File::options().write(true).open(&w.paths.mode).unwrap().set_modified(later).unwrap();
        ids.iter().for_each(|i| request(&w.paths, *i).unwrap());
        assert!(!w.w.round());
        assert_eq!(count(&w, "held"), 0);
    }

    #[test]
    fn a_folder_is_taken_when_nothing_more_arrives() {
        let mut w = world("fixfolder");
        let (a, b) = (w.virus("game/a.exe", false, true), w.virus("game/bin/b.exe", false, true));
        w.w.quarantine.quiet = Duration::from_millis(600);
        thread::sleep(Duration::from_millis(700));
        fs::write(w.down.join("game/late.txt"), "still unpacking").unwrap();
        assert!(w.w.round());
        assert_eq!(w.state(a), "held");
        thread::sleep(Duration::from_millis(800));
        assert!(!w.w.round());
        assert_eq!((w.state(a).as_str(), w.state(b).as_str()), ("quarantined", "quarantined"));
        assert!(!w.down.join("game").exists() && w.down.exists());
        assert_eq!(w.titles().iter().filter(|t| t.starts_with(MOVED)).count(), 1);
    }
}
