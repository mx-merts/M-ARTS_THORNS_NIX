//! Command line: the report, the four books, and the few commands that change
//! something. Reading needs no sudo (wheel group); changing does.

use crate::allow;
use crate::ask;
use crate::decide;
use crate::event::{book_of, open_flaws, parse_line, read_events, statuses, str_of, threats, u64_of, Hub, ThreatView};
use crate::fix;
use crate::freeze::{self, Record};
use crate::grade;
use crate::lock;
use crate::mode::{self, Mode};
use crate::panic;
use crate::paths::Paths;
use crate::quarantine::{self, Entry, Places, Quarantine};
use crate::screen;
use crate::util::{local_time, now, printable, span};
use crate::VERSION;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, IsTerminal};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

const WEEK: u64 = 7 * 86_400;

fn load_events(paths: &Paths) -> Vec<Value> {
    match read_events(&paths.events) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("spine: cannot read {}: {e}", paths.events.display());
            Vec::new()
        }
    }
}

fn load_json(p: &Path) -> Value {
    fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

/// Colours only on a terminal, and never when NO_COLOR is set.
pub struct Paint(bool);

impl Paint {
    pub fn new() -> Self {
        Paint(std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none())
    }

    /// Without colours, for files.
    pub fn plain() -> Self {
        Paint(false)
    }

    pub fn with(&self, code: &str, s: &str) -> String {
        if self.0 { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }

    pub fn bold(&self, s: &str) -> String {
        self.with("1", s)
    }

    /// Pads first: escape codes must not count as width.
    fn grade(&self, sev: &str, width: usize) -> String {
        let name = grade::normal(sev).unwrap_or("medium");
        let s = format!("{:<width$}", name.to_uppercase());
        match name {
            "critical" => self.with("1;31", &s),
            "high" => self.with("31", &s),
            "medium" => self.with("33", &s),
            "low" => self.with("36", &s),
            _ => self.with("90", &s),
        }
    }

    fn state(&self, s: &str) -> String {
        let t = format!("{s:<7}");
        match s {
            "HELD" | "JAILED" => self.with("32", &t),
            "OPEN" | "FROZEN" => self.with("1;31", &t),
            "SUSPECT" => self.with("33", &t),
            _ => t,
        }
    }
}

/// What the gate says about itself; stale or missing = not working.
struct GateView {
    alive: bool,
    ready: bool,
    folders: Vec<String>,
    /// Only while PANIC is on: every folder of the home that can be seen.
    more: Vec<String>,
    mounts: Vec<String>,
}

impl GateView {
    fn read(paths: &Paths) -> Self {
        Self::from(&load_json(&paths.gate), now())
    }

    fn from(v: &Value, now: u64) -> Self {
        let list = |k: &str| {
            v.get(k)
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default()
        };
        let alive = now.saturating_sub(u64_of(v, "heartbeat")) < 15;
        GateView {
            alive,
            ready: alive && v.get("ready").and_then(Value::as_bool).unwrap_or(false),
            folders: list("folders"),
            more: list("more"),
            mounts: list("mounts"),
        }
    }

    fn covers(&self, path: &str) -> bool {
        self.folders.iter().chain(&self.more).chain(&self.mounts).any(|d| Path::new(path).starts_with(d))
    }
}

/// The state that is true NOW: "held" in the log is worth nothing if the gate
/// is not working, the mode is WATCH, or the file has moved.
fn state_now(t: &ThreatView, mode: Mode, gate: &GateView) -> &'static str {
    match t.status.as_str() {
        "allowed" => return "ALLOWED",
        "cleared" => return "CLEARED",
        "quarantined" => return "JAILED",
        "deleted" => return "DELETED",
        "frozen" => return "FROZEN",
        "seen" => return "SEEN",
        _ => {}
    }
    if t.path.is_empty() {
        return "SEEN";
    }
    if fs::symlink_metadata(&t.path).is_err_and(|e| e.kind() == ErrorKind::NotFound) {
        return "GONE";
    }
    if t.status == "suspect" {
        return "SUSPECT";
    }
    if t.status == "held" && mode.blocks() && gate.ready && gate.covers(&t.path) {
        "HELD"
    } else {
        "OPEN"
    }
}

/// "/home/m-arts/Downloads/x" -> "~/Downloads/x"
fn short(path: &str) -> String {
    let p = match path.strip_prefix("/home/").and_then(|r| r.split_once('/')) {
        Some((_, rest)) => format!("~/{rest}"),
        None => path.to_string(),
    };
    printable(&p)
}

fn id_text(id: u64) -> String {
    if id == 0 { "-".into() } else { format!("#{id}") }
}

fn threat_line(c: &Paint, t: &ThreatView, state: &str) -> String {
    let what = if t.path.is_empty() {
        printable(&t.title)
    } else {
        format!("{}  ({})", short(&t.path), printable(&t.kind))
    };
    format!("{:<5} {} {} {what}", id_text(t.id), c.grade(t.sev, 9), c.state(state))
}

/// The THREATS book as it is now: what was frozen may have ended meanwhile, and
/// after a restart nothing is frozen any more.
fn threats_now(paths: &Paths, events: &[Value]) -> Vec<ThreatView> {
    let mut all = threats(events);
    for t in all.iter_mut().filter(|t| t.status == "frozen") {
        if !Record::read(paths, t.id).is_some_and(|r| freeze::still_frozen(&r.list)) {
            t.status = "seen".into();
        }
    }
    all
}

/// Needs a decision: real trouble that nothing stopped and nobody dealt with.
fn waiting(t: &ThreatView, state: &str) -> bool {
    t.id > 0 && matches!(state, "OPEN" | "SEEN" | "FROZEN") && grade::rank(t.sev) >= grade::rank("medium")
}

/// Events from before 0.3 have no number and need no decision: those that say
/// the same become one line, with the newest time. Numbered ones all stay.
fn together<'a>(all: &'a [(ThreatView, &'a str)]) -> Vec<(&'a ThreatView, &'a str, usize)> {
    let mut list: Vec<(&ThreatView, &str, usize)> = Vec::new();
    for (t, s) in all {
        let same = list.iter_mut().find(|(o, os, _)| {
            t.id == 0 && o.id == 0 && (&o.title, &o.path, o.sev, *os) == (&t.title, &t.path, t.sev, *s)
        });
        match same {
            Some(o) => {
                o.2 += 1;
                if t.ts > o.0.ts {
                    o.0 = t;
                }
            }
            None => list.push((t, s, 1)),
        }
    }
    list
}

/// The coloured line that says which mode it is.
fn mode_bar(c: &Paint, mode: Mode, right: &str) -> String {
    let (code, text) = match mode {
        Mode::Watch => ("1;30;43", "everything is reported, nothing is stopped"),
        Mode::Hold => ("1;30;42", "malware cannot be opened"),
        Mode::Fix => ("1;97;44", "malware cannot be opened, and goes into quarantine"),
    };
    screen::bar(c, code, mode.name(), text, right, screen::size().0)
}

/// What the last look at /boot and at the things that start by themselves has found.
fn changes_now(paths: &Paths, now: u64) -> Option<(u64, String)> {
    let v = load_json(&paths.changes);
    let (at, waiting) = (u64_of(&v, "checked"), u64_of(&v, "waiting"));
    let ago = format!("{} files, looked at {} ago", u64_of(&v, "watched"), span(now.saturating_sub(at)));
    (at > 0).then(|| (waiting, if waiting > 0 { format!("sudo SPINE CHANGES   {ago}") } else { ago }))
}

pub fn report() -> i32 {
    let paths = Paths::system();
    let c = Paint::new();
    let (events, st) = (load_events(&paths), load_json(&paths.state));
    let (mode, gate) = (mode::read(&paths.mode), GateView::read(&paths));
    let t0 = now();

    match panic::state(&paths) {
        Some(p) => println!("{}", screen::bar(&c, "1;97;41", "PANIC", "SPINE PANIC shows it   sudo SPINE HOLD ends it", &screen::clock(t0.saturating_sub(u64_of(&p, "since"))), screen::size().0)),
        None => println!("{}", mode_bar(&c, mode, &format!("SPINE {VERSION}"))),
    }
    println!();
    let (good, odd, bad) = ("1;32", "1;33", "1;31");
    let row = |label: &str, code: &str, state: &str, text: &str| println!("{}", screen::row(&c, label, code, state, text));
    match (mode, gate.alive, gate.ready) {
        (Mode::Watch, _, _) => row("BLOCKING", odd, "OFF", "everything is reported, nothing is stopped   sudo SPINE HOLD"),
        (_, true, true) => row("BLOCKING", good, "ON", "malware cannot be opened in the guarded places"),
        (_, true, false) => row("BLOCKING", odd, "NOT YET", "the virus scanner is not answering (normal in the first minute)"),
        (_, false, _) => row("BLOCKING", bad, "NO", "the gate is not running. Check: systemctl status spine-gate"),
    }
    if mode == Mode::Fix && paths.fix_stopped.exists() {
        row("QUARANTINE", odd, "STOPPED", "FIX stopped itself: too many files in an hour. Look at SPINE QUARANTINE, then: sudo SPINE FIX");
    } else if mode == Mode::Fix {
        row("QUARANTINE", good, "ON", "what is surely malware goes there by itself");
    }
    let places: Vec<String> = gate.folders.iter().map(|f| short(f)).collect();
    row("GUARDED", if places.is_empty() { odd } else { good }, &places.len().to_string(), &if places.is_empty() { "nothing".into() } else { places.join("  ") });
    let drives: Vec<String> = gate.mounts.iter().map(|f| short(f)).collect();
    row("USB DRIVES", if drives.is_empty() { "90" } else { good }, &drives.len().to_string(), &if drives.is_empty() { "none connected".into() } else { drives.join("  ") });
    match t0.saturating_sub(u64_of(&st, "heartbeat")) {
        age if age < 180 => row("WATCHING", good, "ON", &format!("for {}", span(t0.saturating_sub(u64_of(&st, "started"))))),
        _ => row("WATCHING", bad, "NO", "the collector is not running. Check: systemctl status spined"),
    }

    if let Some((waiting, text)) = changes_now(&paths, t0) {
        row("CHANGES", if waiting > 0 { odd } else { good }, &if waiting > 0 { waiting.to_string() } else { "NONE".into() }, &text);
    }

    let all: Vec<(ThreatView, &str)> = threats_now(&paths, &events)
        .into_iter()
        .filter(|t| t0.saturating_sub(t.ts) < WEEK)
        .map(|t| {
            let s = state_now(&t, mode, &gate);
            (t, s)
        })
        .collect();
    let held = all.iter().filter(|(_, s)| *s == "HELD").count();
    let jailed = all.iter().filter(|(_, s)| *s == "JAILED").count();
    let open = all.iter().filter(|(t, s)| waiting(t, s)).count();
    println!(
        "\n{}   found {}   held {held}   in quarantine {jailed}   waiting for you {}",
        c.bold("LAST 7 DAYS"),
        all.len(),
        if open > 0 { c.with("1;31", &open.to_string()) } else { "0".into() }
    );
    // What needs a decision first, then the newest.
    let mut list = together(&all);
    list.sort_by_key(|(t, s, _)| (!waiting(t, s), std::cmp::Reverse(t.ts)));
    for (t, s, n) in list.iter().take(8) {
        println!("  {}{}", threat_line(&c, t, s), if *n > 1 { format!("  x{n}") } else { String::new() });
    }
    if list.len() > 8 {
        println!("  ... {} more: SPINE THREATS", list.len() - 8);
    }

    let flaws: Vec<&Value> =
        open_flaws(&events).into_iter().filter(|e| t0.saturating_sub(u64_of(e, "ts")) < WEEK).collect();
    if !flaws.is_empty() {
        println!("\n{}   {} not solved", c.bold("FLAWS"), flaws.len());
        for e in &flaws[flaws.len().saturating_sub(5)..] {
            let (id, title) = (id_text(u64_of(e, "id")), printable(str_of(e, "title")));
            println!("  {id:<5} {} {}  {title}", c.grade(str_of(e, "sev"), 9), local_time(u64_of(e, "ts")));
        }
    }
    match list.iter().find(|(t, s, _)| waiting(t, s)) {
        Some((t, ..)) => println!("\nNEXT   SPINE SHOW {}", t.id),
        None => println!("\nBOOKS  SPINE THREATS | ACTIONS | FLAWS | LOG | QUARANTINE"),
    }
    0
}

/// "-n N", or the default. Err = message already printed.
fn count(args: &[String], default: usize) -> Result<usize, i32> {
    match args {
        [] => Ok(default),
        [flag, v] if flag == "-n" => v.parse().map_err(|_| {
            eprintln!("spine: -n needs a number");
            2
        }),
        _ => {
            eprintln!("spine: unknown option (usage: SPINE LOG [-n N])");
            Err(2)
        }
    }
}

pub fn threats_book(args: &[String]) -> i32 {
    let n = match count(args, 30) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let paths = Paths::system();
    let c = Paint::new();
    let (mode, gate) = (mode::read(&paths.mode), GateView::read(&paths));
    let all = threats_now(&paths, &load_events(&paths));
    for t in &all[all.len().saturating_sub(n)..] {
        println!("{}  {}", local_time(t.ts), threat_line(&c, t, state_now(t, mode, &gate)));
    }
    if all.is_empty() {
        println!("The book is empty.");
    }
    0
}

/// `status`: what became of it, "" = nothing yet.
fn print_event(c: &Paint, e: &Value, status: &str) {
    let head = format!("{}  ", local_time(u64_of(e, "ts")));
    println!(
        "{head}{} {:<18} {} {}{}",
        c.grade(str_of(e, "sev"), 9),
        printable(str_of(e, "src")),
        if u64_of(e, "id") > 0 { id_text(u64_of(e, "id")) } else { String::new() },
        printable(str_of(e, "title")),
        if status.is_empty() { String::new() } else { format!("   [{}]", printable(status).to_uppercase()) }
    );
    for l in str_of(e, "detail").lines() {
        println!("{}{}", " ".repeat(28), printable(l));
    }
}

/// LOG (book = None), ACTIONS or FLAWS.
pub fn book(book: Option<&str>, args: &[String]) -> i32 {
    let n = match count(args, 20) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let c = Paint::new();
    let events = load_events(&Paths::system());
    let status = statuses(&events);
    let all: Vec<&Value> = events.iter().filter(|e| book.map_or(true, |b| book_of(e) == b)).collect();
    for e in &all[all.len().saturating_sub(n)..] {
        print_event(&c, e, status.get(&u64_of(e, "id")).copied().unwrap_or(""));
    }
    if all.is_empty() {
        println!("The book is empty.");
    }
    0
}

fn parse_id(args: &[String]) -> Option<u64> {
    match args {
        [a] => a.trim_start_matches('#').parse().ok().filter(|n| *n > 0),
        _ => None,
    }
}

pub fn show(args: &[String]) -> i32 {
    let Some(id) = parse_id(args) else {
        eprintln!("usage: SPINE SHOW <number>");
        return 2;
    };
    let paths = Paths::system();
    let c = Paint::new();
    let events = load_events(&paths);
    let Some(e) = events.iter().find(|e| u64_of(e, "id") == id) else {
        eprintln!("spine: there is no #{id}");
        return 1;
    };
    let Some(t) = threats_now(&paths, &events).into_iter().find(|t| t.id == id) else {
        let status = statuses(&events).get(&id).copied().unwrap_or("");
        print_event(&c, e, status);
        if status.is_empty() {
            println!("\n  It is marked as solved by itself when it is over. Dealt with it? sudo SPINE CLEAR {id}");
        }
        return 0;
    };
    let state = state_now(&t, mode::read(&paths.mode), &GateView::read(&paths));
    println!("{}  {} {}", c.bold(&format!("#{id}")), c.grade(t.sev, 9), c.state(state));
    println!("  when       {}", local_time(t.ts));
    if t.path.is_empty() {
        println!("  what       {}", printable(&t.title));
        for l in t.detail.lines() {
            println!("             {}", printable(l));
        }
    } else {
        println!("  file       {}", printable(&t.path));
        println!("  type       {}", printable(&t.kind));
        for (who, what) in &t.says {
            println!("  {:<10} says {}", printable(who), printable(what));
        }
        if !t.sha256.is_empty() {
            println!("  SHA-256    {}", printable(&t.sha256));
        }
    }
    for a in events.iter().filter(|a| str_of(a, "src") == "action" && str_of(a, "title").contains(&format!("#{id} "))) {
        println!("  {}  {}", local_time(u64_of(a, "ts")), printable(str_of(a, "title")));
    }
    println!();
    match state {
        "HELD" => println!("  It cannot be opened. Lock it away: sudo SPINE QUARANTINE {id}\n  False alarm: sudo SPINE ALLOW {id}"),
        "OPEN" => println!("  Do not count on a block here: do not open it. Lock it away: sudo SPINE QUARANTINE {id}\n  False alarm: sudo SPINE ALLOW {id}"),
        "JAILED" => {
            if let Some(e) = quarantine::entries(&paths.quarantine).iter().find(|e| e.holds(id)) {
                println!("  In quarantine since {}: {}", local_time(e.ts), quarantine::extent(e));
                println!("  It was here: {}", printable(&e.from.to_string_lossy()));
                jail_mates(e, id);
            }
            println!("  False alarm, put it back: sudo SPINE RESTORE {id}\n  Delete it for good: sudo SPINE DELETE {id}");
        }
        "DELETED" => println!("  You deleted it."),
        "FROZEN" => {
            println!("  It stands still and cannot change anything. Do not log out or restart before you have decided.");
            println!("  You know this program, it was no attack:  sudo SPINE THAW {id}");
            println!("  You do not know it, end it:               sudo SPINE END {id}");
        }
        "SUSPECT" => println!(
            "  Only suspicious: SPINE did not block it, and it may be harmless.\n  \
             If you do not know where it came from: sudo SPINE QUARANTINE {id}   Fine? sudo SPINE ALLOW {id}"
        ),
        "GONE" => println!("  The file is no longer there."),
        "SEEN" if t.title.contains("decoy") => println!(
            "  Was this you? Then: sudo SPINE CLEAR {id}\n  \
             If not: disconnect USB drives, freeze the program if it is named above, and do not restart the computer."
        ),
        "SEEN" if str_of(e, "src") == "changes" => {
            println!("  What exactly:       sudo SPINE CHANGES\n  All of it was you:  sudo SPINE ACCEPT")
        }
        "SEEN" => println!("  Was this you (an update, a new program)? Then: sudo SPINE CLEAR {id}"),
        "ALLOWED" => println!("  You allowed this file. Take it back: sudo SPINE DENY {id}"),
        _ => println!("  You marked this as dealt with."),
    }
    0
}

/// ASK <number> or ASK <file>
pub fn ask(args: &[String]) -> i32 {
    let [what] = args else {
        eprintln!("usage: SPINE ASK <number or file>");
        return 2;
    };
    let (mut path, mut sum) = (what.clone(), String::new());
    // "./12" is a file with that name.
    if let Some(id) = parse_id(args) {
        let events = load_events(&Paths::system());
        let Some(t) = threats(&events).into_iter().find(|t| t.id == id && !t.path.is_empty()) else {
            eprintln!("spine: #{id} is not a file in the THREATS book");
            return 1;
        };
        println!("#{id}  {}", printable(&t.path));
        (path, sum) = (t.path, t.sha256);
    }
    if !ask::is_sha256(&sum) {
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path);
        match file.and_then(|f: File| if f.metadata()?.is_file() { allow::sha256(&f) } else { Err(ErrorKind::InvalidInput.into()) }) {
            Ok(s) => sum = s,
            Err(e) => {
                let hint = if e.kind() == ErrorKind::PermissionDenied { format!("   (try: sudo SPINE ASK {})", ask::typed(what)) } else { String::new() };
                eprintln!("spine: cannot read {}: {e}{hint}", printable(&path));
                return 1;
            }
        }
    }
    ask::ask(&sum, what)
}

/// The gate's own files are readable by everyone, the log by wheel; only root
/// can change anything.
pub fn need_root(what: &str) -> bool {
    // SAFETY: geteuid never fails.
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    eprintln!("spine: run with sudo: sudo SPINE {what}");
    false
}

fn act(hub: &Hub, title: &str) {
    hub.emit("info", "action", title, "", None);
}

pub fn set_mode(m: Mode) -> i32 {
    if !need_root(m.name()) {
        return 1;
    }
    let paths = Paths::system();
    if !panic::leave(&paths) {
        return 1;
    }
    let old = mode::read(&paths.mode);
    if let Err(e) = mode::write(&paths.mode, m) {
        eprintln!("spine: cannot change the mode: {e} (is spine-gate running?)");
        return 1;
    }
    let hub = Hub::new(paths.clone());
    if old != m {
        act(&hub, &format!("Mode changed: {} -> {}", old.name(), m.name()));
    }
    // Had FIX stopped itself? The user has decided now.
    if fs::remove_file(&paths.fix_stopped).is_ok() {
        hub.solve(|e| str_of(e, "title") == fix::STOPPED);
    }
    // The gate looks at the mode once a second: when this command is done, the
    // new mode is in force.
    thread::sleep(Duration::from_millis(1200));
    if m != Mode::Watch {
        hub.solve(|e| str_of(e, "title") == mode::WATCHING);
    }
    let c = Paint::new();
    println!("{}\n", mode_bar(&c, m, ""));
    match m {
        Mode::Watch => println!("  Everything is reported, nothing is stopped. Stop malware again: sudo SPINE HOLD"),
        Mode::Hold => println!("  Malware cannot be opened in Downloads, Desktop and on USB drives."),
        Mode::Fix => println!(
            "  Like HOLD, and what is surely malware in Downloads and Desktop goes into quarantine by itself.\n  \
             Nothing is deleted. On USB drives it is only blocked and reported."
        ),
    }
    println!("  A restart goes on with {}.", m.name());
    let mut gate = GateView::read(&paths);
    // After PANIC the gate begins again, and asks the scanner once more: a few seconds.
    for _ in 0..20 {
        if !m.blocks() || gate.ready {
            break;
        }
        thread::sleep(Duration::from_millis(500));
        gate = GateView::read(&paths);
    }
    if m == Mode::Fix {
        // What was found before is dealt with too.
        let folders: Vec<PathBuf> = gate.folders.iter().map(PathBuf::from).collect();
        let old: Vec<ThreatView> = threats(&load_events(&paths))
            .into_iter()
            .filter(|t| fix::wanted(t, &folders) && fs::symlink_metadata(&t.path).is_ok())
            .collect();
        for t in &old {
            if let Err(e) = fix::request(&paths, t.id) {
                eprintln!("spine: cannot ask for a quarantine: {e}");
                return 1;
            }
        }
        if !old.is_empty() {
            println!("  {} found earlier will be moved now: {}", old.len(), old.iter().map(|t| format!("#{}", t.id)).collect::<Vec<_>>().join(" "));
        }
    }
    if m.blocks() && !gate.ready {
        println!("  {}", c.with("1;31", &format!("NOT BLOCKING right now: {}.", if gate.alive { "the virus scanner is not answering" } else { "the gate is not running" })));
        return 1;
    }
    0
}

/// The content of #id is (not) a false alarm. Gives back whether it was only
/// suspicious.
pub fn set_allowed(paths: &Paths, id: u64, allow_it: bool) -> Result<bool, String> {
    let all = threats(&load_events(paths));
    let t = all.into_iter().find(|t| t.id == id && !t.path.is_empty()).ok_or_else(|| format!("#{id} is not a file in the THREATS book"))?;
    match t.status.as_str() {
        "quarantined" => return Err(format!("#{id} is in quarantine. A false alarm? sudo SPINE RESTORE {id}")),
        "deleted" => return Err(format!("#{id} was deleted")),
        _ => {}
    }
    let mut sum = t.sha256.clone();
    if sum.is_empty() {
        // Found by a scan that does not record the sum.
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&t.path);
        sum = file.and_then(|f: File| allow::sha256(&f)).map_err(|e| format!("cannot read {}: {e}", printable(&t.path)))?;
    }
    let hub = Hub::new(paths.clone());
    let title = format!("{} #{id} {}", if allow_it { "Allowed" } else { "No longer allowed:" }, t.path);
    allow::set(&paths.allowed, &sum, allow_it)
        .and_then(|()| hub.set_status(id, match (allow_it, t.odd) { (true, _) => "allowed", (_, true) => "suspect", _ => "held" }, &title, Some(&sum)))
        .map_err(|e| e.to_string())?;
    act(&hub, &title);
    Ok(t.odd)
}

/// ALLOW and DENY: this content is (not) a false alarm.
pub fn permit(args: &[String], allow_it: bool) -> i32 {
    let word = if allow_it { "ALLOW" } else { "DENY" };
    let Some(id) = parse_id(args) else {
        eprintln!("usage: sudo SPINE {word} <number>");
        return 2;
    };
    if !need_root(&format!("{word} {id}")) {
        return 1;
    }
    let odd = match set_allowed(&Paths::system(), id, allow_it) {
        Ok(odd) => odd,
        Err(e) => {
            eprintln!("spine: {e}");
            return 1;
        }
    };
    if allow_it {
        println!("#{id} is fine from now on. Only this exact content is allowed; any change is judged anew.");
    } else if odd {
        println!("#{id} counts as suspicious again.");
    } else {
        println!("#{id} is blocked again.");
    }
    0
}

/// The whole path, also when only a name was typed. The last part may be a link: then it
/// is refused later, and not silently swapped for what it leads to.
fn whole(name: &str) -> PathBuf {
    let p = std::path::absolute(name).unwrap_or_else(|_| name.into());
    match (p.parent().and_then(|d| d.canonicalize().ok()), p.file_name()) {
        (Some(d), Some(n)) => d.join(n),
        _ => p,
    }
}

/// LOCK: the list. LOCK <file>: nobody may open it any more.
pub fn lock(args: &[String]) -> i32 {
    let paths = Paths::system();
    let Some(name) = args.first() else {
        if !need_root("LOCK") {
            return 1;
        }
        let all = lock::read(&paths.locked);
        let on = u64_of(&load_json(&paths.gate), "locked");
        println!("{} locked, {on} of them in force", all.len());
        for l in &all {
            let gone = if fs::symlink_metadata(&l.path).is_ok() { "" } else { "  (not there)" };
            println!("  {}  {}{gone}\n                    {}", local_time(l.at), printable(&l.path.to_string_lossy()), printable(&l.why));
        }
        return 0;
    };
    if !need_root(&format!("LOCK {name}")) {
        return 1;
    }
    let path = whole(name);
    let done = lock::open(&path).and_then(|(file, _)| lock::add(&paths.locked, &path, &file, None, "locked by hand", 0));
    if let Err(e) = done {
        eprintln!("spine: cannot lock {}: {e}", path.display());
        return 1;
    }
    println!("Locked: {}\nNo program can open it, in a second from now. It stays where it is. Undo: sudo SPINE UNLOCK <file>", path.display());
    if !GateView::read(&paths).alive {
        println!("But the gate is not running: nothing is stopped until it does (systemctl status spine-gate)");
    }
    0
}

pub fn unlock(args: &[String]) -> i32 {
    let Some(name) = args.first() else {
        eprintln!("usage: sudo SPINE UNLOCK <file>");
        return 2;
    };
    if !need_root(&format!("UNLOCK {name}")) {
        return 1;
    }
    let path = whole(name);
    match lock::remove(&Paths::system().locked, &path) {
        Ok(true) => {
            println!("Unlocked: {}\nIn the guarded folders HOLD still decides about it.", path.display());
            0
        }
        Ok(false) => {
            eprintln!("spine: not locked: {}", path.display());
            1
        }
        Err(e) => {
            eprintln!("spine: {e}");
            1
        }
    }
}

/// Other threats that lie in the same entry.
fn jail_mates(e: &Entry, id: u64) {
    let list: Vec<String> = e.threats.iter().filter(|(i, _)| *i != id).map(|(i, _)| format!("#{i}")).collect();
    if !list.is_empty() {
        println!("  Also in it: {}", list.join(" "));
    }
}

fn places(gate: GateView) -> Places {
    let paths = |l: Vec<String>| l.into_iter().map(PathBuf::from).collect();
    Places { homes: "/home".into(), folders: paths(gate.folders), drives: paths(gate.mounts) }
}

/// Where files may be taken from right now.
pub fn places_now(paths: &Paths) -> Places {
    places(GateView::read(paths))
}

/// QUARANTINE: the list. QUARANTINE <number>: lock it away. With FILE at the
/// end only the file, even if its folder was just unpacked.
pub fn quarantine(args: &[String]) -> i32 {
    let paths = Paths::system();
    if args.is_empty() {
        return jail(&paths);
    }
    let only_file = args.len() == 2 && args[1].eq_ignore_ascii_case("file");
    let Some(id) = parse_id(if only_file { &args[..1] } else { args }) else {
        eprintln!("usage: SPINE QUARANTINE            what is in there\n       sudo SPINE QUARANTINE <number> [FILE]");
        return 2;
    };
    if !need_root(&format!("QUARANTINE {id}")) {
        return 1;
    }
    let done = match Quarantine::new(paths.clone()).take(id, &places(GateView::read(&paths)), only_file) {
        Ok(d) => d,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            eprintln!("spine: the file of #{id} is no longer there");
            return 1;
        }
        Err(e) => {
            eprintln!("spine: {e}");
            return 1;
        }
    };
    let e = &done.entry;
    println!("#{id} is in quarantine: {}  ({})", short(&e.from.to_string_lossy()), quarantine::extent(e));
    if e.folder {
        println!("  The whole folder, because everything in it arrived together.");
        println!("  Only the file? sudo SPINE RESTORE {id}, sudo SPINE DENY {id}, then sudo SPINE QUARANTINE {id} FILE");
    }
    jail_mates(e, id);
    for (pid, name) in &done.running {
        println!("  WARNING: started from there and STILL RUNNING: {} (process {pid}). Stop it: sudo kill {pid}", printable(name));
    }
    if done.names > 1 {
        println!("  NOTE: the same file has {} more name(s) somewhere else; it cannot be opened there either.", done.names - 1);
    }
    println!("  Put it back: sudo SPINE RESTORE {id}     Delete it for good: sudo SPINE DELETE {id}");
    0
}

/// What is in quarantine, by kind.
fn jail(paths: &Paths) -> i32 {
    if let Err(e) = fs::read_dir(&paths.quarantine) {
        if e.kind() != ErrorKind::NotFound {
            eprintln!("spine: cannot read {}: {e}", paths.quarantine.display());
            return 1;
        }
    }
    let c = Paint::new();
    let mut all = quarantine::entries(&paths.quarantine);
    if all.is_empty() {
        println!("The quarantine is empty.");
        return 0;
    }
    println!("{}   {} in it, {}", c.bold("QUARANTINE"), all.len(), quarantine::size(all.iter().map(|e| e.bytes).sum()));
    all.sort_by(|a, b| a.kind.cmp(&b.kind)); // keeps the order by time
    let mut kind = "";
    for e in &all {
        if e.kind != kind {
            kind = &e.kind;
            println!("\n{}", c.bold(&printable(kind)));
        }
        println!("  {:<5} {} {}  {}  ({})", id_text(e.id), c.grade(&e.sev, 9), local_time(e.ts), short(&e.from.to_string_lossy()), quarantine::extent(e));
        if e.state != "kept" {
            println!("        was interrupted ({}); the next change in here finishes it", printable(&e.state));
        }
    }
    println!("\nSPINE SHOW <number>     sudo SPINE RESTORE <number>     sudo SPINE DELETE <number>");
    0
}

/// RESTORE <number>: a false alarm goes back to its place and is allowed.
pub fn restore(args: &[String]) -> i32 {
    let Some(id) = parse_id(args) else {
        eprintln!("usage: sudo SPINE RESTORE <number>");
        return 2;
    };
    if !need_root(&format!("RESTORE {id}")) {
        return 1;
    }
    let paths = Paths::system();
    match Quarantine::new(paths.clone()).restore(id, &places(GateView::read(&paths))) {
        Ok(d) => {
            decide::is_back(&paths, &d.to);
            println!("#{id} is back: {}  ({})", short(&d.to.to_string_lossy()), quarantine::extent(&d.entry));
            if d.to != d.entry.from {
                println!("  Not exactly where it was ({}): that place is gone or taken.", short(&d.entry.from.to_string_lossy()));
            }
            println!("  This exact content is allowed from now on. Take it back: sudo SPINE DENY {id}");
            if d.entry.threats.len() > 1 {
                jail_mates(&d.entry, id);
                println!("  These are still not trusted.");
            }
            0
        }
        Err(e) => {
            eprintln!("spine: {e}");
            1
        }
    }
}

/// DELETE <number>: only what is in quarantine, and only after a "yes".
pub fn delete(args: &[String]) -> i32 {
    let Some(id) = parse_id(args) else {
        eprintln!("usage: sudo SPINE DELETE <number>");
        return 2;
    };
    if !need_root(&format!("DELETE {id}")) {
        return 1;
    }
    let paths = Paths::system();
    let all = quarantine::entries(&paths.quarantine);
    let Some(e) = all.iter().find(|e| e.holds(id)) else {
        eprintln!("spine: #{id} is not in quarantine (first: sudo SPINE QUARANTINE {id})");
        return 1;
    };
    println!("Delete for good: {}  ({})", short(&e.from.to_string_lossy()), quarantine::extent(e));
    jail_mates(e, id);
    println!("This cannot be undone. Type yes to delete:");
    if !quarantine::confirmed() {
        println!("Nothing was deleted.");
        return 1;
    }
    match Quarantine::new(paths).delete(id) {
        Ok(_) => {
            println!("#{id} is deleted.");
            0
        }
        Err(e) => {
            eprintln!("spine: {e}");
            1
        }
    }
}

/// The frozen programs of an entry. Err = message already printed.
fn frozen(paths: &Paths, args: &[String], word: &str) -> Result<Record, i32> {
    let Some(id) = parse_id(args) else {
        eprintln!("usage: sudo SPINE {word} <number>");
        return Err(2);
    };
    if !need_root(&format!("{word} {id}")) {
        return Err(1);
    }
    match Record::read(paths, id) {
        Some(r) if !r.thawed && freeze::still_frozen(&r.list) => Ok(r),
        _ => {
            eprintln!("spine: nothing is frozen because of #{id}");
            Err(1)
        }
    }
}

/// THAW <number>: no attack. It goes on, and is not frozen a second time.
pub fn thaw(args: &[String]) -> i32 {
    let paths = Paths::system();
    let mut r = match frozen(&paths, args, "THAW") {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (id, who) = (r.id, freeze::names(&r.list));
    // Written first: it may touch the next decoy at once.
    r.thawed = true;
    if let Err(e) = r.write(&paths) {
        eprintln!("spine: {e}");
        return 1;
    }
    let n = freeze::wake(&r.list, libc::SIGCONT);
    let hub = Hub::new(paths);
    act(&hub, &format!("Thawed #{id} {who}"));
    if let Err(e) = hub.set_status(id, "cleared", &format!("#{id} goes on"), None) {
        eprintln!("spine: {e}");
    }
    println!("#{id} goes on: {}  ({n} of {} processes)", printable(&who), r.list.len());
    println!("  The changed decoy is no longer watched. Delete it; a fresh one comes at the next login.");
    0
}

/// END <number>: kills what is frozen, after a "yes".
pub fn end(args: &[String]) -> i32 {
    let paths = Paths::system();
    let r = match frozen(&paths, args, "END") {
        Ok(r) => r,
        Err(e) => return e,
    };
    let (id, who) = (r.id, freeze::names(&r.list));
    println!("End for good: {}", printable(&who));
    println!("What it has not saved is lost. Type yes to end it:");
    if !quarantine::confirmed() {
        println!("Nothing was ended. It is still frozen.");
        return 1;
    }
    let n = freeze::wake(&r.list, libc::SIGKILL);
    let hub = Hub::new(paths);
    act(&hub, &format!("Ended #{id} {who}"));
    if let Err(e) = hub.set_status(id, "cleared", &format!("#{id} was ended"), None) {
        eprintln!("spine: {e}");
    }
    println!("#{id} is ended ({n} of {} processes). Its files are still there: SPINE SHOW {id}", r.list.len());
    0
}

/// CLEAR <number> | ALL: dealt with, stop asking.
pub fn clear(args: &[String]) -> i32 {
    let all = matches!(args, [a] if a.eq_ignore_ascii_case("all"));
    let id = parse_id(args);
    if !all && id.is_none() {
        eprintln!("usage: sudo SPINE CLEAR <number> | ALL");
        return 2;
    }
    if !need_root("CLEAR ...") {
        return 1;
    }
    let paths = Paths::system();
    let hub = Hub::new(paths.clone());
    let events = load_events(&paths);
    let open = threats_now(&paths, &events).into_iter().filter(|t| !matches!(t.status.as_str(), "cleared" | "allowed" | "quarantined" | "deleted" | "frozen")).map(|t| t.id);
    let ids: Vec<u64> = open.chain(open_flaws(&events).into_iter().map(|e| u64_of(e, "id"))).collect();
    let mut n = 0;
    for i in ids {
        if i == 0 || !(all || Some(i) == id) {
            continue;
        }
        if let Err(e) = hub.set_status(i, "cleared", &format!("#{i} marked as dealt with"), None) {
            eprintln!("spine: {e}");
            return 1;
        }
        n += 1;
    }
    // Cleared, it would stand still for ever, and nobody would know why.
    if let Some(i) = id.filter(|i| n == 0 && Record::read(&paths, *i).is_some_and(|r| !r.thawed && freeze::still_frozen(&r.list))) {
        eprintln!("spine: #{i} is still frozen. First: sudo SPINE THAW {i} or sudo SPINE END {i}");
        return 1;
    }
    println!("{n} entr{} marked as dealt with. A blocked file stays blocked.", if n == 1 { "y" } else { "ies" });
    i32::from(n == 0)
}

/// Technical details: is every part running?
pub fn status() -> i32 {
    let paths = Paths::system();
    let (st, g) = (load_json(&paths.state), load_json(&paths.gate));
    println!("SPINE {VERSION}");

    match st.get("heartbeat").and_then(Value::as_u64).map(|h| now().saturating_sub(h)) {
        Some(age) if age < 180 => println!("daemon     : running (heartbeat {age}s ago)"),
        _ => println!("daemon     : NOT RUNNING (check: systemctl status spined)"),
    }
    let gate = GateView::from(&g, now());
    println!(
        "gate       : {}, mode {}",
        match (gate.alive, gate.ready) {
            (true, true) => "running, scanner ready",
            (true, false) => "running, SCANNER NOT READY",
            _ => "NOT RUNNING (check: systemctl status spine-gate)",
        },
        mode::read(&paths.mode).name()
    );
    println!(
        "gate count : {} files examined, {} openings blocked, {} too slow, {} above {} MB wait to be read",
        u64_of(&g, "scanned"),
        u64_of(&g, "blocked"),
        u64_of(&g, "slow"),
        u64_of(&g, "large"),
        u64_of(&g, "max_mb")
    );
    println!(
        "URL list   : {}",
        match (u64_of(&g, "urls"), u64_of(&g, "urls_from")) {
            (0, _) => "none (download: sudo systemctl start thorns-urlhaus)".to_string(),
            (n, from) => format!("{n} malware addresses, {} old", span(now().saturating_sub(from))),
        }
    );
    if let n @ 1.. = u64_of(&g, "urls_skipped") {
        println!("             {n} lines of the list were not understood");
    }
    println!(
        "YARA       : {}",
        match g.get("yara").filter(|y| y.is_object()) {
            None => "no rules (download: sudo systemctl start thorns-yara)".to_string(),
            Some(y) if y["trouble"].is_string() => format!("NOT WORKING: {}", printable(str_of(y, "trouble"))),
            Some(y) => format!("{} rules from {}, sleeps until a file has to be examined", u64_of(y, "rules"), printable(str_of(y, "made"))),
        }
    );
    match (u64_of(&g, "decoys"), u64_of(&g, "decoys_all")) {
        (_, 0) => {}
        (n, all) if n == all => println!("decoys     : {n} in place"),
        (n, all) => println!("decoys     : {n} of {all} in place (missing ones come back at the next login)"),
    }
    if let n @ 1.. = u64_of(&g, "locked") {
        println!("locks      : {n} files that no program can open (sudo SPINE LOCK)");
    }
    match changes_now(&paths, now()) {
        Some((n, text)) => println!("changes    : {n} wait ({text})"),
        None => println!("changes    : not looked yet (systemctl status spine-changes)"),
    }
    let audit_ok = st.get("audit_log").and_then(Value::as_bool).unwrap_or(false);
    println!("audit log  : {}", if audit_ok { "readable by daemon" } else { "not found" });
    if let Some(k) = st.get("kernel").filter(|k| k.is_object()) {
        let (run, inst) = (str_of(k, "running"), str_of(k, "installed"));
        if k.get("pending").and_then(Value::as_bool).unwrap_or(false) {
            println!("kernel     : REBOOT NEEDED (running {run}, installed {inst})");
        } else {
            println!("kernel     : up to date ({run})");
        }
    }

    let events = load_events(&paths);
    let day_ago = now().saturating_sub(86_400);
    let counts: Vec<String> = grade::GRADES
        .iter()
        .rev()
        .map(|s| {
            let n = events
                .iter()
                .filter(|e| u64_of(e, "ts") >= day_ago && grade::normal(str_of(e, "sev")) == Some(*s))
                .count();
            format!("{s} {n}")
        })
        .collect();
    println!("last 24h   : {}", counts.join("  "));
    println!(
        "counters   : {} module loads seen, {} duplicate events suppressed",
        u64_of(&st, "module_loads"),
        u64_of(&st, "suppressed")
    );
    if let Ok(b) = fs::read(&paths.events) {
        let text = String::from_utf8_lossy(&b);
        let bad = text.lines().filter(|l| !l.trim().is_empty() && parse_line(l).is_none()).count();
        println!("log        : {} lines, {bad} unreadable (power cuts)", text.lines().count());
    }
    0
}

fn write_event(sev: &str, src: &str, title: &str, detail: &str, what: &str) -> i32 {
    let hub = Hub::new(Paths::system());
    match hub.try_emit(sev, src, title, detail, None) {
        Ok(()) => 0,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            eprintln!("spine: run with sudo: sudo spine {what}");
            1
        }
        Err(e) => {
            eprintln!("spine: cannot write event: {e}");
            1
        }
    }
}

pub fn test() -> i32 {
    let code = write_event("low", "test", "SPINE test event", "Pipeline check: log -> notification", "test");
    if code == 0 {
        println!("test event written; a notification should appear within a few seconds");
    }
    code
}

/// `spine event <sev> <src> <title> [detail]`: lets other tools report here.
/// The grade names used until 0.2 (notice, warn, crit) are still accepted.
pub fn event(args: &[String]) -> i32 {
    if args.len() < 3 || args.len() > 4 || grade::normal(&args[0]).is_none() {
        eprintln!("usage: spine event <info|low|medium|high|critical> <src> <title> [detail]");
        return 2;
    }
    let detail = args.get(3).map(String::as_str).unwrap_or("");
    write_event(&args[0], &args[1], &args[2], detail, "event ...")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn view(path: &str, status: &str) -> ThreatView {
        threats(&[json!({"id":1,"ts":1,"sev":"high","src":"clamav","book":"threats","path":path,"status":status})])
            .remove(0)
    }

    fn gate(ready: bool, dir: &str) -> GateView {
        GateView::from(&json!({"heartbeat":100,"ready":ready,"folders":[dir],"mounts":[]}), 110)
    }

    #[test]
    fn never_claims_held_when_it_is_not() {
        let p = Paths::temp("held");
        fs::write(&p.state, "x").unwrap();
        let (file, dir) = (p.state.to_string_lossy().into_owned(), p.state.parent().unwrap().to_string_lossy().into_owned());
        let t = view(&file, "held");
        assert_eq!(state_now(&t, Mode::Hold, &gate(true, &dir)), "HELD");
        assert_eq!(state_now(&t, Mode::Fix, &gate(true, &dir)), "HELD");
        assert_eq!(state_now(&t, Mode::Watch, &gate(true, &dir)), "OPEN");
        assert_eq!(state_now(&t, Mode::Hold, &gate(false, &dir)), "OPEN"); // scanner down
        assert_eq!(state_now(&t, Mode::Hold, &gate(true, "/elsewhere")), "OPEN"); // not guarded
        let old = GateView::from(&json!({"heartbeat":100,"ready":true,"folders":[dir]}), 500);
        assert_eq!(state_now(&t, Mode::Hold, &old), "OPEN"); // gate stopped
        assert_eq!(state_now(&view(&file, "open"), Mode::Hold, &gate(true, &dir)), "OPEN");
        assert_eq!(state_now(&view("/no/such/file", "held"), Mode::Hold, &gate(true, &dir)), "GONE");
        assert_eq!(state_now(&view(&file, "suspect"), Mode::Hold, &gate(true, &dir)), "SUSPECT");
        assert!(!waiting(&view(&file, "suspect"), "SUSPECT")); // told, but nothing to decide
        assert_eq!(state_now(&view("", "frozen"), Mode::Hold, &gate(true, &dir)), "FROZEN");
        assert!(waiting(&view("", "frozen"), "FROZEN"));
        assert_eq!(state_now(&view(&file, "allowed"), Mode::Hold, &gate(true, &dir)), "ALLOWED");
        assert_eq!(state_now(&view("", ""), Mode::Hold, &gate(true, &dir)), "SEEN");
    }

    #[test]
    fn old_repeats_become_one_line() {
        let old = |ts: u64, title: &str| json!({"ts":ts,"sev":"crit","src":"lkrg","title":title,"detail":"x"});
        let new = |id: u64| json!({"id":id,"ts":9,"sev":"high","src":"clamav","book":"threats","title":"A","path":"/x"});
        let all: Vec<_> = threats(&[old(1, "A"), old(5, "B"), old(3, "A"), new(1), new(2)])
            .into_iter()
            .map(|t| (t, "SEEN"))
            .collect();
        let got: Vec<_> = together(&all).iter().map(|(t, _, n)| (t.id, t.title.clone(), t.ts, *n)).collect();
        assert_eq!(got.len(), all.len() - 1, "{got:?}");
        assert!(got.contains(&(0, "A".into(), 3, 2)), "{got:?}");
    }

    #[test]
    fn shortens_paths_and_reads_numbers() {
        assert_eq!(short("/home/m-arts/Downloads/a b"), "~/Downloads/a b");
        assert_eq!(short("/run/media/m-arts/USB/x\u{1b}[2J"), "/run/media/m-arts/USB/x?[2J");
        assert_eq!(parse_id(&["#12".into()]), Some(12));
        assert_eq!(parse_id(&["12".into()]), Some(12));
        assert_eq!(parse_id(&["0".into()]), None);
        assert_eq!(parse_id(&["x".into()]), None);
        assert_eq!(count(&[], 5), Ok(5));
        assert_eq!(count(&["-n".into(), "7".into()], 5), Ok(7));
        assert_eq!(count(&["-n".into()], 5), Err(2));
    }
}
