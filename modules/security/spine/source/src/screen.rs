//! What the user sees of PANIC. The terminal may be all that is left to look at,
//! so it has to answer two questions: what is going on (one look: `summary`), and
//! what happened to what, where and when (`details`).
//!
//! How far the reading is stands in the middle: what is open, what is still being
//! read, what stays shut and which command decides about it.
//!
//! Printed once, the details come first and the summary last: the end of the text
//! is what stays in view.
//!
//! In a terminal PANIC takes the whole window (`live`): a table with nothing but
//! values, once a second, and below it the question that waits for an answer
//! (decide.rs). The same keys may be meant for another window that was in front a
//! moment ago, so a question listens only after two seconds and a second of silence,
//! and nothing counts without Enter.

use crate::cli::Paint;
use crate::event::u64_of;
use crate::util::{local_time, printable};
use serde_json::Value;
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

const LABEL: usize = 11;
const STATE: usize = 9;

/// Everything there is to tell about a PANIC.
#[derive(Default)]
pub struct Now {
    /// What was found and done in the first moment (panic.rs, `facts`).
    pub on: Value,
    /// (time, what) of everything after that.
    pub since: Vec<(u64, String)>,
    /// What the service that reads says (sweep.rs, `state`).
    pub scan: Value,
    /// Packets that wanted to go out.
    pub attempts: u64,
    /// What waits for an answer (decide.rs).
    pub asks: Value,
    /// BOOST was turned off by hand.
    pub slow: bool,
    pub now: u64,
}

/// (columns, lines) of the terminal, within reason.
pub fn size() -> (usize, usize) {
    // SAFETY: winsize is a plain C struct we own; the call only writes into it.
    let mut w: libc::winsize = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut w) } == 0 && w.ws_col > 0;
    if ok { ((w.ws_col as usize).clamp(60, 110), (w.ws_row as usize).max(10)) } else { (100, 40) }
}

/// "00:01:40", with days in front if there are any.
pub fn clock(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60, secs % 60);
    format!("{}{h:02}:{m:02}:{s:02}", if d > 0 { format!("{d}d ") } else { String::new() })
}

fn time_of_day(ts: u64) -> String {
    format!("{}:{:02}", local_time(ts).split(' ').nth(1).unwrap_or(""), ts % 60)
}

/// Cuts a line that would not fit. Counted in letters, without colours.
fn cut(s: &str, width: usize) -> String {
    if s.chars().count() <= width { s.to_string() } else { s.chars().take(width.saturating_sub(3)).collect::<String>() + "..." }
}

/// "/nix/store/<32 letters>-bash-5.3/bin/bash" -> "bash-5.3/bin/bash". The report has
/// all of it.
fn short_store(s: &str) -> String {
    let mut parts = s.split("/nix/store/");
    let first = parts.next().unwrap_or("").to_string();
    let hash = |p: &str| p.len() > 33 && p.as_bytes()[32] == b'-' && p.as_bytes()[..32].iter().all(u8::is_ascii_alphanumeric);
    parts.fold(first, |all, p| all + if hash(p) { &p[33..] } else { "/nix/store/" } + if hash(p) { "" } else { p })
}

/// A long line as several, at a blank if there is one.
fn fold(s: &str, width: usize) -> Vec<String> {
    let mut rest: Vec<char> = s.chars().collect();
    let mut lines = Vec::new();
    while rest.len() > width {
        let at = rest[..width].iter().rposition(|c| *c == ' ').filter(|i| *i > width / 3).map_or(width, |i| i + 1);
        lines.push(rest.drain(..at).collect::<String>().trim_end().to_string());
        let blanks = rest.iter().take_while(|c| **c == ' ').count();
        rest.drain(..blanks);
    }
    lines.push(rest.into_iter().collect());
    lines
}

/// The coloured line on top: "PANIC   everything is held          00:00:12"
pub fn bar(c: &Paint, code: &str, name: &str, text: &str, right: &str, width: usize) -> String {
    let left = cut(&format!(" {name}   {text}"), width.saturating_sub(right.len() + 3));
    let gap = width.saturating_sub(left.chars().count() + right.chars().count() + 1);
    c.with(code, &format!("{left}{}{right} ", " ".repeat(gap)))
}

/// "  INTERNET   CUT      nothing goes out"
pub fn row(c: &Paint, label: &str, code: &str, state: &str, text: &str) -> String {
    format!("  {label:<LABEL$} {} {text}", c.with(code, &format!("{state:<STATE$}"))).trim_end().to_string()
}

/// "a, b, c" over as many lines as it takes, all but the first one indented.
pub fn wrap(items: &[String], indent: usize, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for (i, item) in items.iter().enumerate() {
        let item = if i + 1 < items.len() { format!("{item}, ") } else { item.clone() };
        let last = lines.len() - 1;
        let used = lines[last].chars().count() + if last > 0 { 0 } else { indent };
        if used + item.trim_end().chars().count() > width && !lines[last].trim().is_empty() {
            lines.push(" ".repeat(indent));
        }
        let last = lines.len() - 1;
        lines[last] += &item;
    }
    lines.iter().map(|l| l.trim_end().to_string()).collect()
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map_or(&[], Vec::as_slice)
}

fn words(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|t| t.as_str().map(printable)).collect()
}

fn text(v: &Value, i: usize) -> String {
    printable(v[i].as_str().unwrap_or(""))
}

/// "43.8 GB"
pub fn bytes(n: u64) -> String {
    match n {
        0..1_000_000 => format!("{} KB", n.div_ceil(1000)),
        1_000_000..1_000_000_000 => format!("{} MB", n / 1_000_000),
        _ => format!("{:.1} GB", n as f64 / 1e9),
    }
}

fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// One look: is it on, what is held, what works, how do I get out.
pub fn summary(c: &Paint, n: &Now, width: usize) -> Vec<String> {
    const RED: &str = "1;31";
    const YELLOW: &str = "1;33";
    const GREEN: &str = "1;32";
    let v = &n.on;
    let began = u64_of(v, "since");
    let mut out = vec![
        bar(c, "1;97;41", "PANIC", if reading(n) { "everything is held until it was read" } else { "everything is held where it is" }, &clock(n.now.saturating_sub(began)), width),
        String::new(),
    ];
    out.push(if v["net"] == true && v["talking"] == true {
        row(c, "INTERNET", YELLOW, "LIMITED", "only for the open programs below, through the tunnel")
    } else if let (true, Some(why)) = (v["net"] == true, v["waits"].as_str()) {
        row(c, "INTERNET", YELLOW, "WAITS", &format!("for WARP: {}   sudo SKIN shows more", printable(why)))
    } else if v["net"] == true {
        let tried = if n.attempts > 0 { format!(" ({} packets tried)", n.attempts) } else { String::new() };
        row(c, "INTERNET", RED, "CUT", &format!("nothing goes out, nothing comes in{tried}"))
    } else {
        row(c, "INTERNET", "1;97;41", "NOT CUT", "look at PROBLEMS")
    });
    let frozen = list(v, "frozen");
    out.push(row(c, "PROGRAMS", RED, "FROZEN", &format!(
        "{} with {}, new ones as well",
        plural(frozen.len(), "program"),
        plural(u64_of(v, "stopped") as usize, "process").replace("processs", "processes")
    )));
    if v["usb"] == true {
        let off = list(v, "usb_off");
        let what = if off.is_empty() { String::new() } else { format!("{} off, ", plural(off.len(), "device")) };
        out.push(row(c, "USB", RED, "LOCKED", &format!("{what}new ones are refused")));
    } else {
        out.push(row(c, "USB", YELLOW, "OPEN", "not touched, look at PROBLEMS"));
    }
    out.push(if v["pairing"] == true {
        row(c, "BLUETOOTH", YELLOW, "CLOSED", "what is paired stays, nobody new")
    } else {
        row(c, "BLUETOOTH", "90", "AS IT WAS", "off, or closed already")
    });
    out.push(if v["hidden"] == true {
        row(c, "WINDOWS", YELLOW, "HIDDEN", "of frozen programs; they come back")
    } else {
        row(c, "WINDOWS", YELLOW, "STAY", "keep the mouse off frozen ones, they can close")
    });
    out.push(row(c, "DESKTOP", GREEN, "WORKS", "mouse, sound, and what you type into a terminal"));
    out.extend(progress(c, &n.scan, width));
    let ended = u64_of(v, "ended");
    if ended > 0 {
        out.push(row(c, "SPINE", YELLOW, "WAS ENDED", &format!("{} and came back; nothing was let go", if ended == 1 { "once".into() } else { format!("{ended} times") })));
    }
    out.push(String::new());
    out.push(format!("  {}", c.with("90", "Nothing was deleted. It stays like this until you end it, also after a restart.")));
    out.push(format!("  {:<LABEL$} sudo SPINE HOLD", c.with(GREEN, &format!("{:<LABEL$}", "END IT"))));
    out
}

/// Nothing was found, only nobody can say what it is: PANIC OPEN is enough.
fn can_be_opened(problem: &Value) -> bool {
    matches!(problem[0].as_str(), Some("closed" | "failed" | "poses"))
}

fn reading(n: &Now) -> bool {
    n.scan.is_object()
}

/// "/home/me/Games/x" -> "~/Games/x"; the end of a long one is what tells.
fn place(path: &str, width: usize) -> String {
    let p = printable(path);
    let p = p.strip_prefix("/home/").and_then(|r| r.split_once('/')).map_or(p.clone(), |(_, r)| format!("~/{r}"));
    let n = p.chars().count();
    if n <= width { p } else { format!("...{}", p.chars().skip(n - width.saturating_sub(3)).collect::<String>()) }
}

/// "123456" -> "123,456"
fn thousands(n: u64) -> String {
    let d = n.to_string();
    d.char_indices().flat_map(|(i, c)| (i > 0 && (d.len() - i) % 3 == 0).then_some(',').into_iter().chain([c])).collect()
}

/// How far the reading is, and what came of it.
fn progress(c: &Paint, v: &Value, width: usize) -> Vec<String> {
    const RED: &str = "1;31";
    const YELLOW: &str = "1;33";
    const GREEN: &str = "1;32";
    if !v.is_object() {
        return Vec::new();
    }
    let mut out = vec![String::new()];
    let n = |k: &str| u64_of(v, k);
    if v["up"] != true {
        out.push(row(c, "READING", YELLOW, "WAITS", "the virus scanner is not answering yet: nothing opens without it"));
    } else if v["done"] == true {
        out.push(row(c, "READING", GREEN, "DONE", &format!("all {} files, {}", thousands(n("of")), bytes(n("bytes")))));
    } else if v["listed"] != true {
        out.push(row(c, "READING", YELLOW, "BEGINS", &format!("{} files so far, counting the rest", thousands(n("read_files")))));
    } else {
        // By what is left to read, so a hundred thousand small files do not pretend
        // that the big ones are done.
        let (files, all, left) = (n("files"), n("of").max(1), n("left"));
        let part = (1.0 - left as f64 / n("bytes").max(1) as f64).min(files as f64 / all as f64).clamp(0.0, 0.99);
        let full = (part * 20.0) as usize;
        let time = match n("seconds") {
            0 => String::new(),
            s => format!(", about {} left", crate::util::span(s.max(60))),
        };
        out.push(row(c, "READING", YELLOW, &format!("{:.0}%", part * 100.0), &format!("[{}{}] {} of {} files{time}", "#".repeat(full), "-".repeat(20 - full), thousands(files), thousands(all))));
    }
    if v["up"] == true && v["done"] != true {
        let pace = format!("{} at a time, {} a second: {}", n("jobs"), bytes(n("speed")), printable(v["why"].as_str().unwrap_or("")));
        out.push(row(c, "BOOST", if v["boost"] == true { GREEN } else { YELLOW }, if v["boost"] == true { "ON" } else { "OFF" }, &pace));
    }
    let programs = list(v, "programs");
    let of = |state: &'static str| programs.iter().filter(move |p| p["state"] == state);
    let name = |p: &Value| printable(p["name"].as_str().unwrap_or(""));
    let open: Vec<String> = of("open").map(name).collect();
    if !open.is_empty() {
        let lines = wrap(&open, LABEL + STATE + 4, width);
        out.push(row(c, "OPEN", GREEN, &open.len().to_string(), &lines[0]));
        out.extend(lines[1..].iter().cloned());
    }
    // First those somebody is reading right now, then those whose turn comes.
    let (busy, waits): (Vec<&Value>, Vec<&Value>) = of("reading").partition(|p| p["busy"] == true);
    for p in &busy {
        let (all, left, files) = (u64_of(p, "bytes"), u64_of(p, "left"), u64_of(p, "to_do"));
        let part = if all == 0 { "NOW".into() } else { format!("{}%", (all.saturating_sub(left)) * 100 / all) };
        let text = format!("{} of {}, {} more", bytes(all.saturating_sub(left)), bytes(all), plural(files as usize, "file"));
        out.push(row(c, "IS READ", YELLOW, &part, &format!("{:<24} {}", cut(&name(p), 24), if all == 0 { "its packages".into() } else { text })));
    }
    if !waits.is_empty() {
        let lines = wrap(&waits.iter().map(|p| name(p)).collect::<Vec<_>>(), LABEL + STATE + 4, width);
        out.push(row(c, "ITS TURN", YELLOW, "COMES", &lines[0]));
        out.extend(lines[1..].iter().cloned());
    }
    let held: Vec<&Value> = of("held").collect();
    for p in held.iter().take(6) {
        let all = list(p, "problems");
        let unclear = all.iter().filter(|x| can_be_opened(x)).count();
        let (why, what) = if unclear == all.len() {
            (format!("{} nobody can judge", plural(unclear, "file")), format!("sudo SPINE PANIC OPEN {}", name(p)))
        } else {
            let first = all.iter().find(|x| !can_be_opened(x));
            match first.and_then(|x| x[1].as_u64()).unwrap_or(0) {
                0 => (first.map_or(String::new(), |x| text(x, 4)), String::new()),
                id => (format!("{} found", all.len() - unclear), format!("SPINE SHOW {id}")),
            }
        };
        let room = width.saturating_sub(LABEL + STATE + 4);
        let line = format!("{:<20} {why}", cut(&name(p), 20));
        // A command must not be cut: then it gets a line of its own.
        if line.chars().count() + what.chars().count() + 3 <= room && !what.is_empty() {
            out.push(row(c, "STAYS SHUT", RED, "DECIDE", &format!("{line}   {what}")));
        } else {
            out.push(row(c, "STAYS SHUT", RED, if what.is_empty() { "HELD" } else { "DECIDE" }, &cut(&line, room)));
            if !what.is_empty() {
                out.push(format!("{}{what}", " ".repeat(LABEL + STATE + 25)));
            }
        }
    }
    if held.len() > 6 {
        out.push(row(c, "", RED, "", &format!("and {} more", held.len() - 6)));
    }
    let bad: Vec<&Value> = list(v, "found").iter().filter(|f| !can_be_opened(f)).collect();
    if !bad.is_empty() {
        let ids: Vec<String> = bad.iter().filter_map(|f| f[1].as_u64().filter(|i| *i > 0)).take(8).map(|i| format!("#{i}")).collect();
        out.push(row(c, "FOUND", "1;97;41", &format!("{:^STATE$}", bad.len()), &format!("{}{}", ids.join(" "), if ids.len() < bad.len() { " ..." } else { "" })));
    }
    if v["done"] != true {
        if let Some(p) = list(v, "now").first().and_then(Value::as_str) {
            out.push(row(c, "NOW", "0", "", &place(p, width.saturating_sub(LABEL + STATE + 4))));
        }
    }
    out
}

/// What happened to what, where and when.
pub fn details(c: &Paint, n: &Now, width: usize, test: bool) -> Vec<String> {
    let v = &n.on;
    let mut out: Vec<String> = Vec::new();
    let title = |out: &mut Vec<String>, t: &str, note: &str| {
        if !out.is_empty() {
            out.push(String::new());
        }
        out.push(format!("  {}{}", c.bold(t), if note.is_empty() { String::new() } else { format!("   {}", c.with("90", note)) }));
    };
    let steps = list(v, "steps");
    if !steps.is_empty() {
        title(&mut out, "HOW IT BEGAN", &format!("{}:{:02}", local_time(u64_of(v, "since")), u64_of(v, "since") % 60));
        out.extend(steps.iter().map(|s| format!("    {}  {}", c.with("90", &text(s, 0)), cut(&text(s, 1), width.saturating_sub(16)))));
    }
    for (key, name, note) in [
        ("talk", if test { "TALKS TO THE INTERNET NOW" } else { "WAS TALKING TO THE INTERNET" }, ""),
        ("waits", if test { "WAITS FOR CALLS" } else { "WAS WAITING FOR CALLS" }, "somebody outside could have called these"),
    ] {
        title(&mut out, name, note);
        for t in list(v, key) {
            let lines = wrap(&words(&t[1]), 22, width);
            out.push(format!("    {:<17} {}", cut(&text(t, 0), 17), lines[0]));
            out.extend(lines[1..].iter().cloned());
        }
        if list(v, key).is_empty() {
            out.push("    nobody".into());
        }
    }
    title(&mut out, if test { "WOULD BE FROZEN" } else { "FROZEN PROGRAMS" }, "processes, where it comes from");
    for f in list(v, "frozen") {
        out.push(format!("    {:<34} {:>4}   {}", cut(&text(f, 0), 34), f[1].as_u64().unwrap_or(0), cut(&text(f, 2), width.saturating_sub(46))));
    }
    if list(v, "frozen").is_empty() {
        out.push("    none".into());
    }
    title(&mut out, if test { "WOULD GO ON" } else { "GOES ON" }, "");
    for g in list(v, "goes") {
        let lines = wrap(&words(&g[1]), 22, width);
        out.push(format!("    {:<17} {}", text(g, 0), lines[0]));
        out.extend(lines[1..].iter().cloned());
    }
    if u64_of(v, "system") > 0 {
        out.push(format!("    {:<17} {} of root and services are not looked at here", "system", plural(u64_of(v, "system") as usize, "process").replace("processs", "processes")));
    }
    let (closed, found): (Vec<&Value>, Vec<&Value>) = list(&n.scan, "found").iter().partition(|f| can_be_opened(f));
    if !found.is_empty() {
        title(&mut out, "FOUND", "nothing was deleted; more about one: SPINE SHOW <number>");
        for f in &found {
            let id = f[1].as_u64().filter(|i| *i > 0).map_or("-".into(), |i| format!("#{i}"));
            out.push(format!("    {id:<5} {:<9} {}", text(f, 2).to_uppercase(), place(&text(f, 3), width.saturating_sub(22))));
            out.push(format!("    {:<15} {}", "", c.with("90", &cut(&text(f, 4), width.saturating_sub(22)))));
        }
    }
    if !closed.is_empty() {
        title(&mut out, "NOBODY CAN JUDGE THESE", "packed, encrypted, or a scanner gives up");
        for f in closed.iter().take(40) {
            out.push(format!("    {:>8}  {}  {}", bytes(f[5].as_u64().unwrap_or(0)), place(&text(f, 3), width.saturating_sub(40)), c.with("90", &text(f, 4))));
        }
        if closed.len() > 40 {
            out.push(format!("    and {} more", closed.len() - 40));
        }
    }
    if v["usb"] == true {
        title(&mut out, "USB DEVICES", "port, name, what it is");
        let off = if test { "WOULD GO" } else { "OFF" };
        for (key, state, code) in [("usb_off", off, "1;31"), ("usb_on", "ON", "1;32")] {
            for d in list(v, key) {
                out.push(format!("    {} {:<7} {}  {}", c.with(code, &format!("{state:<8}")), text(d, 0), cut(&text(d, 1), 44), c.with("90", &text(d, 2))));
            }
        }
    }
    if !n.since.is_empty() {
        title(&mut out, "SINCE THEN", "");
        for (ts, t) in &n.since {
            // Not cut: the end of a path is what tells.
            for (i, part) in fold(&short_store(&printable(t)), width.saturating_sub(16).max(20)).iter().enumerate() {
                let time = if i == 0 { time_of_day(*ts) } else { " ".repeat(8) };
                out.push(format!("    {}  {}{part}", c.with("90", &time), if i == 0 { "" } else { "  " }));
            }
        }
    }
    let notes = words(&v["notes"]);
    if !notes.is_empty() {
        title(&mut out, "PROBLEMS", "");
        out.extend(notes.iter().map(|t| format!("    {}", c.with("1;31", t))));
    }
    out
}

/// After PANIC: what came of it.
pub fn left(c: &Paint, n: &Now, width: usize) -> Vec<String> {
    let v = &n.on;
    let mut out = vec![bar(c, "1;30;42", "PANIC IS OVER", "everything goes on where it stopped", &clock(n.now.saturating_sub(u64_of(v, "since"))), width), String::new()];
    let frozen = n.since.iter().filter(|(_, t)| t.starts_with("froze ")).count();
    let read = n.scan["files"].as_u64().unwrap_or(0);
    let refused = n.since.iter().filter(|(_, t)| t.starts_with("refused ")).count();
    out.push(row(c, "INTERNET", "1;32", "OPEN", "a VPN (WARP) needs a few seconds to come back"));
    out.push(row(c, "PROGRAMS", "1;32", "GO ON", &format!("{}, with everything they had in memory", plural(list(v, "frozen").len(), "program"))));
    out.push(row(c, "USB", "1;32", "OPEN", &words(&Value::from(list(v, "usb_off").iter().map(|d| d[1].clone()).collect::<Vec<_>>())).join(", ")));
    out.push(row(c, "MEANWHILE", "0", &format!("{frozen} new"), &format!("frozen as well, {} refused, {} packets stopped", plural(refused, "USB device"), n.attempts)));
    if n.scan.is_object() && n.scan["done"] != true {
        out.push(row(c, "READING", "1;33", "NOT DONE", &format!("{} of {} files; what was clean is remembered", thousands(read), thousands(u64_of(&n.scan, "of")))));
    }
    out
}

/// Why the screen was left.
#[derive(Debug, PartialEq)]
pub enum End {
    Closed,
    /// PANIC shall end.
    Hold,
    /// This needs root.
    Root,
}

#[derive(Debug, PartialEq, Clone)]
pub enum Act {
    /// (question, word), see decide.rs.
    Answer(String, String),
    Boost(bool),
}

#[derive(Debug, PartialEq)]
enum Do {
    Nothing,
    End(End),
    Act(Act),
}

/// Before a question listens.
const DEAF: Duration = Duration::from_secs(2);
const SILENCE: Duration = Duration::from_secs(1);

/// What the person in front of it is doing.
struct View {
    root: bool,
    details: bool,
    scroll: usize,
    /// Waits for Enter: what is done, in words, and until when.
    armed: Option<(Do, String, Instant)>,
    /// The question on the screen, and all that were there already.
    question: String,
    known: HashSet<String>,
    /// Keys before this are not meant for the question.
    awake: Instant,
    /// Something went wrong with the last key.
    said: String,
}

fn asks<'a>(n: &'a Now, state: &'static str) -> impl Iterator<Item = &'a Value> {
    list(&n.asks, "asks").iter().filter(move |a| a["here"] == true && a["state"] == state)
}

/// In the order they are asked: those with a clock first.
fn queue(n: &Now) -> Vec<&Value> {
    let (clock, other): (Vec<&Value>, Vec<&Value>) = asks(n, "ask").partition(|a| a["lock"] == true);
    clock.into_iter().chain(other).collect()
}

impl View {
    fn new(root: bool, now: Instant) -> View {
        View { root, details: false, scroll: 0, armed: None, question: String::new(), known: HashSet::new(), awake: now, said: String::new() }
    }

    /// The question that is on the screen, and its place in the queue.
    fn current<'a>(&self, n: &'a Now) -> Option<(usize, &'a Value)> {
        let all = queue(n);
        let at = all.iter().position(|a| a["key"] == self.question.as_str()).unwrap_or(0);
        all.get(at).map(|a| (at, *a))
    }

    /// Is there a question that was not there a moment ago? Then it needs to be seen
    /// first. It does not push away the one that is being read.
    fn look(&mut self, n: &Now, now: Instant) -> bool {
        if self.armed.as_ref().is_some_and(|(_, _, until)| now > *until) {
            self.armed = None;
        }
        let keys: HashSet<String> = queue(n).iter().filter_map(|a| a["key"].as_str()).map(str::to_string).collect();
        let new = keys.iter().any(|k| !self.known.contains(k));
        self.known = keys;
        let key = self.current(n).map_or(String::new(), |(_, a)| a["key"].as_str().unwrap_or("").to_string());
        let other = key != self.question;
        self.question = key;
        if new || other {
            self.armed = None;
        }
        if new || (other && !self.question.is_empty()) {
            self.awake = now + DEAF;
        }
        self.details &= !new;
        new
    }

    fn arm(&mut self, what: Do, words: &str, now: Instant) -> Do {
        self.armed = Some((what, words.into(), now + Duration::from_secs(20)));
        Do::Nothing
    }

    /// `keys`: what came in at once. One key is one byte; more is a paste, somebody
    /// who types fast, or a key like the arrows.
    fn press(&mut self, keys: &[u8], n: &Now, now: Instant) -> Do {
        self.said.clear();
        if keys.contains(&3) {
            return Do::End(End::Closed);
        }
        if now < self.awake {
            self.awake = self.awake.max(now + SILENCE);
            return Do::Nothing;
        }
        match keys {
            [0x1b, b'[' | b'O', b'A'] => self.scroll = self.scroll.saturating_sub(1),
            [0x1b, b'[' | b'O', b'B'] => self.scroll += 1,
            [0x1b, b'[', b'5', b'~'] => self.scroll = self.scroll.saturating_sub(15),
            [0x1b, b'[', b'6', b'~'] => self.scroll += 15,
            _ => {}
        }
        let [key] = keys else {
            self.armed = None;
            return Do::Nothing;
        };
        let was = self.armed.take();
        if matches!(key, b'\r' | b'\n') {
            return was.map_or(Do::Nothing, |(what, ..)| what);
        }
        let ask = self.current(n).map(|(_, a)| a);
        let key = key.to_ascii_lowercase();
        let word = ask.and_then(|a| match key {
            b'y' if a["virus"] != true && a["trust"] == true => Some(("trust", "trust and open")),
            b'a' if a["virus"] == true && a["trust"] == true => Some(("trust", "false alarm, trust it and open")),
            b'q' if a["lock"] == true => Some(("quarantine", "quarantine")),
            b'n' => Some(("keep", "keep shut")),
            _ => None,
        });
        // These change something.
        let changes = word.is_some() || matches!(key, b'b' | b'h' | b'r');
        if changes && !self.root {
            return Do::End(End::Root);
        }
        if let Some((word, words)) = word {
            let what = Do::Act(Act::Answer(self.question.clone(), word.into()));
            return self.arm(what, words, now);
        }
        match key {
            b'h' => return self.arm(Do::End(End::Hold), "end PANIC, everything opens", now),
            b'b' => return Do::Act(Act::Boost(n.slow)),
            b'r' if put_off(n) => return self.arm(Do::Act(Act::Answer("all".into(), "again".into())), "ask again", now),
            b'\t' => {
                let all = queue(n);
                let next = self.current(n).map_or(0, |(at, _)| at + 1) % all.len().max(1);
                self.question = all.get(next).and_then(|a| a["key"].as_str()).unwrap_or("").to_string();
            }
            b'd' => (self.details, self.scroll) = (!self.details, 0),
            0x1b => self.details = false,
            b'x' => return Do::End(End::Closed),
            // As in every other viewer, but not when it means "quarantine".
            b'q' if ask.is_none() => return Do::End(End::Closed),
            _ => {}
        }
        Do::Nothing
    }
}

/// Is there anything the user, or the clock, has put off?
fn put_off(n: &Now) -> bool {
    asks(n, "keep").chain(asks(n, "stuck")).next().is_some()
}

/// Keeps the screen fresh until it is left. Gives the terminal back as it was.
pub fn live(root: bool, read: impl Fn() -> Option<Now>, act: impl Fn(&Act) -> Result<(), String>) -> io::Result<End> {
    // SAFETY: termios is a plain C struct we own; stdin is open.
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(0, &mut old) } != 0 {
        return Err(io::Error::other("this needs a terminal"));
    }
    let mut raw = old;
    raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
    raw.c_cc[libc::VMIN] = 0;
    raw.c_cc[libc::VTIME] = 10; // wait at most a second for a key
    unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) };
    print!("\x1b[?1049h\x1b[?25l");
    let mut over = false;
    let mut view = View::new(root, Instant::now());
    let mut title = String::new();
    let result = loop {
        let n = read();
        over |= n.is_none();
        let now = Instant::now();
        let new = n.as_ref().is_some_and(|n| view.look(n, now));
        let blink = crate::util::now() % 2 == 0;
        let name = match (view.question.is_empty() || over, blink) {
            (true, _) => "SPINE PANIC",
            (_, true) => "!!!!  QUESTION  !!!!",
            _ => "SPINE PANIC ASKS",
        };
        if name != title {
            print!("\x1b]2;{name}\x07");
            title = name.into();
        }
        // The bell: terminals ring it, or mark their window.
        if new {
            print!("\x07");
        }
        if let Err(e) = draw(n.as_ref(), &mut view, blink) {
            break Err(e);
        }
        let mut key = [0u8; 64];
        let keys = match io::stdin().read(&mut key) {
            Ok(k) => &key[..k],
            Err(e) => break Err(e),
        };
        let what = match &n {
            _ if keys.is_empty() => Do::Nothing,
            None if keys.iter().any(|b| matches!(b, b'q' | b'Q' | b'x' | b'X' | 3)) => Do::End(End::Closed),
            None => Do::Nothing,
            Some(n) => view.press(keys, n, Instant::now()),
        };
        match what {
            Do::End(e) => break Ok(e),
            Do::Act(a) => view.said = act(&a).err().unwrap_or_default(),
            Do::Nothing => {}
        }
        if over {
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    print!("\x1b]2;\x07\x1b[?25h\x1b[?1049l");
    let _ = io::stdout().flush();
    unsafe { libc::tcsetattr(0, libc::TCSANOW, &old) };
    result
}

fn draw(n: Option<&Now>, view: &mut View, blink: bool) -> io::Result<()> {
    let (c, (width, height)) = (Paint::new(), size());
    let lines = match n {
        None => vec![bar(&c, "1;30;42", "PANIC IS OVER", "everything goes on where it stopped", "", width), String::new(), " [X] close screen".into()],
        Some(n) if view.details => {
            let all = everything(&c, n, width);
            let room = height.saturating_sub(2);
            view.scroll = view.scroll.min(all.len().saturating_sub(room));
            let mut page: Vec<String> = all.iter().skip(view.scroll).take(room).cloned().collect();
            page.push(String::new());
            page.push(c.with("90", &format!(" {} - {} / {}    [UP] [DOWN] [PAGE UP] [PAGE DOWN]    [D] back", view.scroll + 1, view.scroll + page.len() - 1, all.len())));
            page
        }
        Some(n) => page(&c, n, view, blink, width, height),
    };
    // Written over the old text, line by line: nothing flickers.
    let body: String = lines.iter().map(|l| format!("{l}\x1b[K\r\n")).collect();
    let mut out = io::stdout().lock();
    write!(out, "\x1b[H{}\x1b[J", body.trim_end_matches("\r\n"))?;
    out.flush()
}

/// The summary, what happened since then, and everything else.
fn everything(c: &Paint, n: &Now, width: usize) -> Vec<String> {
    let mut all = summary(c, n, width);
    all.push(String::new());
    let latest = Now { on: Value::Null, since: n.since.clone(), ..Now::default() };
    if !n.since.is_empty() {
        let mut l = details(c, &latest, width, false);
        l.drain(..l.iter().position(|t| t.contains("SINCE THEN")).unwrap_or(0));
        all.extend(l);
        all.push(String::new());
    }
    all.extend(details(c, &Now { on: n.on.clone(), scan: n.scan.clone(), ..Now::default() }, width, false));
    all
}

/// The page with nothing but values: how it stands, the table, and the question.
fn page(c: &Paint, n: &Now, view: &View, blink: bool, width: usize, height: usize) -> Vec<String> {
    const RED: &str = "1;31";
    const YELLOW: &str = "1;33";
    const GREEN: &str = "1;32";
    let (v, s) = (&n.on, &n.scan);
    let num = |k: &str| u64_of(s, k);
    let mut top = vec![bar(c, "1;97;41", "PANIC", "", &clock(n.now.saturating_sub(u64_of(v, "since"))), width), String::new()];
    let mut two = |a: &str, code: &str, state: &str, b: &str, code2: &str, value: &str, more: &str| {
        top.push(format!(" {a:<9} : {} {b:<5} : {}{more}", c.with(code, &format!("{state:<18}")), c.with(code2, value)));
    };
    // How far the reading is.
    let (known, done, up) = (s.is_object(), s["done"] == true, s["up"] == true);
    let counted = known && s["listed"] == true;
    let part = if done { 1.0 } else if counted {
        // By what is left to read, so a hundred thousand small files do not pretend
        // that the big ones are done.
        (1.0 - num("left") as f64 / num("bytes").max(1) as f64).min(num("files") as f64 / num("of").max(1) as f64).clamp(0.0, 0.99)
    } else { 0.0 };
    let full = (part * 20.0) as usize;
    let (code, scan, line) = match (known && up, done, counted) {
        (false, ..) => (YELLOW, "WAITS".to_string(), String::new()),
        (_, true, _) => (GREEN, "DONE".into(), String::new()),
        (_, _, false) => (YELLOW, "COUNTING".into(), String::new()),
        _ => (YELLOW, format!("{:.0}%", part * 100.0), format!("  [{}{}]", "#".repeat(full), "-".repeat(20 - full))),
    };
    match (v["net"] == true, v["talking"] == true) {
        (true, true) => two("INTERNET", YELLOW, "LIMITED", "SCAN", code, &scan, &line),
        (true, false) if v["waits"].is_string() => two("INTERNET", YELLOW, "WAITS FOR WARP", "SCAN", code, &scan, &line),
        (true, false) => two("INTERNET", RED, "CUT", "SCAN", code, &scan, &line),
        _ => two("INTERNET", "1;97;41", "NOT CUT", "SCAN", code, &scan, &line),
    }
    let files = if counted { format!("{} / {}", thousands(num("files")), thousands(num("of"))) } else { thousands(num("read_files")) };
    let usb = v["usb"] == true;
    two("USB", if usb { RED } else { YELLOW }, if usb { "LOCKED" } else { "OPEN" }, "FILES", "0", &files, "");
    let speed = if done || !up { "-".into() } else { format!("{}/s", bytes(num("speed"))) };
    let pair = v["pairing"] == true;
    two("BLUETOOTH", if pair { YELLOW } else { "90" }, if pair { "CLOSED" } else { "AS IT WAS" }, "SPEED", "0", &speed, "");
    // WAITS: until nobody uses the computer.
    let (code, boost) = if n.slow { (RED, "OFF") } else if done { ("90", "-") } else if s["boost"] == true { (GREEN, "ON") } else { (YELLOW, "WAITS") };
    let left = match num("seconds") {
        _ if done || !counted => "-".into(),
        0 => "-".into(),
        t => crate::util::span(t.max(60)),
    };
    two("BOOST", code, boost, "LEFT", "0", &left, "");
    let programs = list(s, "programs");
    let count = |f: &dyn Fn(&Value) -> bool| programs.iter().filter(|p| f(p)).count();
    let open = count(&|p| p["state"] == "open" && p["live"] != false);
    let (reads, waits) = (count(&|p| p["state"] == "reading" && p["busy"] == true), count(&|p| p["state"] == "reading" && p["busy"] != true));
    let shut = count(&|p| p["state"] == "held");
    let said: Vec<String> = [(open, "OPEN", GREEN), (reads, "READING", YELLOW), (waits, "NEXT", "0"), (shut, "SHUT", RED)].iter().filter(|(n, ..)| *n > 0).map(|(n, w, code)| c.with(code, &format!("{n} {w}"))).collect();
    if !said.is_empty() {
        top.push(format!(" {:<9} : {}", "PROGRAMS", said.join("   ")));
    }
    // Only if there is any.
    let mut one = |label: &str, code: &str, text: String| top.push(format!(" {label:<9} : {}", c.with(code, &cut(&text, width.saturating_sub(13)))));
    let ended = u64_of(v, "ended");
    if ended > 0 {
        one("SPINE", RED, format!("WAS ENDED {ended}x AND CAME BACK"));
    }
    let notes = list(v, "notes").len();
    if notes > 0 {
        one("PROBLEMS", RED, format!("{notes}   [D]"));
    }
    let belongs = |id: u64| programs.iter().flat_map(|p| list(p, "problems")).any(|x| x[1].as_u64() == Some(id));
    let found: Vec<String> = list(s, "found").iter().filter(|f| !can_be_opened(f) && f[0] != "mention").filter_map(|f| f[1].as_u64()).filter(|i| *i > 0 && !belongs(*i)).map(|i| format!("#{i}")).collect();
    if !found.is_empty() {
        let more = if found.len() > 6 { format!(" + {}", found.len() - 6) } else { String::new() };
        one("FOUND", RED, format!("{}{more}   SPINE SHOW <number>", found[..found.len().min(6)].join(" ")));
    }
    let ids: Vec<u64> = list(&n.asks, "ids").iter().filter_map(Value::as_u64).collect();
    if let Some(last) = ids.last() {
        let some: Vec<String> = ids.iter().rev().take(5).rev().map(|i| format!("#{i}")).collect();
        let more = if ids.len() > 5 { format!("{} + ", ids.len() - 5) } else { String::new() };
        one("LOCKED UP", YELLOW, format!("{more}{}   BACK : sudo SPINE RESTORE {last}", some.join(" ")));
    }
    top.push(String::new());

    let mut bottom = vec![String::new()];
    let now = list(s, "now").first().and_then(Value::as_str).filter(|_| !done);
    if let Some(p) = now {
        bottom.push(format!(" FILE : {}", place(p, width.saturating_sub(9))));
        bottom.push(String::new());
    }
    bottom.extend(question(c, n, view, blink, width));
    if !view.said.is_empty() {
        bottom.push(format!(" {}", c.with(RED, &cut(&printable(&view.said), width.saturating_sub(2)))));
    }
    bottom.push(match &view.armed {
        Some((_, words, _)) => format!(" {}    [ANY OTHER KEY] no", c.with("1;30;43", &format!(" [ENTER] {words} "))),
        None => format!(" [B] boost {}    [D] details    {}[H] end PANIC    [X] close screen", if n.slow { "on" } else { "off" }, if put_off(n) { "[R] ask again    " } else { "" }),
    });

    let room = height.saturating_sub(top.len() + bottom.len());
    top.extend(table(c, n, width, room));
    // A window that is much too small: the question is what counts.
    let too_much = (top.len() + bottom.len()).saturating_sub(height);
    top.truncate(top.len().saturating_sub(too_much).max(1));
    top.extend(bottom);
    top
}

/// What there is to do, `room` lines at most: first what needs somebody, then what is
/// read now and what comes next, programs before the rest of the disk. What is open is
/// done, and only a number above.
fn table(c: &Paint, n: &Now, width: usize, room: usize) -> Vec<String> {
    let name_width = width.saturating_sub(48).clamp(14, 30);
    let ask_of = |name: &str| {
        let mine = |state| asks(n, state).find(|a| list(a, "programs").iter().any(|p| p == name));
        ["ask", "moving", "wait", "stuck", "keep"].into_iter().find_map(mine)
    };
    let row = |label: &str, code: &str, state: &str, part: u64, all: u64, files: u64| {
        format!(" {:<name_width$}  {}  {:>4}  {:>8}  {:>10}", label, c.with(code, &format!("{state:<9}")), format!("{part}%"), bytes(all), thousands(files))
    };
    let mut rows: Vec<(u8, String)> = list(&n.scan, "programs").iter().filter(|p| p["state"] != "open").map(|p| {
        let name = p["name"].as_str().unwrap_or("");
        let (all, left, files) = (u64_of(p, "bytes"), u64_of(p, "left"), u64_of(p, "to_do"));
        let part = if all == 0 { 0 } else { all.saturating_sub(left) * 100 / all };
        let label = cut(&printable(name), name_width);
        let row = |code: &str, state: &str, part: u64| row(&label, code, state, part, all, files);
        let said = |code: &str, state: &str, text: &str| format!(" {label:<name_width$}  {}   {}", c.with(code, &format!("{state:<9}")), cut(&printable(text), width.saturating_sub(name_width + 16)));
        match p["state"].as_str() {
            Some("held") => match ask_of(name) {
                Some(a) if a["state"] == "ask" && a["virus"] == true => (0, row("1;97;41", "VIRUS", 100)),
                Some(a) if a["state"] == "ask" => (1, row("1;31", "QUESTION", 100)),
                Some(a) if a["state"] == "moving" => (2, said("1;33", "MOVING", "into quarantine")),
                Some(a) if a["state"] == "stuck" => (5, said("31", "SHUT", a["note"].as_str().unwrap_or(""))),
                Some(a) if a["state"] == "keep" => (5, said("31", "SHUT", "your answer")),
                _ => (3, row("1;33", "READING", 100)),
            },
            _ if p["busy"] == true => (3, row("1;33", "READING", part.min(99))),
            _ => (4, row("0", "NEXT", part.min(99))),
        }
    }).collect();
    rows.extend(list(&n.scan, "folders").iter().map(|f| {
        let (all, left, busy) = (u64_of(f, "bytes"), u64_of(f, "left"), f["busy"] == true);
        let part = if all == 0 { 0 } else { (all.saturating_sub(left) * 100 / all).min(99) };
        let label = place(f["path"].as_str().unwrap_or(""), name_width);
        (if busy { 6 } else { 7 }, row(&label, if busy { "1;33" } else { "0" }, if busy { "READING" } else { "NEXT" }, part, all, u64_of(f, "files")))
    }));
    // Stable: the names stay in their order.
    rows.sort_by_key(|(rank, _)| *rank);
    if rows.is_empty() || room < 3 {
        return Vec::new();
    }
    let mut out = vec![c.with("1", &format!(" {:<name_width$}  {:<9}  {:>4}  {:>8}  {:>10}", "PROGRAM / FOLDER", "STATE", "DONE", "SIZE", "FILES LEFT"))];
    let fits = if rows.len() < room { rows.len() } else { room - 2 };
    let more = rows.len() - fits;
    out.extend(rows.into_iter().take(fits).map(|(_, l)| l));
    if more > 0 {
        out.push(format!(" + {more} more"));
    }
    out
}

/// The question whose turn it is.
fn question(c: &Paint, n: &Now, view: &View, blink: bool, width: usize) -> Vec<String> {
    const SHOWN: usize = 4;
    let all = queue(n).len();
    let Some((at, a)) = view.current(n) else { return Vec::new() };
    let words = format!("  {}  {} / {all}  ", if a["virus"] == true { "VIRUS" } else { "QUESTION" }, at + 1);
    let side = width.saturating_sub(words.len() + 2) / 2;
    let line = |label: &str, text: &str| format!("  {label:<7} : {}", cut(&printable(text), width.saturating_sub(13)));
    let mut out = vec![
        format!(" {}", c.with(if blink { "1;97;41" } else { "1;31" }, &format!("{}{words}{}", "#".repeat(side), "#".repeat(side)))),
        String::new(),
        line("PROGRAM", &self::words(&a["programs"]).join(", ")),
        line("REASON", a["why"].as_str().unwrap_or("")),
    ];
    let files = list(a, "files");
    for (i, f) in files.iter().take(SHOWN).enumerate() {
        let (path, site, day) = (text(f, 0), text(f, 3), text(f, 4));
        let id = f[2].as_u64().filter(|i| *i > 0).map_or(String::new(), |i| format!("#{i}  "));
        let space = width.saturating_sub(13 + 10 + id.len() + day.len() + 3);
        let what = if site.is_empty() { place(&path, space) } else { cut(&site, space) };
        let head = if i == 0 { "FILES   :" } else { "         " };
        out.push(format!("  {head} {:>8}  {id}{what}   {day}", bytes(f[1].as_u64().unwrap_or(0))).trim_end().to_string());
    }
    if files.len() > SHOWN {
        out.push(format!("            + {} more   [D]", files.len() - SHOWN));
    }
    let mut keys = Vec::new();
    if a["trust"] == true {
        keys.push(if a["virus"] == true { "[A] false alarm, open" } else { "[Y] trust and open" });
    }
    if a["lock"] == true {
        keys.push("[Q] quarantine");
    }
    keys.push("[N] keep shut");
    if all > 1 {
        keys.push("[TAB] next");
    }
    let awake = Instant::now() >= view.awake;
    out.extend([
        String::new(),
        format!("  {}", c.with(if awake { "1" } else { "90" }, &keys.join("    "))),
        String::new(),
        match a["lock"] == true {
            true => { let t = u64_of(a, "left"); format!("  NO ANSWER : {}", c.with("1;33", &format!("QUARANTINE IN {:02}:{:02}", t / 60, t % 60))) }
            false => "  NO ANSWER : STAYS SHUT".into(),
        },
        String::new(),
    ]);
    out
}

/// "1735000000<tab>froze bash" lines.
pub fn read_since(file: &Path) -> Vec<(u64, String)> {
    let text = std::fs::read(file).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    text.lines().filter_map(|l| l.split_once('\t').and_then(|(t, w)| Some((t.parse().ok()?, w.to_string())))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn now() -> Now {
        Now {
            on: json!({
                "since": 1000, "net": true, "stopped": 12, "usb": true, "pairing": true, "hidden": true,
                "steps": [["+0.00 s", "wrote down 2 connections"], ["+0.02 s", "cut the internet"]],
                "talk": [["firefox", ["tcp 34.1.1.1:443", "tcp 35.1.1.1:443"]]], "waits": [],
                "frozen": [["firefox", 10, "THORNS"], ["x\u{1b}[2J", 2, "~/Downloads/x"]],
                "goes": [["desktop", ["kwin_wayland", "plasmashell"]]],
                "usb_off": [["3-6", "Quanta USB webcam", "camera"]], "usb_on": [["2-1", "ASUS SSD", "system disk"]],
                "notes": [],
            }),
            since: vec![(1005, "froze bash  /home/me/x.sh".into()), (1006, "refused USB stick (1-2)".into())],
            scan: json!({
                "up": true, "listed": true, "files": 1500, "of": 1_234_567, "bytes": 1000, "left": 530, "seconds": 4000,
                "jobs": 8, "speed": 81_000_000, "boost": true, "why": "nobody is using the computer", "now": ["/home/me/Games/x.pak"],
                "programs": [{"name": "firefox", "state": "open"}, {"name": "kate", "state": "reading", "busy": true, "to_do": 1200, "bytes": 9_000_000, "left": 4_000_000},
                    {"name": "obex", "state": "reading", "bytes": 0, "left": 0},
                    {"name": "game", "state": "held", "problems": [["closed", 0, "low", "/home/me/Games/x.pak", "packed or encrypted", 43_800_000_000u64, ""]]},
                    {"name": "tool", "state": "held", "problems": [["bad", 34, "high", "/home/me/x", "trojan", 1, ""]]}],
                "found": [["bad", 34, "high", "/home/me/x\u{1b}[2J", "trojan", 1, ""], ["closed", 0, "low", "/home/me/Games/x.pak", "packed or encrypted", 43_800_000_000u64, ""]],
            }),
            attempts: 31,
            asks: Value::Null,
            slow: false,
            now: 1000 + 86_400 + 100,
        }
    }

    #[test]
    fn one_look_says_it_all() {
        let c = Paint::plain();
        let s = summary(&c, &now(), 80);
        assert!(s[0].starts_with(" PANIC   everything is held") && s[0].ends_with("1d 00:01:40 ") && s[0].chars().count() == 80, "{:?}", s[0]);
        let all = s.join("\n");
        for part in ["INTERNET    CUT ", "31 packets", "2 programs with 12 processes", "1 device off", "DESKTOP     WORKS", "END IT", "sudo SPINE HOLD"] {
            assert!(all.contains(part), "{part}\n{all}");
        }
        for part in ["0%", "1,500 of 1,234,567 files, about 1h 6m left", "OPEN        1         firefox", "55%       kate", "5 MB of 9 MB, 1200 files more", "ITS TURN    COMES     obex", "BOOST       ON        8 at a time, 81 MB a second: nobody is using the computer", "SPINE PANIC OPEN game", "SPINE SHOW 34", "FOUND", "~/Games/x.pak"] {
            assert!(all.contains(part), "{part}\n{all}");
        }
        let mut done = now();
        done.scan["done"] = json!(true);
        assert!(summary(&c, &done, 80).join("\n").contains("DONE      all 1,234,567 files"));
        assert!(!all.contains("WAS ENDED"));
        let mut n = now();
        n.on["waits"] = json!("WARP connecting");
        let all = summary(&c, &n, 80).join("\n");
        assert!(all.contains("WAITS") && all.contains("for WARP: WARP connecting"));
        n.on["net"] = json!(false);
        n.on["ended"] = json!(2);
        let all = summary(&c, &n, 80).join("\n");
        assert!(all.contains("NOT CUT") && all.contains("2 times and came back"));
        // Nothing known at all: it must not fail.
        assert!(!summary(&c, &Now::default(), 80).is_empty());
    }

    #[test]
    fn the_details_name_everything_and_nothing_takes_over_the_terminal() {
        let c = Paint::plain();
        let all = details(&c, &now(), 80, false).join("\n");
        for part in ["+0.02 s  cut the internet", "firefox           tcp 34.1.1.1:443", "nobody", "10   THORNS", "OFF      3-6", "system disk", "froze bash  /home/me/x.sh", "#34   HIGH      ~/x?[2J", "43.8 GB  ~/Games/x.pak  packed"] {
            assert!(all.contains(part), "{part}\n{all}");
        }
        assert!(!all.contains('\u{1b}') && all.contains("x?[2J"));
        assert!(all.lines().all(|l| l.chars().count() <= 84), "{all}");
        let test = details(&c, &now(), 80, true).join("\n");
        assert!(test.contains("WOULD BE FROZEN") && test.contains("WOULD GO ON"));
        let over = left(&c, &now(), 80).join("\n");
        assert!(over.contains("1 new") && over.contains("1 USB device refused") && over.contains("Quanta"));
    }

    fn asked() -> Now {
        let mut n = now();
        let of = |name: &str, state: &str| json!({"name": name, "state": state, "bytes": 3_200_000_000u64, "left": 0, "to_do": 0, "problems": []});
        n.scan["programs"] = json!([of("akonadi", "open"), of("firefox", "held"), of("game", "held"), of("kept", "held"), n.scan["programs"][1], n.scan["programs"][2], of("test-bad", "held")]);
        n.scan["folders"] = json!([{"path": "/home/me/GAMES/RDR2", "busy": true, "bytes": 203_000_000_000u64, "left": 100_000_000_000u64, "files": 1204}, {"path": "/var/lib/x", "busy": false, "bytes": 5000, "left": 5000, "files": 3}]);
        let ask = |key: &str, state: &str, virus: bool, name: &str, files: Value| json!({"key": key, "state": state, "here": true, "virus": virus, "programs": [name], "why": if virus { "trojan (X)" } else { "cannot be read (packed or encrypted)" },
            "files": files, "trust": true, "lock": true, "note": "firefox has it open, not moved", "left": 581});
        n.asks = json!({"asks": [
            ask("k1", "ask", false, "firefox", json!([["/home/me/s/AAEAQBI", 390_000_000, 0, "www.example.com", "15 Dec"], ["/home/me/Games/x\u{1b}[2J.pak", 592_000_000, 0, "", "1 Dec"]])),
            ask("k2", "ask", true, "test-bad", json!([["/home/me/bad", 3000, 44, "", "25 Dec"]])),
            ask("k3", "stuck", false, "game", json!([])), ask("k4", "keep", false, "kept", json!([]))],
            "ids": [45, 46], "log": []});
        n
    }

    #[test]
    fn the_page_shows_values_and_the_question() {
        let c = Paint::plain();
        let start = Instant::now();
        let v = View::new(true, start);
        let all = page(&c, &asked(), &v, false, 90, 50).join("\n");
        for part in [
            " PANIC", "1d 00:01:40", "INTERNET  : CUT", "SCAN  : 0%  [-----", "FILES : 1,500 / 1,234,567", "BLUETOOTH : CLOSED", "SPEED : 81 MB/s", "BOOST     : ON", "LEFT  : 1h 6m",
            "PROGRAM / FOLDER", "FILES LEFT", "PROGRAMS  : 1 OPEN   1 READING   1 NEXT   4 SHUT", "~/GAMES/RDR2", "QUESTION   100%    3.2 GB", "VIRUS      100%", "READING     55%      9 MB       1,200", "NEXT         0%", "SHUT        firefox has it open", "SHUT        your answer",
            "FILE : ~/Games/x.pak", "QUESTION  1 / 2", "  PROGRAM : firefox", "  REASON  : cannot be read (packed", "  FILES   :   390 MB  www.example.com   15 Dec", "              592 MB  ~/Games/x?[2J.pak   1 Dec",
            "[Y] trust and open    [Q] quarantine    [N] keep shut    [TAB] next", "NO ANSWER : QUARANTINE IN 09:41", "[B] boost off    [D] details    [R] ask again    [H] end PANIC    [X] close", "LOCKED UP : #45 #46   BACK : sudo SPINE RESTORE 46", "FOUND     : #34",
        ] {
            assert!(all.contains(part), "{part}\n{all}");
        }
        assert!(!all.contains('\u{1b}') && all.lines().all(|l| l.chars().count() <= 90), "{all}");
        // What needs somebody stands first, what is open last.
        let at = |t: &str| all.find(t).unwrap();
        assert!(at("test-bad") < at("firefox ") && at("firefox ") < at("kate") && at("kate") < at("obex") && at("obex") < at("game ") && at("game ") < at("~/GAMES/RDR2") && at("~/GAMES/RDR2") < at("/var/lib/x"));
        // Open is done: it needs no line.
        assert!(!all.contains("akonadi"));
        for height in [10, 24, 30, 50] {
            let p = page(&c, &asked(), &v, true, 60, height);
            assert!(p.len() <= height.max(20) && p.join("\n").contains("[Q] quarantine"), "{height}: {}\n{}", p.len(), p.join("\n"));
        }
        let small = page(&c, &asked(), &v, true, 80, 31);
        assert!(small.len() <= 31 && small.join("\n").contains(" more\n"), "{}", small.join("\n"));
        // One that has no clock waits until the others are answered.
        let mut other = asked();
        other.asks["asks"][0]["lock"] = json!(false);
        assert!(page(&c, &other, &v, false, 90, 50).join("\n").contains("PROGRAM : test-bad"));
        // Without a question, and with nothing known at all.
        let calm = page(&c, &now(), &v, false, 80, 40).join("\n");
        assert!(!calm.contains("QUESTION") && !calm.contains("[R]") && calm.contains("[H] end PANIC"), "{calm}");
        assert!(page(&c, &Now::default(), &v, false, 80, 40).join("\n").contains("WAITS"));
        assert!(everything(&c, &now(), 80).join("\n").contains("USB DEVICES"));
        assert_eq!((thousands(7), thousands(1234), bytes(5), bytes(2_500_000), bytes(43_800_000_000)), ("7".into(), "1,234".into(), "1 KB".into(), "2 MB".into(), "43.8 GB".into()));
        assert!(place("/home/me/abcdefghij", 8) == "...fghij" && place("/x", 8) == "/x");
    }

    #[test]
    fn nobody_answers_by_accident() {
        let n = asked();
        let t = Instant::now();
        let s = |x: u64| t + Duration::from_millis(x * 100);
        let mut v = View::new(true, t);
        assert!(v.look(&n, t) && !v.look(&n, s(1)));
        // Somebody writes a letter while the window comes to the front.
        for (i, k) in b"why quit\r".iter().enumerate() {
            assert_eq!(v.press(&[*k], &n, s(15 + i as u64)), Do::Nothing);
        }
        assert_eq!(v.press(b"\r", &n, s(24)), Do::Nothing);
        assert!(v.armed.is_none());
        // Then silence: now it listens, and Enter has to follow.
        let key = |v: &mut View, k: &[u8], at: u64| v.press(k, &n, s(at));
        assert_eq!(key(&mut v, b"q", 40), Do::Nothing);
        assert_eq!(key(&mut v, b"u", 41), Do::Nothing);
        assert_eq!(key(&mut v, b"\r", 42), Do::Nothing);
        assert_eq!(key(&mut v, b"y\r", 43), Do::Nothing);
        assert_eq!(key(&mut v, b"Q", 44), Do::Nothing);
        assert_eq!(key(&mut v, b"\r", 45), Do::Act(Act::Answer("k1".into(), "quarantine".into())));
        // Too late: it is not armed any more.
        key(&mut v, b"y", 50);
        v.look(&n, s(300));
        assert_eq!(key(&mut v, b"\r", 301), Do::Nothing);
        // A look at the next one, and back.
        assert_eq!((key(&mut v, b"\t", 302), v.question.as_str()), (Do::Nothing, "k2"));
        assert!(!v.look(&n, s(303)) && page(&Paint::plain(), &n, &v, false, 90, 50).join("\n").contains("VIRUS  2 / 2"));
        assert_eq!((key(&mut v, b"\t", 304), v.question.as_str()), (Do::Nothing, "k1"));
        // The next question: deaf again. A virus cannot be opened with Y.
        let mut second = asked();
        second.asks["asks"][0]["state"] = json!("wait");
        assert!(!v.look(&second, s(310)) && v.question == "k2");
        assert_eq!(v.press(b"n", &second, s(311)), Do::Nothing);
        assert!(v.armed.is_none());
        v.press(b"y", &second, s(400));
        assert!(v.armed.is_none());
        v.press(b"a", &second, s(401));
        assert_eq!(v.press(b"\n", &second, s(402)), Do::Act(Act::Answer("k2".into(), "trust".into())));
        // The other keys.
        let calm = now();
        v.look(&calm, s(500));
        assert_eq!(v.press(b"b", &calm, s(501)), Do::Act(Act::Boost(false)));
        assert_eq!(v.press(b"h", &calm, s(502)), Do::Nothing);
        assert_eq!(v.press(b"\r", &calm, s(503)), Do::End(End::Hold));
        assert_eq!((v.press(b"q", &calm, s(504)), v.press(&[3], &calm, s(504))), (Do::End(End::Closed), Do::End(End::Closed)));
        v.press(b"d", &calm, s(505));
        v.press(b"\x1b[B", &calm, s(506));
        assert!(v.details && v.scroll == 1);
        assert!(v.look(&n, s(507)) && !v.details, "a question is not hidden behind the details");
        // One more arrives while the first one is read: that one stays, but nobody
        // answers it with what was typed somewhere else.
        let mut more = asked();
        more.asks["asks"][2]["state"] = json!("ask");
        v.press(b"q", &n, s(600));
        assert!(v.armed.is_some() && v.look(&more, s(601)) && v.question == "k1" && v.armed.is_none());
        v.press(b"q", &more, s(602));
        assert!(v.armed.is_none());
        // Without sudo it can only be looked at.
        let mut v = View::new(false, t);
        assert_eq!((v.press(b"b", &calm, s(1)), v.press(b"d", &calm, s(1)), v.press(b"x", &calm, s(1))), (Do::End(End::Root), Do::Nothing, Do::End(End::Closed)));
    }

    #[test]
    fn wraps_and_counts() {
        let items: Vec<String> = (0..6).map(|i| format!("program{i}")).collect();
        let w = wrap(&items, 4, 30);
        assert_eq!(w[0], "program0, program1,");
        assert!(w[1].starts_with("    program2") && w.iter().all(|l| l.chars().count() <= 30), "{w:?}");
        assert_eq!(wrap(&[], 4, 30), [""]);
        assert_eq!((clock(59), clock(3661), clock(90_000)), ("00:00:59".into(), "01:01:01".into(), "1d 01:00:00".into()));
        assert_eq!((cut("abcdef", 5), cut("abc", 5)), ("ab...".into(), "abc".into()));
        assert_eq!(fold("bash  /home/me/x.sh  (started by sh)", 25), ["bash  /home/me/x.sh", "(started by sh)"]);
        let hash = "b6a2pp0b3g2f0zp8l038l7y8q55ns05j";
        assert_eq!(short_store(&format!("froze sh  /nix/store/{hash}-sh-1/bin/sh  (x)")), "froze sh  sh-1/bin/sh  (x)");
        assert_eq!(short_store("a /nix/store/x b"), "a /nix/store/x b");
        assert_eq!((fold("abcdefgh", 3), fold("", 3)), (vec!["abc".into(), "def".into(), "gh".into()], vec![String::new()]));
        let f = crate::paths::Paths::temp("since").panic;
        std::fs::write(&f, "5\tfroze x\nbroken\nx\ty\n6\tz\tq\n").unwrap();
        assert_eq!(read_since(&f), [(5, "froze x".to_string()), (6, "z\tq".to_string())]);
        assert!(read_since(Path::new("/no/such")).is_empty());
    }
}
