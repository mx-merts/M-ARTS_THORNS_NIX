//! What the user sees of PANIC. The terminal may be all that is left to look at,
//! so it has to answer two questions: what is going on (one look: `summary`), and
//! what happened to what, where and when (`details`).
//!
//! How far the reading is stands in the middle: what is open, what is still being
//! read, what stays shut and which command decides about it.
//!
//! Printed once, the details come first and the summary last: the end of the text
//! is what stays in view. `SPINE PANIC LIVE` turns it round and keeps it fresh.

use crate::cli::Paint;
use crate::event::u64_of;
use crate::util::{local_time, printable};
use serde_json::Value;
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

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
        row(c, "INTERNET", YELLOW, "LIMITED", "only for the open programs below")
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

/// Keeps the screen fresh until "q". Gives the terminal back as it was.
pub fn live(read: impl Fn() -> Option<Now>) -> io::Result<()> {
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
    let result = loop {
        let n = read();
        over |= n.is_none();
        if let Err(e) = draw(n.as_ref()) {
            break Err(e);
        }
        let mut key = [0u8; 16];
        match io::stdin().read(&mut key) {
            Ok(k) if key[..k].iter().any(|b| matches!(b, b'q' | b'Q' | 3)) => break Ok(()),
            Ok(_) if over => std::thread::sleep(Duration::from_millis(200)),
            Ok(_) => {}
            Err(e) => break Err(e),
        }
    };
    print!("\x1b[?25h\x1b[?1049l");
    let _ = io::stdout().flush();
    unsafe { libc::tcsetattr(0, libc::TCSANOW, &old) };
    result
}

fn draw(n: Option<&Now>) -> io::Result<()> {
    let (c, (width, height)) = (Paint::new(), size());
    let lines = match n {
        None => vec![bar(&c, "1;30;42", "PANIC IS OVER", "everything goes on where it stopped", "", width), String::new(), "  q  close this".into()],
        Some(n) => page(&c, n, width, height),
    };
    // Written over the old text, line by line: nothing flickers.
    let body: String = lines.iter().map(|l| format!("{l}\x1b[K\r\n")).collect();
    let mut out = io::stdout().lock();
    write!(out, "\x1b[H{}\x1b[J", body.trim_end_matches("\r\n"))?;
    out.flush()
}

/// The live page: the summary, what just happened, then as much as fits.
fn page(c: &Paint, n: &Now, width: usize, height: usize) -> Vec<String> {
    let mut lines = summary(c, n, width);
    lines.push(format!("  {}", c.with("90", "q leaves this view, PANIC goes on.   Everything: SPINE PANIC SHOW")));
    let room = height.saturating_sub(lines.len() + 1);
    let latest = Now { on: Value::Null, since: n.since.iter().rev().take(6).rev().cloned().collect(), ..Now::default() };
    let mut more = if n.since.is_empty() { Vec::new() } else {
        let mut l = details(c, &latest, width, false);
        l.drain(..l.iter().position(|t| t.contains("SINCE THEN")).unwrap_or(0));
        l.push(String::new());
        l
    };
    more.extend(details(c, &Now { on: n.on.clone(), scan: n.scan.clone(), ..Now::default() }, width, false));
    lines.push(String::new());
    let hidden = more.len().saturating_sub(room);
    lines.extend(more.into_iter().take(if hidden > 0 { room.saturating_sub(1) } else { room }));
    if hidden > 0 {
        lines.push(format!("    {}", c.with("90", &format!("... {} more lines", hidden + 1))));
    }
    lines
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

    #[test]
    fn the_page_fits_the_window() {
        let c = Paint::plain();
        for height in [10, 24, 50, 200] {
            let p = page(&c, &now(), 80, height);
            assert!(p.len() <= height.max(26), "{height}: {}", p.len());
            assert!(p.join("\n").contains("END IT"));
        }
        assert_eq!((thousands(7), thousands(1234), bytes(5), bytes(2_500_000), bytes(43_800_000_000)), ("7".into(), "1,234".into(), "1 KB".into(), "2 MB".into(), "43.8 GB".into()));
        assert!(place("/home/me/abcdefghij", 8) == "...fghij" && place("/x", 8) == "/x");
        assert!(page(&c, &now(), 80, 34).join("\n").contains("more lines"));
        assert!(page(&c, &now(), 80, 200).join("\n").contains("USB DEVICES"));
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
