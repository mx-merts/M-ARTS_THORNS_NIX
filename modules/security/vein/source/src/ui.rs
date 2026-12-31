//! The screen: START, the running scan, FINISHED and LOG.
//!
//! START needs root (the scan reads every file), so `VEIN` calls sudo first. LOG runs as
//! the user, and asks for the password only when a decision is made there.

use crate::data::{self, count, num, size, text, Settings, DISK, HEAT, MEMORY, TARGETS};
use crate::paint::{cut, pad, path, Paint, Role};
use serde_json::{json, Value};
use spine_core::util::{local_time, now, printable, span};
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: i32) {
    STOP.store(true, Relaxed);
}

pub fn is_root() -> bool {
    // SAFETY: never fails.
    unsafe { libc::geteuid() == 0 }
}

/// The terminal without echo, key by key; as it was again when dropped.
struct Raw(libc::termios);

impl Raw {
    fn on() -> Option<Raw> {
        // SAFETY: the structs are ours, 0 is stdin.
        unsafe {
            let mut old: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut old) != 0 {
                return None;
            }
            let mut t = old;
            t.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
            t.c_iflag &= !(libc::IXON | libc::ICRNL);
            (t.c_cc[libc::VMIN], t.c_cc[libc::VTIME]) = (0, 0);
            libc::tcsetattr(0, libc::TCSANOW, &t);
            print!("\x1b[?1049h\x1b[?25l\x1b[2J\x1b]0;VEIN\x07");
            let _ = std::io::stdout().flush();
            Some(Raw(old))
        }
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        print!("\x1b[?25h\x1b[?1049l");
        let _ = std::io::stdout().flush();
        // SAFETY: gives back what tcgetattr gave.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.0) };
    }
}

/// (columns, rows)
fn window() -> (usize, usize) {
    // SAFETY: the struct is ours.
    let s = unsafe {
        let mut s: libc::winsize = std::mem::zeroed();
        libc::ioctl(1, libc::TIOCGWINSZ, &mut s);
        s
    };
    if s.ws_col == 0 { (100, 40) } else { (s.ws_col as usize, s.ws_row as usize) }
}

#[derive(PartialEq, Clone, Debug)]
enum Key {
    Up,
    Down,
    Left,
    Right,
    Enter,
    Esc,
    Tab,
    Back,
    Quit,
    /// One letter, or a whole path that was pasted.
    Text(String),
}

fn read_key(ms: i32) -> Option<Key> {
    let mut f = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
    let mut buf = [0u8; 4096];
    // SAFETY: one descriptor, one struct; the buffer is ours.
    let n = unsafe {
        if libc::poll(&mut f, 1, ms) <= 0 {
            return None;
        }
        libc::read(0, buf.as_mut_ptr().cast(), buf.len())
    };
    if n <= 0 {
        return Some(Key::Quit); // the window is gone
    }
    Some(match &*String::from_utf8_lossy(&buf[..n as usize]) {
        "\x1b[A" | "\x1bOA" => Key::Up,
        "\x1b[B" | "\x1bOB" => Key::Down,
        "\x1b[C" | "\x1bOC" => Key::Right,
        "\x1b[D" | "\x1bOD" => Key::Left,
        "\r" | "\n" => Key::Enter,
        "\x7f" | "\x08" => Key::Back,
        "\x03" | "\x04" => Key::Quit,
        "\x1b" => Key::Esc,
        "\t" => Key::Tab,
        t if t.starts_with('\x1b') => return None,
        t => Key::Text(t.chars().filter(|c| !c.is_control()).collect()),
    })
}

/// What was typed or dropped into the window: '/a b/c', ~/x, file:///y
fn typed_path(t: &str) -> Result<PathBuf, String> {
    let t = t.trim().trim_matches(['\'', '"']);
    let t = t.strip_prefix("file://").unwrap_or(t);
    let home = std::env::var("SUDO_USER").map(|u| format!("/home/{u}")).or_else(|_| std::env::var("HOME")).unwrap_or_default();
    let p = match t.strip_prefix('~') {
        Some(rest) => PathBuf::from(format!("{home}{rest}")),
        None => PathBuf::from(t),
    };
    if !p.is_absolute() {
        return Err(format!("NOT A WHOLE PATH: {}", printable(t)));
    }
    p.canonicalize().map_err(|_| format!("NOT THERE: {}", printable(t)))
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum Page {
    Start,
    Scan,
    Log,
}

struct Screen {
    p: Paint,
    page: Page,
    set: Settings,
    /// Row on START: targets, then the exclude list, then the hardware.
    row: usize,
    target: usize,
    /// A path is being typed: for the list (true) or for SPOT.
    typing: Option<bool>,
    line: String,
    said: String,
    /// LOG: which scan, which finding, the list of unread files, and "delete, really?"
    log: usize,
    at: usize,
    unread: bool,
    sure: bool,
    leave: bool,
}

/// Writes the wishes of the user for the running scan.
fn control(k: &str, v: bool) {
    let mut c = data::load(&data::run("control.json"));
    if !c.is_object() {
        c = json!({});
    }
    c[k] = json!(v);
    let _ = data::save(&data::run("control.json"), &c);
}

pub fn state() -> Value {
    data::load(&data::run("state.json"))
}

/// Is a scan running? Its state is written more than twice a second.
pub fn running(s: &Value) -> bool {
    !s.is_null() && !matches!(text(s, "phase").as_str(), "FINISHED" | "STOPPED") && now().saturating_sub(num(s, "at")) < 15
}

pub fn start(target: &str, spot: &Path) -> Result<(), String> {
    if running(&state()) {
        return Err("A SCAN IS RUNNING ALREADY".into());
    }
    let say = |e: std::io::Error| e.to_string();
    data::save(&data::run("control.json"), &json!({})).map_err(say)?;
    data::save(&data::run("job.json"), &json!({"target": target, "path": spot})).map_err(say)?;
    data::save(&data::run("state.json"), &json!({"at": now(), "from": now(), "target": target, "path": spot, "phase": "STARTING"})).map_err(say)?;
    let out = Command::new("systemctl").args(["start", "--no-block", "vein-scan.service"]).output().map_err(say)?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
}

impl Screen {
    /// The three parts of START as rows: targets, exclude list, hardware.
    fn parts(&self) -> [std::ops::Range<usize>; 3] {
        let (a, b) = (TARGETS.len(), TARGETS.len() + self.set.exclude.len());
        [0..a, a..b, b..b + 4]
    }

    /// TAB: the next part that has something in it. The chosen target stays.
    fn next_part(&mut self) {
        let all = self.parts();
        let at = all.iter().position(|p| p.contains(&self.row)).unwrap_or(0);
        let next = (1..=3).map(|i| (at + i) % 3).find(|i| !all[*i].is_empty()).unwrap_or(0);
        self.row = if next == 0 { self.target } else { all[next].start };
    }

    /// Up and down stay within the part.
    fn step(&mut self, down: bool) {
        let part = self.parts().into_iter().find(|p| p.contains(&self.row)).unwrap_or(0..1);
        self.row = if down { (self.row + 1).min(part.end - 1) } else { self.row.saturating_sub(1).max(part.start) };
    }

    /// Row -> which of the exclude list, which of the hardware.
    fn place(&self) -> (Option<usize>, Option<usize>) {
        let r = self.row.checked_sub(TARGETS.len());
        let n = self.set.exclude.len();
        (r.filter(|r| *r < n), r.and_then(|r| r.checked_sub(n)))
    }

    fn keys(&self, list: &[(&str, &str)]) -> String {
        let all: Vec<String> = list.iter().enumerate().map(|(i, (k, what))| if i == 0 { self.p.c(Role::Alarm, &format!(" [{k}] {what} ")) } else { format!("[{k}] {what}") }).collect();
        all.join("   ")
    }

    fn row(&self, name: &str, value: String) -> String {
        format!("{}{value}", self.p.c(Role::Dim, &pad(name, 12)))
    }

    fn start_page(&self, w: usize) -> Vec<String> {
        let p = &self.p;
        let mark = |on: bool| if on { p.c(Role::Title, "▸ ") } else { "  ".into() };
        let last = data::logs();
        let last: Vec<Value> = last.iter().map(|l| data::load(l)).collect();
        let mut out = vec![p.c(Role::Dim, &format!("  {}{}LAST TIME", pad("SCAN", 9), pad("", 42)))];
        for (i, (name, what)) in TARGETS.iter().enumerate() {
            let before = last.iter().find(|l| text(l, "target") == *name && text(l, "end") == "FINISHED");
            let before = before.map_or("NEVER".into(), |l| format!("{}, {}", &local_time(num(l, "to"))[..10], span(num(l, "took"))));
            let name = pad(name, 9);
            let name = if i == self.target { p.c(Role::Strong, &name) } else { name };
            out.push(format!("{}{name}{}{}", mark(self.row == i), pad(what, 42), p.c(Role::Dim, &before)));
        }
        let (ex, hw) = self.place();
        let s = &self.set;
        let mut left = vec![p.c(Role::Strong, &pad("EXCLUDE LIST", 48)), p.c(Role::Dim, &pad("skipped by every scan", 48))];
        for (i, f) in s.exclude.iter().enumerate() {
            left.push(format!("{}{}", mark(ex == Some(i)), path(&f.to_string_lossy(), 46)));
        }
        if s.exclude.is_empty() {
            left.push(p.c(Role::Dim, &pad("  empty", 48)));
        }
        let values = [
            ("THREADS", format!("{} of {}", s.threads, data::cpus())),
            ("MEMORY", format!("up to {} GB", MEMORY[s.memory])),
            ("DISK", DISK[s.disk].0.to_string()),
            ("HEAT", format!("up to {} °C", HEAT[s.heat])),
        ];
        let mut right = vec![p.c(Role::Strong, "HARDWARE"), p.c(Role::Dim, "what ACCELERATE may use")];
        for (i, (name, v)) in values.iter().enumerate() {
            let on = hw == Some(i);
            let v = if on { format!("{} {} {}", p.c(Role::Title, "◀"), p.c(Role::Strong, v), p.c(Role::Title, "▶")) } else { format!("  {v}") };
            right.push(format!("{}{}{v}", mark(on), p.c(Role::Dim, &pad(name, 10))));
        }
        out.push(String::new());
        if w >= 84 {
            for i in 0..left.len().max(right.len()) {
                let l = left.get(i).cloned().unwrap_or_else(|| " ".repeat(48));
                out.push(format!("{l}{}", right.get(i).map_or("", String::as_str)));
            }
        } else {
            out.append(&mut left);
            out.push(String::new());
            out.append(&mut right);
        }
        out.push(String::new());
        out.push(self.row("KNOWN FILES", if s.again { p.c(Role::Warn, "read again") } else { "skipped, if clean before and not changed since".into() }));
        if let Some(list) = self.typing {
            out.push(String::new());
            let what = if list { "EXCLUDE" } else { "SPOT" };
            out.push(format!("{} {}▏", p.c(Role::Title, &format!("{what} >")), p.c(Role::Strong, &printable(&self.line))));
            out.push(p.c(Role::Dim, "a whole path, or drop a file into this window"));
        }
        out
    }

    fn found(&self, all: &[Value], w: usize, most: usize) -> Vec<String> {
        let file = w.saturating_sub(10 + 28 + 12).max(20);
        let mut out = vec![self.p.c(Role::Dim, &format!("{}{}{}", pad("RISK", 10), pad("FILE", file), pad("WHAT", 28)))];
        for f in all.iter().take(most) {
            let st = text(f, "state");
            let st = if st == "LOCKED" { self.p.c(Role::Bad, &st) } else { self.p.c(Role::Dim, if st == "-" { "" } else { &st }) };
            out.push(format!("{}{}{}{st}", self.p.risk(&text(f, "risk"), 10), self.p.c(Role::Strong, &path(&text(f, "path"), file)), pad(&printable(&text(f, "what")), 28)));
        }
        if all.len() > most {
            out.push(self.p.c(Role::Dim, &format!("and {} more", all.len() - most)));
        }
        out
    }

    fn scan_page(&self, s: &Value, w: usize, rows: usize) -> Vec<String> {
        let p = &self.p;
        let fast = s["fast"].as_bool().unwrap_or(false);
        let part = num(s, "part") as usize;
        let phase = text(s, "phase");
        let bar = match phase.as_str() {
            "SCANNING" | "PAUSED" | "STOPPING" => format!("{:>3}%  [{}{}]{}", part / 10, "#".repeat(part / 50), "-".repeat(20 - (part / 50).min(20)), if phase == "SCANNING" { String::new() } else { format!("  {phase}") }),
            _ => phase.clone(),
        };
        let speed = if num(s, "speed") > 0 { format!("{}/s", size(num(s, "speed"))) } else { "-".into() };
        let left = if num(s, "left") > 0 { span(num(s, "left")) } else { "-".into() };
        let heat = s["heat"].as_u64().map_or("-".into(), |h| format!("{h} °C{}", if fast { format!(", slows down at {}", num(s, "hot")) } else { String::new() }));
        let on = if fast { p.c(Role::Good, "ON") } else { p.c(Role::Dim, "OFF") };
        let two = |a: (&str, String), b: (&str, String)| {
            let l = pad(&a.1, 38);
            let l = if a.0 == "SCAN" { p.c(Role::Warn, &l) } else { l };
            format!("{}{l}{}", p.c(Role::Dim, &pad(a.0, 9)), self.row(b.0, b.1))
        };
        let mut out = vec![
            two(("SCAN", bar), ("ACCELERATE", on)),
            two(("FILES", format!("{} of {}", count(num(s, "files")), count(num(s, "all")))), ("THREADS", format!("{} of {}", num(s, "threads"), data::cpus()))),
            two(("SPEED", speed), ("HEAT", heat)),
            two(("LEFT", left), ("KNOWN", format!("{} skipped", count(num(s, "known"))))),
            two(("READ", size(num(s, "read"))), ("UNREADABLE", count(num(s, "unread")))),
            String::new(),
        ];
        let list = |k: &str| s[k].as_array().cloned().unwrap_or_default();
        let (now, next, found) = (list("now"), list("next"), list("found"));
        // What was found is more important than what comes next.
        let below = (found.len() + 2).min(9);
        let space = rows.saturating_sub(out.len() + below + 1).clamp(3, 13);
        let l = if w >= 90 { w * 3 / 5 } else { w };
        out.push(p.c(Role::Dim, &format!("{}{}{}{}", pad("NOW", l - 16), pad("SIZE", 10), pad("TIME", 6), if l < w { "NEXT" } else { "" })));
        for i in 0..space - 1 {
            let a = now.get(i).map_or(" ".repeat(l), |n| {
                format!("{}{}{}", p.c(Role::Strong, &path(n[0].as_str().unwrap_or(""), l - 16)), pad(&size(n[1].as_u64().unwrap_or(0)), 10), p.c(Role::Dim, &pad(&format!("{}s", n[2].as_u64().unwrap_or(0)), 6)))
            });
            let b = next.get(i).and_then(Value::as_str).filter(|_| l < w).map_or(String::new(), |n| p.c(Role::Dim, &path(n, w - l)));
            out.push(a + &b);
        }
        out.push(String::new());
        if found.is_empty() {
            out.push(p.c(Role::Good, "NOTHING FOUND SO FAR"));
        } else {
            out.append(&mut self.found(&found, w, below - 2));
        }
        out
    }

    fn done_page(&self, s: &Value, w: usize, rows: usize) -> Vec<String> {
        let p = &self.p;
        let found = s["found"].as_array().cloned().unwrap_or_default();
        let mut out = vec![
            self.row("TOOK", span(num(s, "took"))),
            self.row("FILES", format!("{} read, {} known and skipped", count(num(s, "files")), count(num(s, "known")))),
            self.row("SPEED", format!("{}, {}/s", size(num(s, "read")), size(num(s, "speed")))),
            self.row("UNREADABLE", format!("{}, neither clean nor infected", count(num(s, "unread")))),
            self.row("EXCLUDED", match num(s, "excluded") {
                0 => "nothing".into(),
                1 => "1 path".into(),
                n => format!("{n} paths"),
            }),
            String::new(),
        ];
        if found.is_empty() {
            out.push(p.c(Role::Good, "NOTHING FOUND"));
            return out;
        }
        for risk in ["critical", "high", "medium", "low"] {
            let n = found.iter().filter(|f| text(f, "risk") == risk).count();
            if n > 0 {
                out.push(format!("{}{}", p.c(Role::Strong, &pad(&n.to_string(), 5)), p.risk(risk, 0)));
            }
        }
        out.push(String::new());
        let room = rows.saturating_sub(out.len() + 2).max(1);
        out.append(&mut self.found(&found, w, room));
        out
    }

    fn log_page(&self, v: &Value, w: usize, rows: usize) -> Vec<String> {
        let p = &self.p;
        if v.is_null() {
            return vec![p.c(Role::Dim, "NO SCAN YET")];
        }
        let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
        let (found, unread) = (list("found"), list("unread"));
        let spot = text(v, "path");
        let mut out = vec![
            format!("{}  {}{}  {} files, {}", p.c(Role::Strong, &local_time(num(v, "to"))), text(v, "target"), if spot.is_empty() { String::new() } else { format!(" {}", printable(&spot)) }, count(num(v, "files")), text(v, "end")),
            String::new(),
        ];
        if self.unread {
            out.push(p.c(Role::Warn, &format!("{} UNREADABLE, neither clean nor infected", unread.len())));
            let room = rows.saturating_sub(4).max(1);
            for u in unread.iter().skip(self.at.min(unread.len().saturating_sub(room))).take(room) {
                out.push(format!("{}{}", path(&text(u, "path"), w.saturating_sub(34)), p.c(Role::Dim, &pad(&printable(&text(u, "why")), 34))));
            }
            return out;
        }
        if found.is_empty() {
            out.push(p.c(Role::Good, "NOTHING FOUND"));
            return out;
        }
        let room = rows.saturating_sub(12).max(3);
        let from = self.at.saturating_sub(room - 1);
        let mut table = self.found(&found[from..], w.saturating_sub(2), room);
        for (i, l) in table.iter_mut().enumerate() {
            *l = format!("{}{l}", if i > 0 && from + i - 1 == self.at { p.c(Role::Title, "▸ ") } else { "  ".into() });
        }
        out.append(&mut table);
        out.push(String::new());
        let f = &found[self.at.min(found.len() - 1)];
        out.push(self.row("FILE", printable(&text(f, "path"))));
        for s in f["says"].as_array().into_iter().flatten().take(4) {
            out.push(self.row(&s[0].as_str().unwrap_or("").to_uppercase(), printable(s[1].as_str().unwrap_or(""))));
        }
        out.push(self.row("SIZE", size(num(f, "size"))));
        out
    }

    fn draw(&self, s: &Value, log: &Value) -> bool {
        let p = &self.p;
        let (cols, rows) = window();
        let w = cols.saturating_sub(4).clamp(40, 130);
        let room = rows.saturating_sub(6).max(4);
        let live = running(s);
        let (title, body, keys) = match self.page {
            Page::Start => {
                let keys = match self.typing {
                    Some(_) => self.keys(&[("ENTER", "take it"), ("ESC", "back")]),
                    None => self.keys(&[("ENTER", &format!("start {}", TARGETS[self.target].0)), ("TAB", "next part"), ("A", "add"), ("D", "remove"), ("R", "known files"), ("L", "log"), ("X", "close")]),
                };
                (String::new(), self.start_page(w), keys)
            }
            Page::Scan if live => {
                let fast = s["fast"].as_bool().unwrap_or(false);
                let pause = if text(s, "phase") == "PAUSED" { "go on" } else { "pause" };
                (text(s, "target"), self.scan_page(s, w, room), self.keys(&[("B", if fast { "accelerate off" } else { "accelerate on" }), ("SPACE", pause), ("S", "stop"), ("X", "close, scan goes on")]))
            }
            // Without an end the service was killed; its journal says why.
            Page::Scan => (format!("{} {}", text(s, "target"), if s["took"].is_null() { "BROKEN OFF, SEE journalctl -u vein-scan".into() } else { text(s, "phase") }), self.done_page(s, w, room), self.keys(&[("L", "open log"), ("N", "new scan"), ("X", "close")])),
            Page::Log if self.sure => ("LOG".into(), self.log_page(log, w, room), self.keys(&[("Y", "delete for ever"), ("N", "no")])),
            Page::Log => {
                let mut list = vec![("U", if self.unread { "found" } else { "unreadable" }), ("◀ ▶", "scans"), ("N", "new scan"), ("X", "close")];
                // Nothing to decide about what is gone.
                if let Some(f) = log["found"].get(self.at).filter(|f| !self.unread && text(f, "state") != "DELETED") {
                    list.splice(0..0, [("K", if text(f, "state") == "LOCKED" { "unlock" } else { "lock" }), ("D", "delete"), ("E", "exclude")]);
                }
                ("LOG".into(), self.log_page(log, w, room), self.keys(&list))
            }
        };
        let name = format!("{} {}{}", p.c(Role::Title, "VEIN"), p.c(Role::Strong, env!("CARGO_PKG_VERSION")), if title.is_empty() { String::new() } else { format!(" {} {}", p.c(Role::Dim, "──"), p.c(Role::Strong, &title)) });
        let clock = local_time(now());
        let used = 11 + if title.is_empty() { 0 } else { title.chars().count() + 4 };
        let mut lines = vec![format!("{name}{}{}", " ".repeat(w.saturating_sub(used + clock.len() - 1)), p.c(Role::Dim, &clock)), String::new()];
        lines.extend(body.into_iter().take(room));
        lines.resize(rows.saturating_sub(3).max(3), String::new());
        lines.push(p.c(Role::Bad, &self.said));
        lines.push(keys);
        let text: String = lines.iter().take(rows.saturating_sub(1)).map(|l| format!("  {}\x1b[0m\x1b[K\r\n", cut(l, cols.saturating_sub(3)))).collect();
        let mut o = std::io::stdout();
        o.write_all(format!("\x1b[H{text}\x1b[J").as_bytes()).and_then(|()| o.flush()).is_ok()
    }

    fn save(&mut self) {
        if let Err(e) = self.set.save() {
            self.said = format!("NOT SAVED: {e}");
        }
    }

    fn go(&mut self, spot: &Path) {
        match start(TARGETS[self.target].0, spot) {
            Ok(()) => self.page = Page::Scan,
            Err(e) => self.said = e,
        }
    }

    fn take_line(&mut self) {
        let list = self.typing == Some(true);
        match typed_path(&std::mem::take(&mut self.line)) {
            Err(e) => self.said = e,
            Ok(p) if list => {
                self.typing = None;
                if !self.set.exclude.contains(&p) {
                    self.set.exclude.push(p);
                    self.save();
                }
            }
            Ok(p) => {
                self.typing = None;
                self.go(&p);
            }
        }
    }

    fn change(&mut self, i: usize, up: bool) {
        let step = |v: usize, low: usize, high: usize| if up { (v + 1).min(high) } else { v.saturating_sub(1).max(low) };
        let s = &mut self.set;
        match i {
            0 => s.threads = step(s.threads, 1, data::cpus()),
            1 => s.memory = step(s.memory, 0, MEMORY.len() - 1),
            2 => s.disk = step(s.disk, 0, DISK.len() - 1),
            _ => s.heat = step(s.heat, 0, HEAT.len() - 1),
        }
        self.save();
    }

    fn on_start(&mut self, k: Key) {
        if self.typing.is_some() {
            match k {
                Key::Enter => self.take_line(),
                Key::Esc => self.typing = None,
                Key::Back => drop(self.line.pop()),
                Key::Text(t) => self.line += &t,
                _ => {}
            }
            return;
        }
        match k {
            Key::Up | Key::Down => self.step(k == Key::Down),
            Key::Tab => self.next_part(),
            Key::Left | Key::Right => {
                if let (_, Some(i)) = self.place() {
                    self.change(i, k == Key::Right);
                }
            }
            Key::Enter if TARGETS[self.target].0 == "SPOT" => (self.typing, self.line) = (Some(false), String::new()),
            Key::Enter => self.go(Path::new("")),
            Key::Text(t) => match t.to_lowercase().as_str() {
                "a" => (self.typing, self.line) = (Some(true), String::new()),
                "d" => match self.place().0 {
                    Some(i) => {
                        self.set.exclude.remove(i);
                        self.save();
                        // The line below moves up; after the last one, back to the targets.
                        self.row = if self.set.exclude.is_empty() { self.target } else { TARGETS.len() + i.min(self.set.exclude.len() - 1) };
                    }
                    None => self.said = "CHOOSE A LINE OF THE EXCLUDE LIST FIRST (TAB)".into(),
                },
                "r" => {
                    self.set.again = !self.set.again;
                    self.save();
                }
                "l" => self.open_log(),
                "x" | "q" => self.leave = true,
                _ => {}
            },
            _ => {}
        }
        if self.row < TARGETS.len() {
            self.target = self.row;
        }
    }

    fn open_log(&mut self) {
        (self.page, self.log, self.at, self.unread, self.sure) = (Page::Log, 0, 0, false, false);
    }

    fn on_scan(&mut self, k: Key, s: &Value) {
        let Key::Text(t) = k else {
            self.leave |= k == Key::Esc;
            return;
        };
        match (t.to_lowercase().as_str(), running(s)) {
            ("b", true) => control("fast", !s["fast"].as_bool().unwrap_or(false)),
            (" ", true) => control("pause", text(s, "phase") != "PAUSED"),
            ("s", true) => control("stop", true),
            ("l", false) => self.open_log(),
            ("n", false) => (self.page, self.set) = (Page::Start, Settings::load()),
            ("x" | "q", _) => self.leave = true,
            _ => {}
        }
    }

    fn on_log(&mut self, k: Key, log: &Value, raw: &mut Option<Raw>) {
        let all = data::logs();
        let n = log[if self.unread { "unread" } else { "found" }].as_array().map_or(0, Vec::len);
        let sure = std::mem::take(&mut self.sure);
        let word = match k {
            Key::Up => return self.at = self.at.saturating_sub(1),
            Key::Down => return self.at = (self.at + 1).min(n.saturating_sub(1)),
            Key::Left => return (self.log, self.at) = ((self.log + 1).min(all.len().saturating_sub(1)), 0),
            Key::Right => return (self.log, self.at) = (self.log.saturating_sub(1), 0),
            Key::Esc => return self.leave = !sure,
            Key::Text(t) => t.to_lowercase(),
            _ => return,
        };
        let what = match word.as_str() {
            "y" if sure => "delete",
            "n" if sure => return,
            "d" if !self.unread && n > 0 => return self.sure = true,
            "k" if log["found"].get(self.at).is_some_and(|f| text(f, "state") == "LOCKED") => "unlock",
            "k" => "lock",
            "e" => "exclude",
            "u" => return (self.unread, self.at) = (!self.unread, 0),
            "n" if is_root() => return (self.page, self.set) = (Page::Start, Settings::load()),
            "n" => return self.said = "TYPE: VEIN".into(),
            "x" | "q" => return self.leave = true,
            _ => return,
        };
        let Some(file) = all.get(self.log).filter(|_| !self.unread && n > 0) else { return };
        if is_root() {
            self.said = data::decide(file, self.at, what).err().unwrap_or_default();
            return;
        }
        // On the normal screen: there sudo asks for the password.
        *raw = None;
        let out = Command::new("sudo").args(["--", "VEIN", "decide"]).arg(file).args([&self.at.to_string(), what]).status();
        *raw = Raw::on();
        if !out.is_ok_and(|s| s.success()) {
            self.said = "NOT DONE (sudo VEIN LOG SAYS WHY)".into();
        }
    }
}

/// The desktop looks here whether a screen is open already (tell.rs).
struct Open;

impl Drop for Open {
    fn drop(&mut self) {
        let _ = fs::remove_file(data::run("screen"));
    }
}

pub fn run(log: bool) -> i32 {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        eprintln!("VEIN needs a terminal");
        return 1;
    }
    // SAFETY: the handler only sets a flag. A closed window has to give the terminal back too.
    unsafe {
        for s in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
            libc::signal(s, stop as extern "C" fn(i32) as usize);
        }
    }
    let page = match () {
        _ if log => Page::Log,
        _ if running(&state()) => Page::Scan,
        _ => Page::Start,
    };
    let mut s = Screen {
        p: Paint::detect(), page, set: Settings::load(), row: 0, target: 0, typing: None, line: String::new(), said: String::new(),
        log: 0, at: 0, unread: false, sure: false, leave: false,
    };
    let _open = (!log && fs::write(data::run("screen"), std::process::id().to_string()).is_ok()).then_some(Open);
    let mut raw = Raw::on();
    while raw.is_some() && !s.leave && !STOP.load(Relaxed) {
        let st = state();
        let entry = if s.page == Page::Log { data::logs().get(s.log).map_or(Value::Null, |l| data::load(l)) } else { Value::Null };
        if !s.draw(&st, &entry) {
            break;
        }
        let Some(k) = read_key(400) else { continue };
        s.said.clear();
        if k == Key::Quit {
            break;
        }
        match s.page {
            Page::Start => s.on_start(k),
            Page::Scan => s.on_scan(k, &st),
            Page::Log => s.on_log(k, &entry, &mut raw),
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_target_stays_while_the_hardware_is_set() {
        let set = Settings { exclude: vec!["/a".into(), "/b".into()], threads: 1, memory: 0, disk: 0, heat: 0, again: false };
        let mut s = Screen {
            p: Paint::detect(), page: Page::Start, set, row: 1, target: 1, typing: None, line: String::new(), said: String::new(), log: 0, at: 0, unread: false, sure: false, leave: false,
        };
        s.next_part();
        assert_eq!((s.row, s.place()), (5, (Some(0), None)));
        s.step(true);
        s.step(true);
        assert_eq!(s.row, 6);
        s.next_part();
        assert_eq!((s.row, s.place()), (7, (None, Some(0))));
        s.next_part();
        assert_eq!((s.row, s.target), (1, 1));
        s.set.exclude.clear();
        s.next_part();
        assert_eq!(s.place(), (None, Some(0)));
    }

    #[test]
    fn a_dropped_path_is_understood() {
        let dir = std::env::temp_dir().join("vein test");
        fs::create_dir_all(&dir).unwrap();
        for t in [format!("'{}' ", dir.display()), format!("file://{}", dir.display())] {
            assert_eq!(typed_path(&t).unwrap(), dir.canonicalize().unwrap());
        }
        assert!(typed_path("x").is_err() && typed_path("/not/there").is_err());
    }
}
