//! SKIN LIVE: the same screen, once a second, with a line to type commands into.
//!
//! It runs as the user. A command that changes something is given to `sudo SKIN ...`, word
//! by word and through no shell, so the password is asked for when it is needed and no
//! window with the power of root stays open. Only the commands below are accepted.
//! While it is closed nothing runs.

use crate::facts::Facts;
use crate::launch::own_command;
use crate::model::{Layer, Mode};
use crate::paint::{cut, Paint, Role};
use crate::screen::{self, Extra};
use crate::sys;
use std::io::{IsTerminal, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Page {
    Main,
    Layer(Layer),
    Log,
    Held,
    Except,
    Help,
}

/// What a typed line means.
#[derive(Clone, PartialEq, Debug)]
enum Do {
    Go(Page),
    /// Words for SKIN, as root.
    Change(Vec<String>),
    /// The whole ROT: ask first.
    Ask,
    Exit,
    No(String),
}

fn understand(line: &str) -> Do {
    let words: Vec<&str> = line.split_whitespace().collect();
    // "skin ks" works like "ks".
    let words = match words.split_first() {
        Some((first, rest)) if first.eq_ignore_ascii_case("skin") => rest.to_vec(),
        _ => words,
    };
    let up: Vec<String> = words.iter().map(|w| w.to_ascii_uppercase()).collect();
    let own = |w: &[&str]| w.iter().map(|w| w.to_string()).collect::<Vec<_>>();
    match up.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["BACK"] => Do::Go(Page::Main),
        ["EXIT"] | ["QUIT"] | ["Q"] | ["X"] => Do::Exit,
        ["LOG"] => Do::Go(Page::Log),
        ["HELD"] => Do::Go(Page::Held),
        ["EXCEPT"] => Do::Go(Page::Except),
        ["HELP"] => Do::Go(Page::Help),
        ["ROT"] => Do::Ask,
        [one] if Layer::parse(one).is_some() => Do::Go(Page::Layer(Layer::parse(one).unwrap())),
        [mode, rest @ ..] if Mode::parse(mode).is_some() => match rest.iter().find(|r| Layer::parse(r).is_none()) {
            Some(bad) => Do::No(format!("NO LAYER {bad}")),
            None if Mode::parse(mode) == Some(Mode::Rot) && Layer::ALL.iter().all(|l| rest.iter().any(|r| Layer::parse(r) == Some(*l))) => Do::Ask,
            None => Do::Change(own(&words)),
        },
        ["EXCEPT", "ADD" | "DEL", _, ..] => Do::Change(own(&words)),
        ["TRUST"] | ["DISTRUST"] => Do::Change(own(&words)),
        ["RUN", ..] | ["LOGIN"] => Do::No(format!("IN A TERMINAL OF ITS OWN: sudo skin {}", words.join(" "))),
        _ => Do::No(format!("NO COMMAND {}", words.join(" "))),
    }
}

/// The terminal without echo and line by line; as it was again when dropped.
struct Raw {
    old: libc::termios,
}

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
            t.c_cc[libc::VMIN] = 0;
            t.c_cc[libc::VTIME] = 0;
            libc::tcsetattr(0, libc::TCSANOW, &t);
            print!("\x1b[?1049h\x1b[?25l\x1b[2J");
            let _ = std::io::stdout().flush();
            Some(Raw { old })
        }
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        print!("\x1b[?25h\x1b[?1049l");
        let _ = std::io::stdout().flush();
        // SAFETY: gives back what tcgetattr gave.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.old) };
    }
}

/// (columns, rows)
fn size() -> (usize, usize) {
    // SAFETY: the struct is ours.
    let s = unsafe {
        let mut s: libc::winsize = std::mem::zeroed();
        libc::ioctl(1, libc::TIOCGWINSZ, &mut s);
        s
    };
    if s.ws_col == 0 { (100, 40) } else { (s.ws_col as usize, s.ws_row as usize) }
}

/// Is there a key within `ms`?
fn key(ms: i32) -> bool {
    let mut f = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
    // SAFETY: one descriptor, one struct.
    unsafe { libc::poll(&mut f, 1, ms) > 0 }
}

extern "C" fn stop(_: i32) {
    STOP.store(true, Ordering::Relaxed);
}
static STOP: AtomicBool = AtomicBool::new(false);

fn bytes(iface: &str) -> Option<(u64, u64)> {
    let one = |n: &str| sys::read(&sys::p(&format!("/sys/class/net/{iface}/statistics/{n}")))?.parse().ok();
    if iface.is_empty() { None } else { Some((one("rx_bytes")?, one("tx_bytes")?)) }
}

#[derive(Default)]
struct Speed {
    last: Option<(Instant, String, (u64, u64))>,
    now: Option<(u64, u64)>,
}

impl Speed {
    fn look(&mut self, f: &Facts) {
        let t = Instant::now();
        if self.last.as_ref().is_some_and(|(at, i, _)| *i == f.iface && t.duration_since(*at) < Duration::from_millis(900)) {
            return;
        }
        let new = bytes(&f.iface);
        self.now = match (&self.last, new) {
            (Some((at, i, old)), Some(new)) if *i == f.iface => {
                let ms = t.duration_since(*at).as_millis().max(1) as u64;
                Some((new.0.saturating_sub(old.0) * 1000 / ms, new.1.saturating_sub(old.1) * 1000 / ms))
            }
            _ => None,
        };
        self.last = new.map(|n| (t, f.iface.clone(), n));
    }
}

#[derive(Default)]
struct Line {
    text: String,
    old: Vec<String>,
    at: usize,
}

impl Line {
    fn step(&mut self, back: bool) {
        self.at = if back { (self.at + 1).min(self.old.len()) } else { self.at.saturating_sub(1) };
        self.text = if self.at == 0 { String::new() } else { self.old[self.old.len() - self.at].clone() };
    }

    fn take(&mut self) -> String {
        self.at = 0;
        let t = std::mem::take(&mut self.text);
        if !t.trim().is_empty() && self.old.last() != Some(&t) {
            self.old.push(t.clone());
        }
        t
    }
}

/// `sudo SKIN <words>` on the normal screen: sudo asks for the password there. Gives the
/// line with the error, if there is one.
fn change(words: &[String], raw: &mut Option<Raw>) -> String {
    let refused = |text: &str| text.lines().rev().find_map(|l| l.trim().strip_prefix("✖ ").filter(|_| l.starts_with(" ✖")).map(|l| l.to_string()));
    let mut c = if sys::is_root() {
        Command::new(own_command())
    } else {
        *raw = None;
        println!("sudo SKIN {}", words.join(" "));
        let mut c = Command::new("sudo");
        c.args(["--", "SKIN"]);
        c
    };
    let out = c.args(words).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(if raw.is_some() { Stdio::null() } else { Stdio::inherit() }).output();
    if raw.is_none() {
        *raw = Raw::on();
    }
    match out {
        Err(e) => e.to_string(),
        Ok(o) if o.status.success() => String::new(),
        Ok(o) => refused(&String::from_utf8_lossy(&o.stdout)).unwrap_or_else(|| "NOTHING CHANGED".into()),
    }
}

pub fn run(pt: &Paint) -> i32 {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        println!(" {}", pt.c(Role::Bad, "✖ NEEDS A TERMINAL"));
        return 1;
    }
    // SAFETY: the handler only sets a flag. A closed window has to give the terminal back too.
    unsafe {
        for s in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
            libc::signal(s, stop as extern "C" fn(i32) as usize);
        }
    }
    // The ping has a thread of its own: it may take a second and a half. 0 = none.
    let ping = Arc::new(AtomicU32::new(0));
    let to = ping.clone();
    std::thread::spawn(move || loop {
        to.store(crate::net::ping().map(|p| p.max(1)).unwrap_or(0), Ordering::Relaxed);
        std::thread::sleep(Duration::from_secs(5));
    });
    let mut raw = Raw::on();
    let (mut page, mut line, mut speed) = (Page::Main, Line::default(), Speed::default());
    let (mut said, mut asks, mut down) = (String::new(), false, 0usize);
    loop {
        // --- draw
        let v = screen::view();
        speed.look(&v.f);
        let (cols, rows) = size();
        let extra = Extra { ping: Some(ping.load(Ordering::Relaxed)).filter(|p| *p > 0), down: speed.now.map(|s| s.0), up: speed.now.map(|s| s.1) };
        let (name, mut lines) = match page {
            Page::Main => ("", screen::body(pt, &v, &extra, true, rows.saturating_sub(21).min(8))),
            Page::Layer(l) => (l.name(), screen::layer(pt, &v, l)),
            Page::Log => ("LOG", screen::log(pt, 2000)),
            Page::Held => ("HELD", screen::held(pt, 200)),
            Page::Except => ("EXCEPTIONS", screen::exceptions(pt, &v)),
            Page::Help => ("HELP", screen::help(pt)),
        };
        let space = rows.saturating_sub(5).max(1);
        if lines.len() > space {
            lines.retain(|l| !l.is_empty());
        }
        down = down.min(lines.len().saturating_sub(space));
        lines = lines.into_iter().skip(down).take(space).collect();
        lines.resize(space, String::new());
        let clock = sys::clock_s(v.now);
        let left = if name.is_empty() { 5 } else { 8 + name.len() };
        let mut out = format!("\x1b[H{}{}{}\x1b[K\r\n\x1b[K\r\n", screen::title(pt, name), " ".repeat(cols.min(78).saturating_sub(left + clock.len())), pt.c(Role::Dim, &clock));
        for l in &lines {
            out += &format!("{}\x1b[0m\x1b[K\r\n", cut(l, cols));
        }
        out += &format!("{}\x1b[0m\x1b[K\r\n", cut(&format!(" {}", pt.c(Role::Bad, &said)), cols));
        let prompt = if asks { pt.c(Role::Bad, "ROT, EVERY LAYER OPEN FOR 30:00, TYPE rot >") } else { format!("{} {}", pt.c(Role::Title, "SKIN"), pt.c(Role::Dim, ">")) };
        out += &format!("{}\x1b[0m\x1b[K\x1b[J", cut(&format!(" {prompt} {}▏", line.text), cols));
        let mut o = std::io::stdout();
        if o.write_all(out.as_bytes()).and_then(|_| o.flush()).is_err() {
            return 0;
        }

        // --- keys, for a second at most
        if !key(1000 - (sys::millis() % 1000) as i32) {
            if STOP.load(Ordering::Relaxed) {
                break;
            }
            continue;
        }
        let mut buf = [0u8; 256];
        // SAFETY: the buffer is ours. (Not through Rust's stdin: it reads ahead, unseen by key().)
        let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) }.max(0) as usize;
        if n == 0 || STOP.load(Ordering::Relaxed) {
            break;
        }
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let mut enter = false;
        match text.as_str() {
            "\x1b" => (page, down, asks, said) = (Page::Main, 0, false, line_cleared(&mut line)),
            "\x1b[A" | "\x1bOA" if page == Page::Main => line.step(true),
            "\x1b[B" | "\x1bOB" if page == Page::Main => line.step(false),
            "\x1b[A" | "\x1bOA" => down = down.saturating_sub(1),
            "\x1b[B" | "\x1bOB" => down += 1,
            "\x1b[5~" => down = down.saturating_sub(space),
            "\x1b[6~" => down += space,
            t if t.starts_with('\x1b') => {}
            t => {
                for c in t.chars() {
                    match c {
                        '\x03' | '\x04' => return 0,
                        '\r' | '\n' => {
                            // Only what was typed before it: a pasted text runs one line.
                            enter = true;
                            break;
                        }
                        '\x7f' | '\x08' => {
                            line.text.pop();
                        }
                        '\x15' => line.text.clear(),
                        c if !c.is_control() && line.text.chars().count() < 200 => line.text.push(c),
                        _ => {}
                    }
                }
            }
        }
        if !enter {
            continue;
        }
        let typed = line.take();
        said.clear();
        down = 0;
        let todo = if std::mem::take(&mut asks) {
            if typed.trim().eq_ignore_ascii_case("rot") { Do::Change(vec!["ROT".into(), "--YES".into()]) } else { Do::No("NOTHING CHANGED".into()) }
        } else {
            understand(&typed)
        };
        match todo {
            Do::Go(p) => page = p,
            Do::Ask => asks = true,
            Do::Exit => break,
            Do::No(why) => said = sys::printable(&why),
            Do::Change(words) => {
                page = if words[0].eq_ignore_ascii_case("except") { Page::Except } else { Page::Main };
                said = sys::printable(&change(&words, &mut raw));
                if raw.is_none() {
                    return 1;
                }
            }
        }
    }
    drop(raw);
    0
}

fn line_cleared(line: &mut Line) -> String {
    line.text.clear();
    line.at = 0;
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_words_are_understood_and_nothing_else_becomes_root() {
        let change = |w: &[&str]| Do::Change(w.iter().map(|w| w.to_string()).collect());
        assert_eq!(understand("sever tun ks"), change(&["sever", "tun", "ks"]));
        assert_eq!(understand("skin seal"), change(&["seal"]));
        assert_eq!(understand("rot ks"), change(&["rot", "ks"]));
        assert_eq!(understand("except add interface wg0"), change(&["except", "add", "interface", "wg0"]));
        assert_eq!(understand("ks"), Do::Go(Page::Layer(Layer::Ks)));
        assert_eq!((understand(""), understand("log"), understand("exit")), (Do::Go(Page::Main), Do::Go(Page::Log), Do::Exit));
        assert_eq!((understand("rot"), understand("rot dns tun ks lan id")), (Do::Ask, Do::Ask));
        for bad in ["sever x", "watch", "gate x", "rot --yes", "seal; id", "run sh", "login", "except add", "login-page"] {
            assert!(matches!(understand(bad), Do::No(_)), "{bad}");
        }
    }

    #[test]
    fn older_lines_come_back() {
        let mut l = Line::default();
        for t in ["ks", "log"] {
            l.text = t.into();
            l.take();
        }
        l.step(true);
        assert_eq!(l.text, "log");
        l.step(true);
        l.step(true);
        assert_eq!(l.text, "ks");
        l.step(false);
        l.step(false);
        assert_eq!(l.text, "");
    }
}
