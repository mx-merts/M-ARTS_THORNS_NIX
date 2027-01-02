//! ZAP LIVE: the same screen, once a second, with a line to type commands into. Made like
//! SKIN LIVE.
//!
//! It runs as the user. A command that changes something is given to `sudo ZAP ...`, word by
//! word and through no shell, on the normal screen: a search takes minutes and asks at the end.
//! Only the commands below are accepted. While it is closed nothing runs.

use crate::paint::{cut, Paint, Role};
use crate::{screen, site, sys};
use std::io::{IsTerminal, Write};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Page {
    Main,
    Book,
    Learned,
    Help,
}

/// What a typed line means.
#[derive(Clone, PartialEq, Debug)]
enum Do {
    Go(Page),
    /// Words for ZAP, as root.
    Change(Vec<String>),
    Exit,
    No(String),
}

fn understand(line: &str) -> Do {
    let words: Vec<&str> = line.split_whitespace().collect();
    // "zap on" works like "on".
    let words = match words.split_first() {
        Some((first, rest)) if first.eq_ignore_ascii_case("zap") => rest.to_vec(),
        _ => words,
    };
    let up: Vec<String> = words.iter().map(|w| w.to_ascii_uppercase()).collect();
    let with = |first: &str, link: &str, more: &[&str]| match site::parse(link) {
        Ok(s) => Do::Change([first, s.host.as_str()].iter().chain(more).map(|w| w.to_string()).collect()),
        Err(e) => Do::No(e),
    };
    match up.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["BACK"] => Do::Go(Page::Main),
        ["EXIT"] | ["QUIT"] | ["Q"] | ["X"] => Do::Exit,
        ["BOOK"] => Do::Go(Page::Book),
        ["LEARNED"] => Do::Go(Page::Learned),
        ["HELP"] => Do::Go(Page::Help),
        // One word after the other, the way it was typed; "WARP" is no link.
        ["ON"] | ["OFF"] | ["REPORT"] | ["ON", "SITES"] | ["FIND", "WARP"] | ["DROP", "WARP"] | ["DROP", "LEARNED"] => Do::Change(up),
        ["FIND", _] => with("FIND", words[1], &[]),
        ["FIND", _, "DEEP"] => with("FIND", words[1], &["DEEP"]),
        ["DROP", _] => with("DROP", words[1], &[]),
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

/// `sudo ZAP <words>` on the normal screen: sudo asks for the password there, a search shows
/// how far it is, and Ctrl+C ends only the search. Then ENTER goes back.
fn change(words: &[String], raw: &mut Option<Raw>) {
    *raw = None;
    println!("sudo ZAP {}", words.join(" "));
    // SAFETY: Ctrl+C reaches both programs; this one only has to survive it.
    let old = unsafe { libc::signal(libc::SIGINT, stop as extern "C" fn(i32) as usize) };
    let mut c = Command::new("sudo");
    c.args(["--", "ZAP"]).args(words);
    if let Err(e) = c.status() {
        println!(" ✖ sudo: {e}");
    }
    STOP.store(false, Ordering::Relaxed);
    // SAFETY: gives back what signal gave.
    unsafe { libc::signal(libc::SIGINT, old) };
    print!("\n ENTER: BACK ");
    let _ = std::io::stdout().flush();
    let _ = std::io::stdin().read_line(&mut String::new());
    *raw = Raw::on();
}

pub fn run(pt: &Paint) -> i32 {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        println!(" {}", pt.c(Role::Bad, "✖ NEEDS A TERMINAL"));
        return 1;
    }
    // SAFETY: the handler only sets a flag. A closed window has to give the terminal back too.
    unsafe {
        for s in [libc::SIGTERM, libc::SIGHUP] {
            libc::signal(s, stop as extern "C" fn(i32) as usize);
        }
    }
    let mut raw = Raw::on();
    let (mut page, mut line, mut said, mut down) = (Page::Main, String::new(), String::new(), 0usize);
    loop {
        // --- draw
        let (cols, rows) = size();
        let (name, mut lines) = match page {
            Page::Main => ("", screen::body(pt, &screen::view())),
            Page::Book => ("BOOK", screen::book(pt, None)),
            Page::Learned => ("LEARNED", screen::learned(pt)),
            Page::Help => ("HELP", screen::help(pt)),
        };
        let space = rows.saturating_sub(5).max(1);
        down = down.min(lines.len().saturating_sub(space));
        lines = lines.into_iter().skip(down).take(space).collect();
        lines.resize(space, String::new());
        let clock = sys::clock_s(sys::now());
        let left = if name.is_empty() { 4 } else { 7 + name.len() };
        let mut out = format!("\x1b[H{}{}{}\x1b[K\r\n\x1b[K\r\n", screen::title(pt, name), " ".repeat(cols.min(78).saturating_sub(left + clock.len())), pt.c(Role::Dim, &clock));
        for l in &lines {
            out += &format!("{}\x1b[0m\x1b[K\r\n", cut(l, cols));
        }
        out += &format!("{}\x1b[0m\x1b[K\r\n", cut(&format!(" {}", pt.c(Role::Bad, &said)), cols));
        let prompt = format!(" {} {} {line}▏", pt.c(Role::Title, "ZAP"), pt.c(Role::Dim, ">"));
        out += &format!("{}\x1b[0m\x1b[K\x1b[J", cut(&prompt, cols));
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
            "\x1b" => (page, down, line, said) = (Page::Main, 0, String::new(), String::new()),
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
                            line.pop();
                        }
                        '\x15' => line.clear(),
                        c if !c.is_control() && line.chars().count() < 200 => line.push(c),
                        _ => {}
                    }
                }
            }
        }
        if !enter {
            continue;
        }
        said.clear();
        down = 0;
        match understand(&std::mem::take(&mut line)) {
            Do::Go(p) => page = p,
            Do::Exit => break,
            Do::No(why) => said = sys::printable(&why),
            Do::Change(words) => {
                page = Page::Main;
                change(&words, &mut raw);
                if raw.is_none() {
                    return 1;
                }
            }
        }
    }
    drop(raw);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_words_are_understood_and_nothing_else_becomes_root() {
        let change = |w: &[&str]| Do::Change(w.iter().map(|w| w.to_string()).collect());
        assert_eq!(understand("zap on"), change(&["ON"]));
        assert_eq!(understand("find https://www.example.org/x deep"), change(&["FIND", "www.example.org", "DEEP"]));
        assert_eq!(understand("drop example.org"), change(&["DROP", "example.org"]));
        assert_eq!((understand("find warp"), understand("on sites"), understand("Drop Warp"), understand("report")), (change(&["FIND", "WARP"]), change(&["ON", "SITES"]), change(&["DROP", "WARP"]), change(&["REPORT"])));
        assert_eq!((understand("learned"), understand("drop learned")), (Do::Go(Page::Learned), change(&["DROP", "LEARNED"])));
        assert_eq!((understand(""), understand("book"), understand("exit")), (Do::Go(Page::Main), Do::Go(Page::Book), Do::Exit));
        for bad in ["run", "clear", "on warp", "find warp deep", "on; id", "find", "find $(id).org", "find -x.org", "drop a b", "sh"] {
            assert!(matches!(understand(bad), Do::No(_)), "{bad}");
        }
    }
}
