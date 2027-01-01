//! The screen: the list, and below it only what needs attention.

use crate::nss;
use crate::paint::{pad, Paint, Role};
use crate::store::{self, Cert, New};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: i32) {
    STOP.store(true, Relaxed);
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
            print!("\x1b[?1049h\x1b[?25l\x1b[2J\x1b]0;NOCER\x07");
            let _ = io::stdout().flush();
            Some(Raw(old))
        }
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        print!("\x1b[?25h\x1b[?1049l");
        let _ = io::stdout().flush();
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
    if s.ws_col == 0 { (80, 24) } else { (s.ws_col as usize, s.ws_row as usize) }
}

#[derive(PartialEq)]
enum Key {
    Up,
    Down,
    Enter,
    Esc,
    Letter(char),
}

fn read_key(ms: i32) -> Option<Key> {
    let mut f = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
    let mut buf = [0u8; 64];
    // SAFETY: one descriptor, one struct; the buffer is ours.
    let n = unsafe {
        if libc::poll(&mut f, 1, ms) <= 0 {
            return None;
        }
        libc::read(0, buf.as_mut_ptr().cast(), buf.len())
    };
    if n <= 0 {
        STOP.store(true, Relaxed); // the window is gone
        return None;
    }
    match &*String::from_utf8_lossy(&buf[..n as usize]) {
        "\x1b[A" | "\x1bOA" => Some(Key::Up),
        "\x1b[B" | "\x1bOB" => Some(Key::Down),
        "\r" | "\n" => Some(Key::Enter),
        "\x1b" => Some(Key::Esc),
        "\x03" | "\x04" => Some(Key::Letter('x')),
        t if t.starts_with('\x1b') => None,
        t => t.chars().next().map(|c| Key::Letter(c.to_ascii_lowercase())),
    }
}

/// "2031"; the whole day if it is less than a year away.
pub fn ends(c: &Cert) -> (String, Role) {
    let day = |plus: i64| {
        // SAFETY: both structs are ours; gmtime_r fills the second.
        unsafe {
            let t = libc::time(std::ptr::null_mut()) + plus * 86400;
            let mut g: libc::tm = std::mem::zeroed();
            libc::gmtime_r(&t, &mut g);
            format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z", g.tm_year + 1900, g.tm_mon + 1, g.tm_mday, g.tm_hour, g.tm_min, g.tm_sec)
        }
    };
    match &c.info.ends {
        e if e.len() < 10 => ("?".into(), Role::Warn),
        e if *e < day(0) => ("EXPIRED".into(), Role::Warn),
        e if *e < day(365) => (e.chars().take(10).collect(), Role::Dim),
        e => (e.chars().take_while(|c| *c != '-').collect(), Role::Dim),
    }
}

/// Certificate files in the homes and on drives that are plugged in.
fn files() -> Vec<PathBuf> {
    fn walk(dir: &Path, deep: usize, out: &mut Vec<PathBuf>) {
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            let (path, hidden) = (e.path(), e.file_name().as_encoded_bytes().starts_with(b"."));
            let Ok(kind) = e.file_type() else { continue };
            if kind.is_dir() && !hidden && deep > 0 {
                walk(&path, deep - 1, out);
            } else if kind.is_file() && path.extension().is_some_and(|x| ["crt", "pem", "cer", "der"].iter().any(|k| x.eq_ignore_ascii_case(k))) {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    nss::users().iter().filter_map(nss::User::home).for_each(|h| walk(h, 3, &mut out));
    walk(Path::new("/run/media"), 4, &mut out);
    out.sort();
    out.dedup();
    out
}

/// Lets the user choose one with fzf.
fn pick(all: &[PathBuf]) -> Option<PathBuf> {
    let mut c = Command::new("fzf")
        .args(["--read0", "--print0", "--reverse", "--height=60%", "--prompt=ADD > ", "--color=bw,pointer:red,prompt:red"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let text: Vec<u8> = all.iter().flat_map(|p| [p.as_os_str().as_encoded_bytes(), b"\0"].concat()).collect();
    let _ = c.stdin.take()?.write_all(&text);
    let out = c.wait_with_output().ok()?.stdout;
    all.iter().find(|p| p.as_os_str().as_encoded_bytes() == out.strip_suffix(b"\0").unwrap_or(&out)).cloned()
}

struct Screen {
    p: Paint,
    list: Vec<Cert>,
    row: usize,
    /// What is not as the list says.
    wrong: Vec<String>,
    said: String,
    new: Option<New>,
    sure: bool,
}

impl Screen {
    fn load(&mut self, wrong: Vec<String>) {
        match store::list() {
            Ok(l) => self.list = l,
            Err(e) => self.said = e.to_string(),
        }
        self.wrong = wrong;
        self.row = self.row.min(self.list.len().saturating_sub(1));
    }

    fn keys(&self, list: &[(&str, &str)]) -> String {
        let all: Vec<String> = list.iter().enumerate().map(|(i, (k, what))| if i == 0 { self.p.c(Role::Key, &format!(" [{k}] {what} ")) } else { format!("[{k}] {what}") }).collect();
        all.join("   ")
    }

    fn body(&self, w: usize, rows: usize) -> Vec<String> {
        let p = &self.p;
        if let Some(n) = &self.new {
            let i = &n.info;
            let mut all = vec![("OWNER", i.owner.clone())];
            if i.issuer != i.owner {
                all.push(("ISSUED BY", i.issuer.clone()));
            }
            all.push(("ENDS", i.ends.chars().take(10).collect()));
            // Two halves: that is how it is compared by eye.
            let (a, b) = i.finger.split_at(i.finger.len().min(48));
            all.extend([("SHA-256", a.trim_end_matches(':').to_string()), ("", b.to_string())]);
            let mut out = vec![p.c(Role::Strong, n.name()), String::new()];
            out.extend(all.iter().map(|(k, v)| format!("{}{v}", p.c(Role::Dim, &pad(k, 12)))));
            if !i.ca {
                out.push(p.c(Role::Warn, "NOT A CA, TRUSTED ONLY FOR ITSELF"));
            }
            return out;
        }
        if self.list.is_empty() {
            return vec![p.c(Role::Dim, "NO CERTIFICATES")];
        }
        let widest = |f: &dyn Fn(&Cert) -> usize, most: usize| self.list.iter().map(f).max().unwrap_or(0).min(most) + 3;
        let name = widest(&|c| c.name.chars().count(), w.saturating_sub(30).max(12));
        let owner = widest(&|c| c.info.owner.chars().count(), w.saturating_sub(name + 20).max(8));
        let from = (self.row + 1).saturating_sub(rows);
        let one = |(i, c): (usize, &Cert)| {
            let here = i == self.row;
            let (end, role) = ends(c);
            let state = if c.on { p.c(Role::Good, "ON    ") } else { p.c(Role::Dim, "OFF   ") };
            let title = pad(&c.name, name);
            let title = if here { p.c(Role::Strong, &title) } else { title };
            format!("{}{state}{title}{}{}", if here { p.c(Role::Title, "▸ ") } else { "  ".into() }, pad(&c.info.owner, owner), p.c(role, &end))
        };
        self.list.iter().enumerate().skip(from).take(rows).map(one).collect()
    }

    fn draw(&self, busy: bool) {
        let (p, (cols, rows)) = (&self.p, window());
        let mut notes: Vec<String> = self.wrong.iter().take(3).map(|n| p.c(Role::Bad, n)).collect();
        let open = if self.list.is_empty() || busy { Vec::new() } else { nss::to_restart(store::changed()) };
        if !open.is_empty() {
            notes.push(p.c(Role::Warn, &format!("RESTART {}", open.join(", "))));
        }
        if !self.said.is_empty() {
            notes.push(p.c(Role::Bad, &self.said));
        }
        let keys = match () {
            _ if busy => p.c(Role::Dim, "WORKING"),
            _ if self.new.is_some() => self.keys(&[("ENTER", "add"), ("ESC", "no")]),
            _ if self.sure => self.keys(&[("Y", "delete"), ("N", "no")]),
            _ if self.list.is_empty() => self.keys(&[("A", "add"), ("X", "close")]),
            _ => self.keys(&[("ENTER", if self.list[self.row].on { "turn off" } else { "turn on" }), ("A", "add"), ("D", "delete"), ("X", "close")]),
        };
        let mut lines = vec![format!("{} {}", p.c(Role::Title, "NOCER"), p.c(Role::Strong, env!("CARGO_PKG_VERSION"))), String::new()];
        lines.extend(self.body(cols.saturating_sub(4), rows.saturating_sub(notes.len() + 7).max(1)));
        lines.push(String::new());
        if !notes.is_empty() {
            lines.extend(notes);
            lines.push(String::new());
        }
        lines.push(keys);
        // Long lines wrap by themselves: nothing that needs attention is cut.
        let text: String = lines.iter().map(|l| format!("  {l}\x1b[0m\x1b[K\r\n")).collect();
        let mut o = io::stdout();
        let _ = o.write_all(format!("\x1b[H\x1b[K\r\n{text}\x1b[J").as_bytes()).and_then(|()| o.flush());
    }

    fn act(&mut self, done: Result<Vec<String>, String>) {
        match done {
            Ok(wrong) => self.load(wrong),
            Err(e) => {
                let wrong = store::align().unwrap_or_default();
                self.load(wrong);
                self.said = e;
            }
        }
    }

    fn add(&mut self, raw: &mut Option<Raw>) {
        self.draw(true);
        let all = files();
        if all.is_empty() {
            self.said = "NO .crt .pem .cer .der FILE IN YOUR HOME OR ON A DRIVE".into();
            return;
        }
        // On the normal screen: fzf has its own.
        *raw = None;
        let file = pick(&all);
        *raw = Raw::on();
        match file.map(|f| New::read(&f)) {
            Some(Ok(n)) => self.new = Some(n),
            Some(Err(e)) => self.said = e,
            None => {}
        }
    }

    /// True = close.
    fn key(&mut self, k: Key, raw: &mut Option<Raw>) -> bool {
        self.said.clear();
        if let Some(n) = self.new.take() {
            match k {
                Key::Enter | Key::Letter('y') => {
                    let done = n.add();
                    let file = done.clone().unwrap_or_default();
                    self.act(done.map(|_| Vec::new()));
                    self.row = self.list.iter().position(|c| c.file == file).unwrap_or(self.row);
                }
                Key::Esc | Key::Letter('n' | 'x' | 'q') => {}
                _ => self.new = Some(n),
            }
            return false;
        }
        let file = self.list.get(self.row).map(|c| (c.file.clone(), c.on));
        if std::mem::take(&mut self.sure) {
            if let (Key::Letter('y'), Some((f, _))) = (k, file) {
                self.draw(true);
                self.act(store::remove(&f).map(|()| Vec::new()));
            }
            return false;
        }
        match (k, file) {
            (Key::Letter('x' | 'q') | Key::Esc, _) => return true,
            (Key::Up, _) => self.row = self.row.saturating_sub(1),
            (Key::Down, Some(_)) => self.row = (self.row + 1).min(self.list.len() - 1),
            (Key::Enter, Some((f, on))) => {
                self.draw(true);
                self.act(store::set(&f, !on));
            }
            (Key::Letter('a'), _) => self.add(raw),
            (Key::Letter('d'), Some(_)) => self.sure = true,
            _ => {}
        }
        false
    }
}

pub fn run() -> i32 {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        eprintln!("NOCER needs a terminal (or: nocer list)");
        return 1;
    }
    // SAFETY: the handler only sets a flag. A closed window has to give the terminal back too.
    unsafe {
        for s in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
            libc::signal(s, stop as extern "C" fn(i32) as usize);
        }
    }
    let mut s = Screen { p: Paint::detect(), list: Vec::new(), row: 0, wrong: Vec::new(), said: String::new(), new: None, sure: false };
    // Opening it already puts everything in order: what is off is off everywhere.
    let wrong = store::sync().and_then(|()| store::align());
    match wrong {
        Ok(w) => s.load(w),
        Err(e) => {
            s.load(Vec::new());
            s.said = e.to_string();
        }
    }
    let mut raw = Raw::on();
    while raw.is_some() && !STOP.load(Relaxed) {
        s.draw(false);
        // Looks again every few seconds: a program may have been restarted.
        if read_key(3000).is_some_and(|k| s.key(k, &mut raw)) {
            break;
        }
    }
    0
}
