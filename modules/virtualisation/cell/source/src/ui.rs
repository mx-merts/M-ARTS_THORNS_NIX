// Terminal arayuzu: renk, ok tuslu menuler, sorular. Bagimlilik yok:
// ham mod icin stty, cizim icin ANSI kacis dizileri.

use std::fs::File;
use std::io::{IsTerminal, Read, Write};
use std::process::{Command, Stdio};

fn color_on() -> bool {
    std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

fn paint(code: &str, s: &str) -> String {
    if color_on() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn bold(s: &str) -> String {
    paint("1", s)
}
pub fn dim(s: &str) -> String {
    paint("2", s)
}
pub fn green(s: &str) -> String {
    paint("32", s)
}
pub fn yellow(s: &str) -> String {
    paint("33", s)
}
pub fn red(s: &str) -> String {
    paint("31", s)
}
pub fn cyan(s: &str) -> String {
    paint("36", s)
}

/// Gorunur genislik (ANSI kodlari haric) ile sola hizalama.
pub fn pad(s: &str, w: usize) -> String {
    let mut vis = 0;
    let mut esc = false;
    for c in s.chars() {
        if c == '\x1b' {
            esc = true;
        } else if esc {
            if c == 'm' {
                esc = false;
            }
        } else {
            vis += 1;
        }
    }
    format!("{s}{}", " ".repeat(w.saturating_sub(vis)))
}

// ---------------------------------------------------------------- ham mod

fn tty() -> Result<File, String> {
    File::options().read(true).write(true).open("/dev/tty").map_err(|_| "this needs a terminal".to_string())
}

fn stty(args: &[&str]) -> Option<String> {
    let t = tty().ok()?;
    let out = Command::new("stty").args(args).stdin(t).stderr(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Ham mod: tus tus okuma, yanki yok, Ctrl+C bayt olarak gelir (terminal
/// bozuk kalmasin diye sinyal kapali). Drop eski hali geri yukler.
struct Raw {
    saved: String,
}

impl Raw {
    fn on() -> Result<Raw, String> {
        let saved = stty(&["-g"]).ok_or("this needs a terminal")?;
        stty(&["-icanon", "-echo", "-isig", "min", "1", "time", "0"]).ok_or("stty failed")?;
        print!("\x1b[?25l");
        let _ = std::io::stdout().flush();
        Ok(Raw { saved })
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        let _ = stty(&[&self.saved]);
        print!("\x1b[?25h");
        let _ = std::io::stdout().flush();
    }
}

#[derive(Debug, PartialEq)]
enum Key {
    Up,
    Down,
    Enter,
    Space,
    Digit(u8),
    Char(char),
    Quit,
}

fn read_key(t: &mut File) -> Key {
    let mut b = [0u8; 1];
    if t.read(&mut b).unwrap_or(0) == 0 {
        return Key::Quit;
    }
    match b[0] {
        b'\r' | b'\n' => Key::Enter,
        b' ' => Key::Space,
        3 | 4 | b'q' | b'Q' => Key::Quit,
        b'0'..=b'9' => Key::Digit(b[0] - b'0'),
        b'k' => Key::Up,
        b'j' => Key::Down,
        0x1b => {
            let mut s = [0u8; 2];
            if t.read(&mut s).unwrap_or(0) == 2 && s[0] == b'[' {
                match s[1] {
                    b'A' => Key::Up,
                    b'B' => Key::Down,
                    _ => Key::Char('\0'),
                }
            } else {
                Key::Quit
            }
        }
        c => Key::Char((c as char).to_ascii_lowercase()),
    }
}

/// Onceki cizimin ustune yeniden cizer.
fn redraw(lines: &[String], prev: &mut usize) {
    let mut out = String::new();
    if *prev > 0 {
        out.push_str(&format!("\x1b[{}A", prev));
    }
    for l in lines {
        out.push_str("\r\x1b[2K");
        out.push_str(l);
        out.push('\n');
    }
    print!("{out}");
    let _ = std::io::stdout().flush();
    *prev = lines.len();
}

fn digit_index(d: u8) -> usize {
    if d == 0 { 9 } else { d as usize - 1 }
}

/// Tek secim. Ok tuslari / j k, rakam = o satira atla, Enter = sec, q = vazgec.
pub fn select(items: &[String], default: usize, hint: &str) -> Result<Option<usize>, String> {
    if items.is_empty() {
        return Ok(None);
    }
    let mut t = tty()?;
    let _raw = Raw::on()?;
    let mut cur = default.min(items.len() - 1);
    let mut prev = 0;
    loop {
        let mut lines: Vec<String> = items
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let n = format!("{:>2}", i + 1);
                if i == cur { format!("{} {} {}", cyan(">"), bold(&n), bold(s)) } else { format!("  {} {}", dim(&n), s) }
            })
            .collect();
        lines.push(dim(hint));
        redraw(&lines, &mut prev);
        match read_key(&mut t) {
            Key::Up => cur = if cur == 0 { items.len() - 1 } else { cur - 1 },
            Key::Down => cur = (cur + 1) % items.len(),
            Key::Digit(d) if digit_index(d) < items.len() => cur = digit_index(d),
            Key::Enter => return Ok(Some(cur)),
            Key::Quit => return Ok(None),
            _ => {}
        }
    }
}

pub struct CheckItem {
    pub label: String,
    /// None = secilebilir; Some(neden) = kilitli.
    pub locked: Option<String>,
}

/// Coklu secim. Rakam = o satira git ve isaretle/kaldir, Space = isaretle,
/// Enter = bitti, q = vazgec.
pub fn checklist(items: &[CheckItem], checked: &mut Vec<bool>) -> Result<bool, String> {
    let mut t = tty()?;
    let _raw = Raw::on()?;
    let mut cur = 0;
    let mut prev = 0;
    let mut note = String::new();
    loop {
        let mut lines: Vec<String> = items
            .iter()
            .enumerate()
            .map(|(i, it)| {
                let n = format!("{:>2}", i + 1);
                let mark = if checked[i] { green("[x]") } else { "[ ]".to_string() };
                let body = match &it.locked {
                    Some(why) => dim(&format!("{}   ({why})", it.label)),
                    None => it.label.clone(),
                };
                let arrow = if i == cur { cyan(">") } else { " ".into() };
                format!("{arrow} {} {mark} {body}", if i == cur { bold(&n) } else { dim(&n) })
            })
            .collect();
        lines.push(if note.is_empty() { String::new() } else { yellow(&note) });
        lines.push(dim("↑↓ move   1-9 jump+toggle   Space toggle   Enter done   q cancel"));
        redraw(&lines, &mut prev);
        note.clear();
        let toggle = |i: usize, checked: &mut Vec<bool>, note: &mut String| match &items[i].locked {
            Some(why) => *note = format!("{}: {why}", items[i].label.split_whitespace().next().unwrap_or("")),
            None => checked[i] = !checked[i],
        };
        match read_key(&mut t) {
            Key::Up => cur = if cur == 0 { items.len() - 1 } else { cur - 1 },
            Key::Down => cur = (cur + 1) % items.len(),
            Key::Space => toggle(cur, checked, &mut note),
            Key::Digit(d) if digit_index(d) < items.len() => {
                cur = digit_index(d);
                toggle(cur, checked, &mut note);
            }
            Key::Enter => return Ok(true),
            Key::Quit => return Ok(false),
            _ => {}
        }
    }
}

/// Tek tus bekler; izin verilen harflerden birini ya da Enter'i dondurur.
/// None = vazgec (q / Ctrl+C).
pub fn key_choice(prompt: &str, allowed: &[char]) -> Result<Option<char>, String> {
    let mut t = tty()?;
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let _raw = Raw::on()?;
    loop {
        match read_key(&mut t) {
            Key::Enter => {
                println!();
                return Ok(Some('\n'));
            }
            Key::Quit => {
                println!();
                return Ok(None);
            }
            Key::Char(c) if allowed.contains(&c) => {
                println!("{c}");
                return Ok(Some(c));
            }
            _ => {}
        }
    }
}

/// Satir okur (normal mod). Bos cevap = varsayilan.
pub fn ask(prompt: &str, default: &str) -> Result<String, String> {
    if default.is_empty() {
        print!("{prompt}: ");
    } else {
        print!("{prompt} [{default}]: ");
    }
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).map_err(|e| e.to_string())?;
    if s.is_empty() {
        return Err("cancelled".into());
    }
    let s = s.trim();
    Ok(if s.is_empty() { default.to_string() } else { s.to_string() })
}

pub fn confirm(prompt: &str, default_yes: bool) -> Result<bool, String> {
    let d = if default_yes { "Y/n" } else { "y/N" };
    let a = ask(&format!("{prompt} [{d}]"), "")?;
    Ok(match a.to_ascii_lowercase().as_str() {
        "" => default_yes,
        "y" | "yes" | "e" | "evet" => true,
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_ignores_ansi() {
        assert_eq!(pad("\x1b[1mab\x1b[0m", 4), "\x1b[1mab\x1b[0m  ");
        assert_eq!(pad("abcdef", 3), "abcdef");
    }

    #[test]
    fn digits() {
        assert_eq!(digit_index(1), 0);
        assert_eq!(digit_index(0), 9);
    }
}
