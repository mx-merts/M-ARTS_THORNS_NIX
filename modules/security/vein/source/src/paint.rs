//! Colours, the same as SKIN and NERV, and lines that fit.

use std::env;
use std::io::IsTerminal;

#[derive(Clone, Copy)]
pub enum Role {
    Title,
    Strong,
    Dim,
    Good,
    Warn,
    Bad,
    Low,
    /// White on red: CRITICAL, and the key that counts.
    Alarm,
}

pub struct Paint {
    color: bool,
    truecolor: bool,
}

impl Paint {
    pub fn detect() -> Paint {
        let (term, ct) = (env::var("TERM").unwrap_or_default(), env::var("COLORTERM").unwrap_or_default());
        Paint {
            color: std::io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none() && term != "dumb",
            // sudo keeps TERM, but not COLORTERM.
            truecolor: ct == "truecolor" || ct == "24bit" || term.contains("kitty") || env::var_os("KITTY_WINDOW_ID").is_some(),
        }
    }

    pub fn c(&self, role: Role, text: &str) -> String {
        if !self.color || text.is_empty() {
            return text.into();
        }
        let (rich, plain) = match role {
            Role::Title => ("1;38;2;200;30;30", "1;31"),
            Role::Strong => ("1;38;2;255;255;255", "1;97"),
            Role::Dim => ("38;2;108;112;134", "90"),
            Role::Good => ("38;2;126;194;126", "32"),
            Role::Warn => ("38;2;224;180;80", "33"),
            Role::Bad => ("38;2;224;85;85", "91"),
            Role::Low => ("38;2;143;184;224", "94"),
            Role::Alarm => ("1;38;2;255;255;255;48;2;179;32;32", "1;97;41"),
        };
        format!("\x1b[{}m{text}\x1b[0m", if self.truecolor { rich } else { plain })
    }

    /// The grade in its colour, `w` wide.
    pub fn risk(&self, risk: &str, w: usize) -> String {
        let name = risk.to_uppercase();
        let role = match risk {
            "critical" => Role::Alarm,
            "high" => Role::Bad,
            "medium" => Role::Warn,
            _ => Role::Low,
        };
        self.c(role, &name) + &" ".repeat(w.saturating_sub(name.chars().count()))
    }
}

/// Fills up with spaces; what is too long is cut, so that the columns stay.
pub fn pad(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if w > 1 && n >= w {
        return s.chars().take(w - 2).collect::<String>() + "… ";
    }
    format!("{s}{}", " ".repeat(w.saturating_sub(n)))
}

/// A path that is too long loses its middle: the name and the beginning say the most.
pub fn path(s: &str, w: usize) -> String {
    let all: Vec<char> = s.chars().map(|c| if c.is_control() { '?' } else { c }).collect();
    if all.len() < w || w < 8 {
        return pad(&all.into_iter().collect::<String>(), w);
    }
    let head = (w - 2) / 3;
    let tail = w - 2 - head;
    all[..head].iter().chain(&['…']).chain(&all[all.len() - tail..]).chain(&[' ']).collect()
}

/// Cuts a coloured line after `w` visible characters.
pub fn cut(line: &str, w: usize) -> String {
    let (mut out, mut seen, mut code) = (String::new(), 0, false);
    for c in line.chars() {
        if code {
            code = c != 'm';
        } else if c == '\x1b' {
            code = true;
        } else if seen == w {
            continue;
        } else {
            seen += 1;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_stay() {
        assert_eq!((pad("ab", 4), pad("abcdef", 4)), ("ab  ".into(), "ab… ".into()));
        assert_eq!(cut("\x1b[31mabc\x1b[0mdef", 4), "\x1b[31mabc\x1b[0md");
        for w in 8..40 {
            assert_eq!(path("/home/somebody/Downloads/a very long name.exe", w).chars().count(), w);
        }
        assert_eq!(path("/a\n", 9), "/a?      ");
    }
}
