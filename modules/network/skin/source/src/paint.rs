//! Colors, the same family as NERV.

use crate::model::Mode;
use std::env;
use std::io::IsTerminal;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy)]
pub enum Role {
    Title,
    Strong,
    Dim,
    Good,
    Warn,
    Bad,
    /// The color of the terminal.
    Plain,
}

pub struct Paint {
    color: bool,
    truecolor: bool,
}

impl Paint {
    pub fn detect() -> Paint {
        let term = env::var("TERM").unwrap_or_default();
        let ct = env::var("COLORTERM").unwrap_or_default();
        Paint {
            color: std::io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none() && term != "dumb",
            truecolor: ct == "truecolor" || ct == "24bit" || env::var_os("KITTY_WINDOW_ID").is_some(),
        }
    }

    #[cfg(test)]
    pub fn plain() -> Paint {
        Paint { color: false, truecolor: false }
    }

    fn code(&self, role: Role) -> &'static str {
        if self.truecolor {
            match role {
                Role::Title => "\x1b[1;38;2;200;30;30m",
                Role::Strong => "\x1b[1;38;2;255;255;255m",
                Role::Dim => "\x1b[38;2;108;112;134m",
                Role::Good => "\x1b[38;2;126;194;126m",
                Role::Warn => "\x1b[38;2;224;180;80m",
                Role::Bad => "\x1b[38;2;224;85;85m",
                Role::Plain => "",
            }
        } else {
            match role {
                Role::Title => "\x1b[1;31m",
                Role::Strong => "\x1b[1;97m",
                Role::Dim => "\x1b[90m",
                Role::Good => "\x1b[32m",
                Role::Warn => "\x1b[33m",
                Role::Bad => "\x1b[91m",
                Role::Plain => "",
            }
        }
    }

    pub fn c(&self, role: Role, text: &str) -> String {
        if self.color && !text.is_empty() && !self.code(role).is_empty() {
            format!("{}{}\x1b[0m", self.code(role), text)
        } else {
            text.to_string()
        }
    }

    pub fn mode_role(m: Mode) -> Role {
        match m {
            Mode::Seal => Role::Good,
            Mode::Sever => Role::Warn,
            Mode::Rot => Role::Bad,
        }
    }
}

/// Fills up with spaces; what is too long is cut, so that the columns stay.
pub fn pad(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if w > 1 && n >= w {
        return s.chars().take(w - 1).collect::<String>() + " ";
    }
    format!("{s}{}", " ".repeat(w.saturating_sub(n)))
}

/// Cuts a colored line after `w` visible characters.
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
    fn columns_stay_and_colors_do_not_count() {
        assert_eq!((pad("ab", 4), pad("abcdef", 4)), ("ab  ".into(), "abc ".into()));
        assert_eq!(cut("\x1b[31mabc\x1b[0mdef", 4), "\x1b[31mabc\x1b[0md");
    }
}
