//! Colours, the same as VEIN, SKIN and NERV, and lines that fit.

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
    /// White on red: the key that counts.
    Key,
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
            Role::Key => ("1;38;2;255;255;255;48;2;179;32;32", "1;97;41"),
        };
        format!("\x1b[{}m{text}\x1b[0m", if self.truecolor { rich } else { plain })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_stay() {
        assert_eq!((pad("ab", 4), pad("abcdef", 4)), ("ab  ".into(), "ab… ".into()));
    }
}
