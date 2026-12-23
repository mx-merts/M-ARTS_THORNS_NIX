//! WATCH reports and lets everything pass. HOLD also refuses to open a file a
//! witness calls malware. The mode lives in /run (tmpfs): every boot starts
//! with the default, and an unreadable or odd file means HOLD.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Watch,
    Hold,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s.trim().to_ascii_uppercase().as_str() {
            "WATCH" => Some(Mode::Watch),
            "HOLD" => Some(Mode::Hold),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Mode::Watch => "WATCH",
            Mode::Hold => "HOLD",
        }
    }
}

pub fn read(path: &Path) -> Mode {
    fs::read_to_string(path).ok().and_then(|s| Mode::parse(&s)).unwrap_or(Mode::Hold)
}

pub fn write(path: &Path, mode: Mode) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = fs::File::create(&tmp)?;
    writeln!(f, "{}", mode.name())?;
    drop(f);
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;

    #[test]
    fn round_trip_and_safe_default() {
        let p = Paths::temp("mode");
        assert_eq!(read(&p.mode), Mode::Hold); // missing
        write(&p.mode, Mode::Watch).unwrap();
        assert_eq!(read(&p.mode), Mode::Watch);
        fs::write(&p.mode, "garbage").unwrap();
        assert_eq!(read(&p.mode), Mode::Hold);
        assert_eq!(Mode::parse(" hold\n"), Some(Mode::Hold));
        assert_eq!(Mode::parse("fix"), None);
    }
}
