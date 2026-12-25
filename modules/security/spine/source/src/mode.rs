//! WATCH reports and lets everything pass. HOLD also refuses to open a file a
//! witness calls malware. FIX does what HOLD does and also moves what is surely
//! malware into quarantine (fix.rs). The mode is on the disk: a restart goes on with
//! the same one. A missing, unreadable or odd file means HOLD.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Title of the entry that a boot with WATCH writes.
pub const WATCHING: &str = "WATCH is on: malware is reported, but not stopped";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Watch,
    Hold,
    Fix,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s.trim().to_ascii_uppercase().as_str() {
            "WATCH" => Some(Mode::Watch),
            "HOLD" => Some(Mode::Hold),
            "FIX" => Some(Mode::Fix),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Mode::Watch => "WATCH",
            Mode::Hold => "HOLD",
            Mode::Fix => "FIX",
        }
    }

    /// Is malware blocked?
    pub fn blocks(self) -> bool {
        self != Mode::Watch
    }
}

pub fn read(path: &Path) -> Mode {
    fs::read_to_string(path).ok().and_then(|s| Mode::parse(&s)).unwrap_or(Mode::Hold)
}

pub fn write(path: &Path, mode: Mode) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = fs::File::create(&tmp)?;
    writeln!(f, "{}", mode.name())?;
    // Or a power cut could leave an empty file behind.
    f.sync_all()?;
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
        assert_eq!(Mode::parse("fix"), Some(Mode::Fix));
        assert_eq!(Mode::parse("panic"), None);
        write(&p.mode, Mode::Fix).unwrap();
        assert!(read(&p.mode) == Mode::Fix && Mode::Fix.blocks() && Mode::Hold.blocks() && !Mode::Watch.blocks());
    }
}
