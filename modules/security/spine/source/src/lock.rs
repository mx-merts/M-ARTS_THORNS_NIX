//! Locks: one file that no program may open, wherever it lies, in every mode. It stays
//! where it is and as it is; only the gate says no. Whoever scans (VEIN) or the user
//! (`SPINE LOCK`) sets a lock, and only UNLOCK or ALLOW takes it off again.
//!
//! The list is on the disk, and the gate looks at it once a second: a restart changes
//! nothing. A lock follows the file and not its name. After a restart it is the same
//! file if its number and the time of its birth are the same, even if something wrote
//! into it; or if the content is the same, when it was copied back.
//!
//! Not stopped: root reading it (the scanners do), a program that had it open before,
//! and the seconds in which the gate itself is started again.

use crate::allow;
use crate::util;
use serde_json::{json, Value};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Which file it is, as long as this boot lasts (the number of a disk can change).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Id {
    dev: u64,
    ino: u64,
    born: u64,
}

/// In microseconds; 0 = this file system does not say.
fn born(m: &Metadata) -> u64 {
    m.created().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_micros() as u64)
}

impl Id {
    pub fn of(m: &Metadata) -> Id {
        Id { dev: m.dev(), ino: m.ino(), born: born(m) }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Lock {
    pub path: PathBuf,
    pub sha256: String,
    /// In plain words: what a scanner said, or that it was the user.
    pub why: String,
    /// Number in the book THREATS, 0 = none.
    pub id: u64,
    pub at: u64,
    ino: u64,
    born: u64,
    size: u64,
}

impl Lock {
    fn to_json(&self) -> Value {
        json!({
            "path": self.path.to_string_lossy(), "sha256": self.sha256, "why": self.why, "id": self.id, "at": self.at,
            "ino": self.ino, "born": self.born, "size": self.size,
        })
    }

    fn parse(v: &Value) -> Option<Lock> {
        let text = |k: &str| v[k].as_str().map(str::to_string);
        let number = |k: &str| v[k].as_u64();
        Some(Lock {
            path: text("path")?.into(),
            sha256: text("sha256")?,
            why: text("why").unwrap_or_default(),
            id: number("id").unwrap_or(0),
            at: number("at").unwrap_or(0),
            ino: number("ino")?,
            born: number("born").unwrap_or(0),
            size: number("size")?,
        })
    }

    /// Is this open file the one that was locked?
    pub fn fits(&self, file: &File, m: &Metadata) -> bool {
        if self.born != 0 && (self.ino, self.born) == (m.ino(), born(m)) {
            return true;
        }
        m.size() == self.size && allow::sha256(file).is_ok_and(|s| s == self.sha256)
    }
}

/// Opens a file only if it is an ordinary one: no link, no device.
pub fn open(path: &Path) -> io::Result<(File, Metadata)> {
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
    let file = OpenOptions::new().read(true).custom_flags(flags).open(path)?;
    let m = file.metadata()?;
    if !m.is_file() || m.size() == 0 {
        return Err(io::Error::other("not a file with something in it"));
    }
    Ok((file, m))
}

pub fn read(list: &Path) -> Vec<Lock> {
    let v: Value = fs::read(list).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
    v.as_array().into_iter().flatten().filter_map(Lock::parse).collect()
}

/// One writer at a time; the lock of the operating system goes with the open file.
fn change(list: &Path, with: impl FnOnce(&mut Vec<Lock>)) -> io::Result<()> {
    let turn = OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(list.with_extension("turn"))?;
    // SAFETY: a descriptor we own; waits until the other writer is done.
    if unsafe { libc::flock(turn.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // An unreadable list must not turn into an empty one.
    if fs::read(list).is_ok_and(|b| !serde_json::from_slice::<Value>(&b).is_ok_and(|v| v.is_array())) {
        return Err(io::Error::other(format!("{} is damaged", list.display())));
    }
    let mut all = read(list);
    with(&mut all);
    let tmp = list.with_extension("tmp");
    let mut f = OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(Value::Array(all.iter().map(Lock::to_json).collect()).to_string().as_bytes())?;
    f.sync_all()?;
    fs::rename(&tmp, list)
}

/// Locks this open file. `sha256`: if somebody knows it already.
pub fn add(list: &Path, path: &Path, file: &File, sha256: Option<String>, why: &str, id: u64) -> io::Result<Lock> {
    let m = file.metadata()?;
    let sha256 = sha256.map_or_else(|| allow::sha256(file), Ok)?;
    let new = Lock { path: path.into(), sha256, why: why.into(), id, at: util::now(), ino: m.ino(), born: born(&m), size: m.size() };
    let kept = new.clone();
    change(list, |all| {
        all.retain(|l| l.path != new.path);
        all.push(new);
    })?;
    Ok(kept)
}

/// False = it was not locked.
pub fn remove(list: &Path, path: &Path) -> io::Result<bool> {
    if !read(list).iter().any(|l| l.path == path) {
        return Ok(false);
    }
    change(list, |all| all.retain(|l| l.path != path))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;

    #[test]
    fn a_lock_knows_its_file_again() {
        let p = Paths::temp("lock");
        let (a, b) = (p.quarantine.with_extension("a"), p.quarantine.with_extension("b"));
        fs::write(&a, "bad thing").unwrap();
        let (file, m) = open(&a).unwrap();
        let l = add(&p.locked, &a, &file, None, "test", 7).unwrap();
        assert_eq!(read(&p.locked), vec![l.clone()]);
        assert!(l.fits(&file, &m));

        // The same file with another name, and written to.
        fs::rename(&a, &b).unwrap();
        OpenOptions::new().append(true).open(&b).unwrap().write_all(b"!").unwrap();
        let (file, m) = open(&b).unwrap();
        assert_eq!(l.fits(&file, &m), l.born != 0);

        // Another file in its place: only the same content counts.
        fs::write(&a, "good thing").unwrap();
        let (file, m) = open(&a).unwrap();
        assert!(!l.fits(&file, &m));
        fs::write(&a, "bad thing").unwrap();
        let (file, m) = open(&a).unwrap();
        assert!(l.fits(&file, &m));
    }

    #[test]
    fn the_list_changes_only_as_asked() {
        let p = Paths::temp("locks");
        let (a, b) = (p.quarantine.with_extension("a"), p.quarantine.with_extension("b"));
        for f in [&a, &b] {
            fs::write(f, "x").unwrap();
            add(&p.locked, f, &open(f).unwrap().0, Some("0".repeat(64)), "w", 0).unwrap();
        }
        add(&p.locked, &a, &open(&a).unwrap().0, None, "again", 0).unwrap();
        assert_eq!(read(&p.locked).len(), 2);
        assert!(remove(&p.locked, &a).unwrap() && !remove(&p.locked, &a).unwrap());
        assert_eq!(read(&p.locked).iter().map(|l| l.path.clone()).collect::<Vec<_>>(), vec![b.clone()]);
        // No links, no folders, nothing empty.
        std::os::unix::fs::symlink(&b, &a.with_extension("link")).unwrap();
        fs::write(&a, "").unwrap();
        for f in [a.with_extension("link"), a.clone(), a.parent().unwrap().to_path_buf()] {
            assert!(open(&f).is_err(), "{}", f.display());
        }
        // A damaged list is not overwritten.
        fs::write(&p.locked, "[{").unwrap();
        assert!(add(&p.locked, &b, &open(&b).unwrap().0, None, "w", 0).is_err());
        assert_eq!(fs::read_to_string(&p.locked).unwrap(), "[{");
    }
}
