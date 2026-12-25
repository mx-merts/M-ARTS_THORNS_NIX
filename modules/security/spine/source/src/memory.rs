//! What was read before and found clean, so that nobody has to read it again: a
//! game of 200 GB takes an hour.
//!
//! Kept is a fingerprint of place, number, size and times of the file. Any write
//! changes the time of the last change (ctime), and that one cannot be set by a
//! program, only by moving the clock. The name does not count.
//!
//! A file on the disk is a row of records of 20 bytes: fingerprint, day. New ones
//! are added at the end, by the gate and by both scans; a record lost in between
//! only means that a file is read once more.

use crate::util;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

const RECORD: usize = 20;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct Print([u8; 16]);

impl Print {
    pub fn of(file: &File, m: &fs::Metadata) -> Print {
        Print::on(Print::disk(file, m), m)
    }

    /// The number of a disk changes from boot to boot, the one of its file system
    /// does not.
    pub fn disk(file: &File, m: &fs::Metadata) -> u64 {
        // SAFETY: a plain C struct we own; the call only writes into it.
        let mut v: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatvfs(file.as_raw_fd(), &mut v) } == 0 && v.f_fsid != 0 { v.f_fsid as u64 } else { m.dev() }
    }

    pub fn on(disk: u64, m: &fs::Metadata) -> Print {
        Print::from(&[disk, m.ino(), m.size(), m.mtime() as u64, m.mtime_nsec() as u64, m.ctime() as u64, m.ctime_nsec() as u64])
    }

    fn from(numbers: &[u64]) -> Print {
        let mut h = Sha256::new();
        numbers.iter().for_each(|n| h.update(n.to_le_bytes()));
        let mut p = [0u8; 16];
        p.copy_from_slice(&h.finalize()[..16]);
        Print(p)
    }

    pub fn to_text(self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn parse(s: &str) -> Option<Print> {
        let ok = s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit());
        let mut p = [0u8; 16];
        for (i, b) in p.iter_mut().enumerate().take_while(|_| ok) {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
        }
        ok.then_some(Print(p))
    }
}

#[derive(Default)]
struct Inner {
    seen: HashMap<Print, u32>,
    /// Inode and size of the file when it was read last.
    stamp: Option<(u64, u64)>,
    new: Vec<u8>,
}

pub struct Memory {
    path: PathBuf,
    now: Mutex<Inner>,
}

fn today() -> u32 {
    (util::now() / 86_400) as u32
}

fn records(data: &[u8]) -> impl Iterator<Item = (Print, u32)> + '_ {
    data.chunks_exact(RECORD).map(|r| {
        let (mut p, mut d) = ([0u8; 16], [0u8; 4]);
        p.copy_from_slice(&r[..16]);
        d.copy_from_slice(&r[16..]);
        (Print(p), u32::from_le_bytes(d))
    })
}

fn stamp(path: &Path) -> Option<(u64, u64)> {
    fs::metadata(path).ok().map(|m| (m.ino(), m.size()))
}

impl Memory {
    pub fn new(path: &Path) -> Memory {
        let m = Memory { path: path.into(), now: Mutex::default() };
        m.refresh();
        m
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.now.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Reads the file again if somebody else has added something.
    pub fn refresh(&self) {
        let on_disk = stamp(&self.path);
        let mut n = self.lock();
        if on_disk.is_some() && on_disk != n.stamp {
            let data = fs::read(&self.path).unwrap_or_default();
            for (p, day) in records(&data) {
                let d = n.seen.entry(p).or_default();
                *d = day.max(*d);
            }
            n.stamp = on_disk;
        }
    }

    /// Was it found clean within the last `days`?
    pub fn has(&self, p: &Print, days: u32) -> bool {
        self.lock().seen.get(p).is_some_and(|d| today().saturating_sub(*d) < days)
    }

    pub fn add(&self, p: Print) {
        let mut n = self.lock();
        let day = today();
        if n.seen.insert(p, day) != Some(day) {
            n.new.extend_from_slice(&p.0);
            n.new.extend_from_slice(&day.to_le_bytes());
        }
    }

    /// Writes down what is new.
    pub fn save(&self) -> io::Result<()> {
        let mut n = self.lock();
        if n.new.is_empty() {
            return Ok(());
        }
        let mut f = OpenOptions::new().create(true).append(true).mode(0o600).open(&self.path)?;
        // A power cut can leave half a record: go on where a whole one begins.
        let odd = f.metadata()?.len() as usize % RECORD;
        let mut data = if odd > 0 { vec![0u8; RECORD - odd] } else { Vec::new() };
        data.append(&mut n.new);
        f.write_all(&data)
    }

    /// Forgets what is older than `days`; every file once.
    pub fn tidy(&self, days: u32) -> io::Result<()> {
        self.save()?;
        self.refresh();
        let mut n = self.lock();
        n.seen.retain(|_, d| today().saturating_sub(*d) < days);
        let data: Vec<u8> = n.seen.iter().flat_map(|(p, d)| p.0.into_iter().chain(d.to_le_bytes())).collect();
        let tmp = self.path.with_extension("tmp");
        let mut f = OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
        fs::rename(&tmp, &self.path)?;
        n.stamp = stamp(&self.path);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;

    #[test]
    fn remembers_a_file_until_it_changes() {
        let p = Paths::temp("memory");
        let print = |f: &Path| {
            let f = File::open(f).unwrap();
            Print::of(&f, &f.metadata().unwrap())
        };
        fs::write(&p.state, "abc").unwrap();
        let (a, b) = (Memory::new(&p.clean_big), Memory::new(&p.clean_big));
        let first = print(&p.state);
        assert!(!a.has(&first, 30));
        a.add(first);
        a.save().unwrap();
        assert!(a.has(&first, 30) && !a.has(&first, 0) && !b.has(&first, 30));
        b.refresh();
        assert!(b.has(&first, 1));
        fs::rename(&p.state, &p.alive).unwrap(); // a new name changes ctime on some file systems
        fs::write(&p.alive, "abd").unwrap();
        assert!(!a.has(&print(&p.alive), 30));
        assert_eq!(Print::parse(&first.to_text()), Some(first));
        assert_eq!((Print::parse("xy"), Print::parse(&"é".repeat(16))), (None, None));
    }

    #[test]
    fn half_a_record_does_no_harm_and_old_ones_go() {
        let p = Paths::temp("memory2");
        let one = |n: u64| Print::from(&[n]);
        let m = Memory::new(&p.clean_big);
        m.add(one(1));
        m.save().unwrap();
        OpenOptions::new().append(true).open(&p.clean_big).unwrap().write_all(b"torn").unwrap();
        m.add(one(2));
        m.save().unwrap();
        let again = Memory::new(&p.clean_big);
        assert!(again.has(&one(1), 1) && again.has(&one(2), 1));
        again.lock().seen.insert(one(3), 5); // 1970
        again.tidy(30).unwrap();
        let last = Memory::new(&p.clean_big);
        assert!(last.has(&one(1), 1) && last.has(&one(2), 1) && last.lock().seen.len() == 2);
    }
}
