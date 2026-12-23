//! Files the user allowed after a false alarm, by content (SHA-256): moving or
//! renaming keeps the permission, changing one byte loses it.

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

/// Reads with positions, so the offset of a shared file handle never moves.
pub fn sha256(file: &File) -> io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut at = 0u64;
    loop {
        let n = file.read_at(&mut buf, at)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        at += n as u64;
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub fn read(path: &Path) -> BTreeSet<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_string)
        .collect()
}

/// Adds or removes one sum. Readable by root only: it says what is let through.
pub fn set(path: &Path, sum: &str, allow: bool) -> io::Result<()> {
    let mut all = read(path);
    if allow {
        all.insert(sum.to_string());
    } else {
        all.remove(sum);
    }
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
    for s in &all {
        writeln!(f, "{s}")?;
    }
    f.sync_all()?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;

    #[test]
    fn sums_and_list() {
        let p = Paths::temp("allow");
        fs::write(&p.state, "abc").unwrap();
        let sum = sha256(&File::open(&p.state).unwrap()).unwrap();
        assert_eq!(sum, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(read(&p.allowed).is_empty());
        set(&p.allowed, &sum, true).unwrap();
        set(&p.allowed, &sum, true).unwrap();
        assert!(read(&p.allowed).contains(&sum));
        set(&p.allowed, &sum, false).unwrap();
        assert!(read(&p.allowed).is_empty());
        fs::write(&p.allowed, "not a sum\n").unwrap();
        assert!(read(&p.allowed).is_empty());
    }
}
