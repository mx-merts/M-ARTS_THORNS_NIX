//! Is a package in the Nix store still what Nix has built?
//!
//! Nix has written down a fingerprint (SHA-256) of every package. It is made of the
//! "archive" of the package: all names, links, contents and "may it run", in a fixed
//! order. This reads the package the same way and compares.
//!
//! `nix-store --verify-path` does the same, but through the service of Nix, which only
//! gets the disk when nobody else wants it (nix-settings.nix): 64 packages took 3 s,
//! and 18 s while a big file was read next to them (25 Dec 2026).

use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Text and files are written with their length, and filled up to eight bytes.
fn text(h: &mut Sha256, s: &[u8]) {
    h.update((s.len() as u64).to_le_bytes());
    h.update(s);
    h.update(&[0u8; 8][..s.len().wrapping_neg() % 8]);
}

fn node(h: &mut Sha256, path: &Path, go_on: &dyn Fn() -> bool, data: &mut [u8]) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    text(h, b"(");
    text(h, b"type");
    if m.is_symlink() {
        text(h, b"symlink");
        text(h, b"target");
        text(h, fs::read_link(path)?.as_os_str().as_bytes());
    } else if m.is_dir() {
        text(h, b"directory");
        let mut names = fs::read_dir(path)?.map(|e| e.map(|e| e.file_name())).collect::<io::Result<Vec<_>>>()?;
        names.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        for n in names {
            for s in [&b"entry"[..], b"(", b"name", n.as_bytes(), b"node"] {
                text(h, s);
            }
            node(h, &path.join(&n), go_on, data)?;
            text(h, b")");
        }
    } else if m.is_file() {
        text(h, b"regular");
        if m.permissions().mode() & 0o100 != 0 {
            text(h, b"executable");
            text(h, b"");
        }
        text(h, b"contents");
        h.update(m.size().to_le_bytes());
        let (mut f, mut left) = (File::open(path)?, m.size());
        while left > 0 {
            if !go_on() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let most = data.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            match f.read(&mut data[..most])? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                n => {
                    h.update(&data[..n]);
                    left -= n as u64;
                }
            }
        }
        h.update(&[0u8; 8][..(m.size() as usize).wrapping_neg() % 8]);
    } else {
        return Err(io::Error::other("it holds something that is no file"));
    }
    text(h, b")");
    Ok(())
}

/// The way Nix writes a fingerprint: 32 letters, from behind.
fn letters(hash: &[u8]) -> String {
    const ALL: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";
    let bit = |i: usize| hash.get(i / 8).is_some_and(|b| b >> (i % 8) & 1 == 1);
    (0..(hash.len() * 8).div_ceil(5)).rev().map(|n| ALL[(0..5).filter(|b| bit(n * 5 + b)).map(|b| 1 << b).sum::<usize>()] as char).collect()
}

/// "sha256:0ip26j2h11n1kgkz36rl4akv694yz65hr72q4kv4b3lxcbi65b3p"
pub fn fingerprint(path: &Path, go_on: &dyn Fn() -> bool) -> io::Result<String> {
    let mut h = Sha256::new();
    text(&mut h, b"nix-archive-1");
    node(&mut h, path, go_on, &mut vec![0u8; 256 << 10])?;
    Ok(format!("sha256:{}", letters(&h.finalize())))
}

/// What Nix has written down, in the same order. All of them or nothing.
pub fn written_down(list: &[&PathBuf]) -> Result<Vec<String>, String> {
    let out = Command::new("nix-store").args(["--query", "--hash"]).args(list).stdin(Stdio::null()).output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).lines().last().unwrap_or("Nix does not know it").trim().to_string());
    }
    let all: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(|l| l.trim().to_string()).collect();
    if all.len() == list.len() && all.iter().all(|l| l.starts_with("sha256:")) { Ok(all) } else { Err("Nix gave an answer nobody understands".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;

    #[test]
    fn writes_fingerprints_like_nix() {
        // nix-hash --type sha256 --to-base32 <sha256 of nothing>
        assert_eq!(letters(&Sha256::digest(b"")), "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73");
        // A folder with a program, a link and a folder in it; the value comes from
        // nix-store --dump | sha256sum.
        let p = Paths::temp("nar");
        let top = p.quarantine.join("x");
        fs::create_dir_all(top.join("b dir")).unwrap();
        fs::write(top.join("a"), "hello world\n").unwrap();
        fs::set_permissions(top.join("a"), fs::Permissions::from_mode(0o555)).unwrap();
        fs::write(top.join("b dir/empty"), "").unwrap();
        fs::write(top.join("b dir/Z"), "12345678").unwrap();
        std::os::unix::fs::symlink("../a", top.join("b dir/link")).unwrap();
        let now = fingerprint(&top, &|| true).unwrap();
        assert_eq!(now, "sha256:14l7nnzkj081dhqw2dxcgyygikf9hk6hz8f0jfifl4v7k8vkqbqv");
        // The smallest change counts.
        fs::set_permissions(top.join("a"), fs::Permissions::from_mode(0o644)).unwrap();
        assert_ne!(fingerprint(&top, &|| true).unwrap(), now);
        assert!(fingerprint(&top, &|| false).is_err());
        assert!(fingerprint(&top.join("nothing"), &|| true).is_err());
    }
}
