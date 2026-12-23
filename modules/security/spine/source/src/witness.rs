//! Witnesses: independent opinions about one file. SPINE is the judge, a
//! scanner is only a witness. There are two: ClamAV (here) and the list of
//! malware addresses (`urls.rs`). The next ones only have to implement `Witness`
//! and join the list in `gate.rs`.

use crate::grade;
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Opinion {
    Clean,
    Bad { name: String, grade: &'static str, kind: &'static str },
    /// Could not look at it (scanner starting, too slow, unreadable).
    NoAnswer(String),
}

pub trait Witness: Send + Sync {
    fn name(&self) -> &'static str;
    /// Quick check: would it answer now?
    fn ready(&self) -> bool;
    fn examine(&self, file: &File, timeout: Duration) -> Opinion;
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Verdict {
    Clean,
    Bad { says: Vec<(String, String)>, grade: &'static str, kind: String },
    /// Nobody called it bad, but somebody did not answer: never remembered.
    Unknown(String),
}

/// The worst grade counts; a second witness that agrees makes it one step worse.
pub fn judge(opinions: Vec<(&'static str, Opinion)>) -> Verdict {
    let mut says = Vec::new();
    let (mut worst, mut worst_kind) = ("info", String::new());
    let mut silent = None;
    for (who, o) in opinions {
        match o {
            Opinion::Clean => {}
            Opinion::NoAnswer(why) => silent = Some(format!("{who}: {why}")),
            Opinion::Bad { name, grade: g, kind } => {
                if says.is_empty() || grade::rank(g) > grade::rank(worst) {
                    (worst, worst_kind) = (g, kind.to_string());
                }
                says.push((who.to_string(), name));
            }
        }
    }
    if !says.is_empty() {
        let grade = if says.len() > 1 { grade::raise(worst) } else { worst };
        return Verdict::Bad { says, grade, kind: worst_kind };
    }
    silent.map_or(Verdict::Clean, Verdict::Unknown)
}

/// ClamAV through clamd's local socket. The open file itself is handed over
/// (FILDES), so clamd needs no permission to read the user's files, and what is
/// scanned is exactly what the program is about to get.
pub struct ClamAv {
    pub socket: PathBuf,
}

impl ClamAv {
    fn connect(&self, timeout: Duration) -> io::Result<UnixStream> {
        let s = UnixStream::connect(&self.socket)?;
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))?;
        Ok(s)
    }

    fn reply(mut s: UnixStream) -> io::Result<String> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = s.read(&mut buf)?;
            out.extend_from_slice(&buf[..n]);
            if n == 0 || out.contains(&0) || out.len() > 65_536 {
                break;
            }
        }
        let end = out.iter().position(|&b| b == 0).unwrap_or(out.len());
        Ok(String::from_utf8_lossy(&out[..end]).trim().to_string())
    }

    /// Engine and signature version; changes when new signatures are loaded.
    pub fn version(&self) -> Option<String> {
        let mut s = self.connect(Duration::from_secs(2)).ok()?;
        s.write_all(b"zVERSION\0").ok()?;
        Self::reply(s).ok().filter(|v| !v.is_empty())
    }

    fn scan(&self, file: &File, timeout: Duration) -> io::Result<String> {
        let mut s = self.connect(timeout)?;
        s.write_all(b"zFILDES\0")?;
        send_fd(&s, file)?;
        Self::reply(s)
    }
}

/// Hands an open file to the other end of a local socket (SCM_RIGHTS).
fn send_fd(s: &UnixStream, file: &File) -> io::Result<()> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let mut control = [0u64; 4]; // aligned for cmsghdr
    let fd = file.as_raw_fd();
    let fd_len = mem::size_of::<libc::c_int>() as libc::c_uint;
    // SAFETY: msghdr is plain data; every pointer in it refers to a local that
    // outlives the call, and `control` is larger than CMSG_SPACE(one fd) = 24.
    let sent = unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(fd_len) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(fd_len) as _;
        libc::CMSG_DATA(c).cast::<libc::c_int>().write_unaligned(fd);
        libc::sendmsg(s.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// "fd[10]: OK", "/path: Win.Trojan.X-1 FOUND", "...: message ERROR"
pub fn read_reply(r: &str) -> Opinion {
    if let Some(head) = r.strip_suffix(" FOUND") {
        let name = head.rsplit_once(": ").map_or(head, |(_, n)| n).to_string();
        let (grade, kind) = grade::of_signature(&name);
        return Opinion::Bad { name, grade, kind };
    }
    if r.ends_with(": OK") {
        return Opinion::Clean;
    }
    Opinion::NoAnswer(if r.is_empty() { "empty reply".into() } else { r.to_string() })
}

impl Witness for ClamAv {
    fn name(&self) -> &'static str {
        "ClamAV"
    }

    fn ready(&self) -> bool {
        let ping = || -> io::Result<String> {
            let mut s = self.connect(Duration::from_secs(2))?;
            s.write_all(b"zPING\0")?;
            Self::reply(s)
        };
        ping().is_ok_and(|r| r == "PONG")
    }

    fn examine(&self, file: &File, timeout: Duration) -> Opinion {
        match self.scan(file, timeout) {
            Ok(r) => read_reply(&r),
            Err(e) => Opinion::NoAnswer(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bad(grade: &'static str) -> Opinion {
        Opinion::Bad { name: "X".into(), grade, kind: "k" }
    }

    #[test]
    fn reads_clamd_replies() {
        assert_eq!(read_reply("fd[10]: OK"), Opinion::Clean);
        match read_reply("/home/x/a: b.exe: Win.Ransomware.Z-1 FOUND") {
            Opinion::Bad { name, grade, .. } => assert_eq!((name.as_str(), grade), ("Win.Ransomware.Z-1", "high")),
            o => panic!("{o:?}"),
        }
        assert!(matches!(read_reply("fd[10]: Can't read file ERROR"), Opinion::NoAnswer(_)));
        assert!(matches!(read_reply(""), Opinion::NoAnswer(_)));
        // A file named "x: OK" cannot talk itself clean.
        assert!(matches!(read_reply("/d/x: OK: Win.Trojan.A FOUND"), Opinion::Bad { .. }));
    }

    #[test]
    fn judges_several_witnesses() {
        assert_eq!(judge(vec![("A", Opinion::Clean)]), Verdict::Clean);
        assert!(matches!(judge(vec![("A", bad("medium")), ("B", Opinion::Clean)]),
            Verdict::Bad { grade: "medium", .. }));
        assert!(matches!(judge(vec![("A", bad("medium")), ("B", bad("low"))]),
            Verdict::Bad { grade: "high", .. }));
        assert!(matches!(judge(vec![("A", Opinion::Clean), ("B", Opinion::NoAnswer("slow".into()))]),
            Verdict::Unknown(_)));
        // Silence of one witness does not excuse what another one saw.
        assert!(matches!(judge(vec![("A", Opinion::NoAnswer("slow".into())), ("B", bad("high"))]),
            Verdict::Bad { grade: "high", .. }));
    }
}
