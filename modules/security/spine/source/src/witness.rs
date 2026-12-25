//! Witnesses: independent opinions about one file. SPINE is the judge, a
//! scanner is only a witness: ClamAV (here), the list of malware addresses
//! (`urls.rs`), YARA (`yara.rs`) and SPINE's own look (`look.rs`). The next ones
//! only have to implement `Witness` and join the list in `gate.rs`.

use crate::grade;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::mem;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The same content at the same place; any write changes the times.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Key {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Key {
    pub fn of(m: &fs::Metadata) -> Key {
        Key {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

/// Where an open file is right now, "" if that is unknown.
pub fn path_of(file: &File) -> String {
    fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string())
        .unwrap_or_default()
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Opinion {
    Clean,
    Bad { name: String, grade: &'static str, kind: &'static str },
    /// Only suspicious: worth telling, never a reason to refuse the file.
    Odd { name: String, grade: &'static str, kind: &'static str },
    /// Read, but nobody can see what is in it: encrypted, or packed.
    Closed(String),
    /// Could not look at it (scanner starting, too slow, unreadable).
    NoAnswer(String),
}

pub trait Witness: Send + Sync {
    fn name(&self) -> &'static str;
    /// Quick check: would it answer now?
    fn ready(&self) -> bool;
    /// Slow ones are asked at the same time, in threads of their own.
    fn slow(&self) -> bool {
        false
    }
    fn examine(&self, file: &File, timeout: Duration) -> Opinion;
    /// The same without any help from before, and silence is not "clean" (PANIC).
    fn strictly(&self, file: &File, timeout: Duration) -> Opinion {
        self.examine(file, timeout)
    }
    /// Does it see more in a big program or archive if it gets all of it?
    fn whole(&self) -> bool {
        false
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Verdict {
    Clean,
    Bad { says: Vec<(String, String)>, grade: &'static str, kind: String },
    /// Nobody called it bad, but somebody finds it odd.
    Odd { says: Vec<(String, String)>, grade: &'static str, kind: String },
    /// Nobody found anything, but there is something nobody can look into.
    Closed(String),
    /// Nobody called it bad, but somebody did not answer: never remembered.
    Unknown(String),
}

/// The worst grade counts; a second witness that calls it bad as well makes it
/// one step worse. What is only odd is mentioned, but decides nothing.
pub fn judge(opinions: Vec<(&'static str, Opinion)>) -> Verdict {
    let (mut bad, mut odd) = (Group::default(), Group::default());
    let (mut silent, mut closed) = (None, None);
    for (who, o) in opinions {
        match o {
            Opinion::Clean => {}
            Opinion::Closed(why) => closed = Some(format!("{who}: {why}")),
            Opinion::NoAnswer(why) => silent = Some(format!("{who}: {why}")),
            Opinion::Bad { name, grade, kind } => bad.add(who, name, grade, kind),
            Opinion::Odd { name, grade, kind } => odd.add(who, name, grade, kind),
        }
    }
    if !bad.says.is_empty() {
        let grade = if bad.says.len() > 1 { grade::raise(bad.grade) } else { bad.grade };
        bad.says.append(&mut odd.says);
        return Verdict::Bad { says: bad.says, grade, kind: bad.kind.into() };
    }
    match silent {
        Some(why) => Verdict::Unknown(why),
        None if !odd.says.is_empty() => Verdict::Odd { says: odd.says, grade: odd.grade, kind: odd.kind.into() },
        None => closed.map_or(Verdict::Clean, Verdict::Closed),
    }
}

/// Opinions of one sort, with the worst grade among them and what it was for.
#[derive(Default)]
struct Group {
    says: Vec<(String, String)>,
    grade: &'static str,
    kind: &'static str,
}

impl Group {
    fn add(&mut self, who: &str, name: String, grade: &'static str, kind: &'static str) {
        if self.says.is_empty() || grade::rank(grade) > grade::rank(self.grade) {
            (self.grade, self.kind) = (grade, kind);
        }
        self.says.push((who.to_string(), name));
    }
}

fn connect(socket: &Path, timeout: Duration) -> io::Result<UnixStream> {
    let s = UnixStream::connect(socket)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    Ok(s)
}

/// Asks a scanner behind a local socket: the command, then the open file if
/// there is one. The answer ends with a zero byte.
pub fn ask(socket: &Path, command: &[u8], file: Option<&File>, timeout: Duration) -> io::Result<String> {
    let mut s = connect(socket, timeout)?;
    s.write_all(command)?;
    if let Some(f) = file {
        send_fd(&s, f)?;
    }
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

/// ClamAV through clamd's local socket. The open file itself is handed over
/// (FILDES), so clamd needs no permission to read the user's files, and what is
/// scanned is exactly what the program is about to get.
pub struct ClamAv {
    pub socket: PathBuf,
}

impl ClamAv {
    /// Engine and signature version; changes when new signatures are loaded.
    pub fn version(&self) -> Option<String> {
        ask(&self.socket, b"zVERSION\0", None, Duration::from_secs(2)).ok().filter(|v| !v.is_empty())
    }
}

/// Hands an open file to the other end of a local socket (SCM_RIGHTS).
pub fn send_fd(s: &UnixStream, file: &File) -> io::Result<()> {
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

/// ClamAV reports these like a virus, but they only say that it could not look
/// inside (AlertEncrypted, AlertExceedsMax in scanning.nix).
pub fn cannot_see(signature: &str) -> Option<&'static str> {
    if signature.starts_with("Heuristics.Encrypted.") {
        Some("encrypted")
    } else if signature.starts_with("Heuristics.Limits.Exceeded") {
        Some("more in it than can be unpacked")
    } else {
        None
    }
}

/// "fd[10]: OK", "/path: Win.Trojan.X-1 FOUND", "...: message ERROR"
pub fn read_reply(r: &str) -> Opinion {
    if let Some(head) = r.strip_suffix(" FOUND") {
        let name = head.rsplit_once(": ").map_or(head, |(_, n)| n).to_string();
        if let Some(why) = cannot_see(&name) {
            return Opinion::Closed(why.into());
        }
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
        ask(&self.socket, b"zPING\0", None, Duration::from_secs(2)).is_ok_and(|r| r == "PONG")
    }

    fn slow(&self) -> bool {
        true
    }

    fn whole(&self) -> bool {
        true
    }

    fn examine(&self, file: &File, timeout: Duration) -> Opinion {
        match ask(&self.socket, b"zFILDES\0", Some(file), timeout) {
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
        assert_eq!(read_reply("fd[9]: Heuristics.Encrypted.Zip FOUND"), Opinion::Closed("encrypted".into()));
        assert!(matches!(read_reply("fd[9]: Heuristics.Limits.Exceeded.MaxFiles FOUND"), Opinion::Closed(_)));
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
        // Odd things never refuse a file and never make a virus worse.
        let odd = || Opinion::Odd { name: "Y".into(), grade: "medium", kind: "o" };
        assert!(matches!(judge(vec![("A", Opinion::Clean), ("B", odd())]), Verdict::Odd { grade: "medium", .. }));
        assert!(matches!(judge(vec![("A", Opinion::NoAnswer("slow".into())), ("B", odd())]), Verdict::Unknown(_)));
        match judge(vec![("B", odd()), ("A", bad("low"))]) {
            Verdict::Bad { grade: "low", says, kind } => assert_eq!((says.len(), says[0].0.as_str(), kind.as_str()), (2, "A", "k")),
            v => panic!("{v:?}"),
        }
        // What nobody can look into is not clean, but the least of all worries.
        let closed = || Opinion::Closed("encrypted".into());
        assert_eq!(judge(vec![("A", closed()), ("B", Opinion::Clean)]), Verdict::Closed("A: encrypted".into()));
        assert!(matches!(judge(vec![("A", closed()), ("B", odd())]), Verdict::Odd { .. }));
        assert!(matches!(judge(vec![("A", closed()), ("B", Opinion::NoAnswer("slow".into()))]), Verdict::Unknown(_)));
        // Silence of one witness does not excuse what another one saw.
        assert!(matches!(judge(vec![("A", Opinion::NoAnswer("slow".into())), ("B", bad("high"))]),
            Verdict::Bad { grade: "high", .. }));
    }
}
