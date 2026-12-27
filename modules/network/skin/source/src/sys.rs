//! System access: files, external commands with time limits, time.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Every path SKIN touches goes through `p()`. SKIN_ROOT (tests only) points
/// it at a fake tree instead of "/".
fn root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| match env::var_os("SKIN_ROOT") {
        Some(r) if !r.is_empty() => PathBuf::from(r),
        _ => PathBuf::from("/"),
    })
}

pub fn p(path: &str) -> PathBuf {
    root().join(path.trim_start_matches('/'))
}

/// File contents without surrounding whitespace; None if missing or empty.
pub fn read(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// Writes through a PID-unique temporary file, so concurrent writers never
/// clobber each other and a reader never sees half a file.
pub fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, text).map_err(|e| e.to_string())?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

/// Exclusive lock file (flock), released automatically when dropped.
pub struct Lock {
    _file: fs::File,
}

fn open_lock(path: &Path) -> Result<fs::File, String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|e| e.to_string())
}

/// Acquires an exclusive flock on `path`, blocking until available.
pub fn lock_exclusive(path: &Path) -> Result<Lock, String> {
    let file = open_lock(path)?;
    file.lock().map_err(|e| e.to_string())?;
    Ok(Lock { _file: file })
}

/// Tries to acquire an exclusive flock without blocking. Returns Ok(None) if
/// another process currently holds the lock.
pub fn try_lock_exclusive(path: &Path) -> Result<Option<Lock>, String> {
    let file = open_lock(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(Lock { _file: file })),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => Err(e.to_string()),
    }
}

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Runs a command and returns its stdout. Gives up after `secs` seconds:
/// no step of SKIN may hang.
pub fn run(cmd: &str, args: &[&str], secs: u64) -> Result<String, String> {
    run_input(cmd, args, None, secs)
}

/// Same as `run`, with text fed to the command's stdin (nft -f -).
pub fn run_input(cmd: &str, args: &[&str], input: Option<&str>, secs: u64) -> Result<String, String> {
    let mut child = Command::new(cmd)
        .args(args)
        // systemd gives skin-watch RUNTIME_DIRECTORY=/run/skin (and
        // STATE_DIRECTORY). warp-cli reads RUNTIME_DIRECTORY as the place of
        // warp-svc's socket and then cannot find the daemon: keep them away
        // from every command SKIN runs.
        .env_remove("RUNTIME_DIRECTORY")
        .env_remove("STATE_DIRECTORY")
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{cmd}: {e}"))?;
    // Read while it runs: a pipe holds 64 KB, and a program that cannot write waits for ever.
    fn reader(from: Option<impl std::io::Read + Send + 'static>) -> thread::JoinHandle<Vec<u8>> {
        thread::spawn(move || {
            let mut all = Vec::new();
            if let Some(mut f) = from {
                let _ = f.read_to_end(&mut all);
            }
            all
        })
    }
    let (out, err) = (reader(child.stdout.take()), reader(child.stderr.take()));
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        use std::io::Write;
        let _ = stdin.write_all(text.as_bytes());
    }
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() > Duration::from_secs(secs) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("no answer in {secs}s"));
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(e.to_string()),
        }
    };
    let stdout = String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned();
    if status.success() {
        Ok(stdout)
    } else {
        let err = String::from_utf8_lossy(&err.join().unwrap_or_default()).trim().lines().last().unwrap_or("").to_string();
        Err(if err.is_empty() { format!("{cmd} failed") } else { err })
    }
}

pub fn sleep_ms(ms: u64) {
    thread::sleep(Duration::from_millis(ms));
}

pub fn millis() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// 133 -> "02:13", 3725 -> "1h 02m", 180000 -> "2d 02h".
pub fn duration(secs: u64) -> String {
    match secs {
        0..3600 => format!("{:02}:{:02}", secs / 60, secs % 60),
        3600..86400 => format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60),
        _ => format!("{}d {:02}h", secs / 86400, (secs % 86400) / 3600),
    }
}

/// (year, day of the year, "08:42", "26 Dec") in local time.
fn local(epoch: u64) -> (i32, i32, String, String) {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    // SAFETY: localtime_r fills the struct that belongs to us; the pointers are valid.
    let t = unsafe {
        let (mut t, at): (libc::tm, _) = (std::mem::zeroed(), epoch as libc::time_t);
        libc::localtime_r(&at, &mut t);
        t
    };
    let month = MONTHS.get(t.tm_mon as usize).copied().unwrap_or("?");
    (t.tm_year, t.tm_yday, format!("{:02}:{:02}", t.tm_hour, t.tm_min), format!("{:02} {month}", t.tm_mday))
}

/// "08:42".
pub fn clock(epoch: u64) -> String {
    local(epoch).2
}

/// "08:42:07".
pub fn clock_s(epoch: u64) -> String {
    format!("{}:{:02}", clock(epoch), epoch % 60)
}

/// "26 Dec", or nothing for today.
pub fn day(epoch: u64) -> String {
    let (at, today) = (local(epoch), local(now()));
    if (at.0, at.1) == (today.0, today.1) { String::new() } else { at.3 }
}

/// Text from outside (names of networks and programs) without what a terminal would obey.
pub fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control() && !('\u{202a}'..='\u{202e}').contains(c) && !('\u{2066}'..='\u{2069}').contains(c)).collect()
}

/// "root", "m-arts"; the number if nobody has it.
pub fn user_name(uid: u32) -> String {
    let all = fs::read_to_string(p("/etc/passwd")).unwrap_or_default();
    let found = all.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f.get(2).is_some_and(|n| *n == uid.to_string()));
    found.map(|f| printable(f[0])).unwrap_or_else(|| uid.to_string())
}

/// The number of a user, if there is one of that name.
pub fn user_id(name: &str) -> Option<u32> {
    let all = fs::read_to_string(p("/etc/passwd")).unwrap_or_default();
    all.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f[0] == name)?.get(2)?.parse().ok()
}

/// Tells systemd the service is ready (Type=notify). Silent if not started
/// by systemd. Abstract sockets start with '@'.
pub fn notify_ready() {
    use std::os::unix::net::UnixDatagram;
    let Some(path) = env::var_os("NOTIFY_SOCKET") else { return };
    let Ok(sock) = UnixDatagram::unbound() else { return };
    let path = path.to_string_lossy().into_owned();
    if let Some(name) = path.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(name) {
            let _ = sock.send_to_addr(b"READY=1", &addr);
        }
    } else {
        let _ = sock.send_to(b"READY=1", &path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(duration(133), "02:13");
        assert_eq!(duration(180_000), "2d 02h");
        assert_eq!(duration(600), "10:00");
        assert_eq!(duration(3725), "1h 02m");
    }

    #[test]
    fn a_name_cannot_move_the_cursor() {
        assert_eq!(printable("Caf\u{e9}\x1b[2J\u{202e}x\n"), "Caf\u{e9}[2Jx");
        assert_eq!(clock_s(7).len(), 8);
        assert!(!day(86_400 * 3).is_empty() && day(now()).is_empty());
    }

    #[test]
    fn atomic_write_and_flock_work() {
        let dir = env::temp_dir().join(format!("skin-sys-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("state");
        write_atomic(&file, "hello").unwrap();
        assert_eq!(read(&file).as_deref(), Some("hello"));

        let lock = dir.join("lock");
        let held = lock_exclusive(&lock).unwrap();
        assert!(try_lock_exclusive(&lock).unwrap().is_none());
        drop(held);
        let again = try_lock_exclusive(&lock).unwrap();
        assert!(again.is_some());
        drop(again);
        let _ = fs::remove_dir_all(&dir);
    }
}
