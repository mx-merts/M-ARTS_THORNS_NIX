//! System access: files, external commands with time limits, time.

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Every path ZAP touches goes through `p()`. ZAP_ROOT (tests only) points
/// it at a fake tree instead of "/".
fn root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| match env::var_os("ZAP_ROOT") {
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
    // Everybody may read it, whatever the umask of root is: the screen, and zap.service,
    // which is not root.
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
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

/// The same, but waits for it `secs` seconds. None: still held, or no lock to be had.
pub fn wait_lock(path: &Path, secs: u64) -> Option<Lock> {
    let start = Instant::now();
    loop {
        match try_lock_exclusive(path) {
            Ok(Some(l)) => return Some(l),
            Ok(None) if start.elapsed() < Duration::from_secs(secs) => sleep_ms(50),
            _ => return None,
        }
    }
}

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Runs a command and returns its stdout. Gives up after `secs` seconds:
/// no step of ZAP may hang.
pub fn run(cmd: &str, args: &[&str], secs: u64) -> Result<String, String> {
    run_input(cmd, args, None, secs)
}

/// Same as `run`, with text fed to the command's stdin (nft -f -).
pub fn run_input(cmd: &str, args: &[&str], input: Option<&str>, secs: u64) -> Result<String, String> {
    let (good, stdout, err) = said(cmd, args, input, secs)?;
    if good {
        Ok(stdout)
    } else {
        let err = err.trim().lines().last().unwrap_or("").to_string();
        Err(if err.is_empty() { format!("{cmd} failed") } else { err })
    }
}

/// What a command said, even if it failed: (did it work, stdout, stderr).
pub fn said(cmd: &str, args: &[&str], input: Option<&str>, secs: u64) -> Result<(bool, String, String), String> {
    let mut child = Command::new(cmd)
        .args(args)
        // Ctrl+C is for ZAP alone: SKIN in the middle of its work, or the step that gives a
        // setting back, has to come to its end.
        .process_group(0)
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
    let text = |t: thread::JoinHandle<Vec<u8>>| String::from_utf8_lossy(&t.join().unwrap_or_default()).into_owned();
    Ok((status.success(), text(out), text(err)))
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

/// Text from outside (names of networks, answers of programs) without what a terminal would obey.
pub fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control() && !('\u{202a}'..='\u{202e}').contains(c) && !('\u{2066}'..='\u{2069}').contains(c)).collect()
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
        let dir = env::temp_dir().join(format!("zap-sys-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("state");
        write_atomic(&file, "hello").unwrap();
        assert_eq!(read(&file).as_deref(), Some("hello"));

        let lock = dir.join("lock");
        let held = try_lock_exclusive(&lock).unwrap().unwrap();
        assert!(try_lock_exclusive(&lock).unwrap().is_none());
        drop(held);
        let again = try_lock_exclusive(&lock).unwrap();
        assert!(again.is_some());
        drop(again);
        let _ = fs::remove_dir_all(&dir);
    }
}
