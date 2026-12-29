//! `spine yara`, `yara-build` and `yara-scan`: the YARA-X engine, kept away from
//! everything else in SPINE.
//!
//! Looking at hostile files is the riskiest job of a scanner, and the loaded
//! rules need about 50 MB. So the engine runs as a service of its own
//! (yara.nix) that has no network, no rights and no access to any folder: it
//! only sees the open file the gate hands over. systemd starts it when the gate
//! connects; after a minute without work it ends, and needs no memory at all.
//!
//! The engine is the C library of the yara-x package, loaded while running.
//! That way nothing of it is compiled here, and the other parts of SPINE do not
//! even contain it.

use crate::util;
use serde_json::json;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs::{self, File};
use std::io::{self, Write};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// So many files at the same time, unless `--workers` says otherwise. The gate needs no
/// more; VEIN has an engine of its own, with as many as the processor has threads.
const WORKERS: usize = 2;
const SCAN_SECONDS: u64 = 240;
/// Big files come in pieces (scan.rs); two of this size fit into MemoryMax.
const LARGEST: u64 = 256 << 20;
/// All files that are in memory together (`--memory-mb`).
const TOGETHER: u64 = 2 * LARGEST;
/// A rule set with fewer rules than this is a broken download.
const FEWEST_RULES: usize = 1000;
/// Rules that say nothing about how sure they are count as sure (YARA Forge
/// gives every rule a score).
const NO_SCORE: i64 = 75;

const RELAXED_SYNTAX: u32 = 2;
const NO_INCLUDES: u32 = 32;

/// Rules, scanners and compilers are only passed back to the library.
type Opaque = *mut c_void;
type OnRule = extern "C" fn(*const c_void, *mut c_void);
type OnMeta = extern "C" fn(*const Meta, *mut c_void);

#[repr(C)]
struct Buffer {
    data: *mut u8,
    length: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
union MetaValue {
    int: i64,
    bytes: (usize, *const u8), // the largest variant: gives the union its size
}

#[repr(C)]
struct Meta {
    name: *const c_char,
    /// 0 = whole number
    kind: c_int,
    value: MetaValue,
}

macro_rules! library {
    ($($name:ident($($arg:ty),*) $(-> $ret:ty)?;)*) => {
        struct Lib { $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)* }

        impl Lib {
            fn open(path: &Path) -> Result<Lib, String> {
                let c = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
                // SAFETY: a NUL-terminated path; the library stays loaded.
                let lib = unsafe { libc::dlopen(c.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
                if lib.is_null() {
                    // SAFETY: dlerror describes the failure right above.
                    let why = unsafe { CStr::from_ptr(libc::dlerror()) };
                    return Err(why.to_string_lossy().into_owned());
                }
                Ok(Lib { $($name: {
                    let symbol = concat!("yrx_", stringify!($name), "\0");
                    // SAFETY: the name ends with NUL.
                    let f = unsafe { libc::dlsym(lib, symbol.as_ptr().cast()) };
                    if f.is_null() {
                        return Err(format!("{}: no {symbol}", path.display()));
                    }
                    // SAFETY: the signatures below are those of yara_x.h.
                    unsafe { mem::transmute::<*mut c_void, unsafe extern "C" fn($($arg),*) $(-> $ret)?>(f) }
                },)* })
            }
        }
    };
}

// yara_x.h of YARA-X 1.25.0. Every c_int is YRX_RESULT, 0 = success.
library! {
    last_error() -> *const c_char;
    compiler_create(u32, *mut Opaque) -> c_int;
    compiler_add_source(Opaque, *const c_char) -> c_int;
    compiler_build(Opaque) -> Opaque;
    rules_count(Opaque) -> c_int;
    rules_serialize(Opaque, *mut *mut Buffer) -> c_int;
    rules_deserialize(*const u8, usize, *mut Opaque) -> c_int;
    scanner_create(Opaque, *mut Opaque) -> c_int;
    scanner_set_timeout(Opaque, u64) -> c_int;
    scanner_fast_scan(Opaque, bool) -> c_int;
    scanner_on_matching_rule(Opaque, OnRule, *mut c_void) -> c_int;
    scanner_scan(Opaque, *const u8, usize) -> c_int;
    rule_identifier(*const c_void, *mut *const u8, *mut usize) -> c_int;
    rule_iter_metadata(*const c_void, OnMeta, *mut c_void) -> c_int;
}

impl Lib {
    fn check(&self, code: c_int) -> Result<(), String> {
        if code == 0 {
            return Ok(());
        }
        // SAFETY: valid until this thread calls the library again.
        let why = unsafe { (self.last_error)().as_ref().map(|p| CStr::from_ptr(p).to_string_lossy().into_owned()) };
        Err(why.unwrap_or_else(|| format!("YARA-X error {code}")))
    }
}

/// What a scan found, filled in by the library through `on_rule`.
struct Found<'a> {
    lib: &'a Lib,
    hits: Vec<(i64, String)>,
}

extern "C" fn on_rule(rule: *const c_void, found: *mut c_void) {
    // SAFETY: `found` is the Found that scan() registered; nobody else uses it
    // while the library is scanning.
    let found = unsafe { &mut *found.cast::<Found>() };
    let (mut name, mut len) = (null(), 0);
    let mut score = NO_SCORE;
    // SAFETY: the rule is valid during this call; the name is copied at once.
    let name = unsafe {
        if (found.lib.rule_identifier)(rule, &mut name, &mut len) != 0 || name.is_null() {
            return;
        }
        String::from_utf8_lossy(std::slice::from_raw_parts(name, len)).into_owned()
    };
    // SAFETY: on_meta writes to `score` and to nothing else.
    unsafe { (found.lib.rule_iter_metadata)(rule, on_meta, (&raw mut score).cast()) };
    found.hits.push((score, name));
}

extern "C" fn on_meta(meta: *const Meta, score: *mut c_void) {
    // SAFETY: valid during this call; `kind` says which value is stored.
    unsafe {
        if (*meta).kind == 0 && CStr::from_ptr((*meta).name).to_bytes() == b"score" {
            *score.cast::<i64>() = (*meta).value.int;
        }
    }
}

/// Compiled rules. They are never changed and never freed.
struct Rules {
    lib: Lib,
    rules: Opaque,
}

// SAFETY: YARA-X rules can be shared by scanners in several threads (yara_x.h).
unsafe impl Send for Rules {}
unsafe impl Sync for Rules {}

impl Rules {
    fn load(lib: Lib, compiled: &Path) -> Result<Rules, String> {
        let data = fs::read(compiled).map_err(|e| format!("{}: {e}", compiled.display()))?;
        let mut rules = null_mut();
        // SAFETY: pointer and length belong together; the rules are a copy.
        lib.check(unsafe { (lib.rules_deserialize)(data.as_ptr(), data.len(), &mut rules) })?;
        Ok(Rules { lib, rules })
    }
}

/// One per thread.
struct Scanner<'a> {
    rules: &'a Rules,
    scanner: Opaque,
}

impl<'a> Scanner<'a> {
    fn new(rules: &'a Rules) -> Result<Scanner<'a>, String> {
        let lib = &rules.lib;
        let mut scanner = null_mut();
        // SAFETY: the rules outlive the scanner (lifetime 'a).
        unsafe {
            lib.check((lib.scanner_create)(rules.rules, &mut scanner))?;
            lib.check((lib.scanner_set_timeout)(scanner, SCAN_SECONDS))?;
            // Whether a rule matches is enough, not how often.
            lib.check((lib.scanner_fast_scan)(scanner, true))?;
        }
        Ok(Scanner { rules, scanner })
    }

    /// (score, rule) of every rule that matches.
    fn scan(&mut self, data: &[u8]) -> Result<Vec<(i64, String)>, String> {
        let lib = &self.rules.lib;
        let mut found = Found { lib, hits: Vec::new() };
        // SAFETY: `found` and `data` outlive the scan; the callback only runs
        // inside of it.
        unsafe {
            lib.check((lib.scanner_on_matching_rule)(self.scanner, on_rule, (&raw mut found).cast()))?;
            lib.check((lib.scanner_scan)(self.scanner, data.as_ptr(), data.len()))?;
        }
        Ok(found.hits)
    }
}

/// Takes the open file the gate hands over (SCM_RIGHTS).
fn receive_file(s: &UnixStream) -> io::Result<File> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let mut control = [0u64; 4]; // aligned for cmsghdr
    // SAFETY: msghdr is plain data; every pointer in it refers to a local that
    // outlives the call. A descriptor is taken only from a complete header of
    // the right type, and it belongs to nobody else.
    unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(mem::size_of::<c_int>() as _) as _;
        if libc::recvmsg(s.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null()
            || (*c).cmsg_level != libc::SOL_SOCKET
            || (*c).cmsg_type != libc::SCM_RIGHTS
            || ((*c).cmsg_len as usize) < libc::CMSG_LEN(mem::size_of::<c_int>() as _) as usize
        {
            return Err(io::Error::other("no file came with the question"));
        }
        Ok(File::from_raw_fd(libc::CMSG_DATA(c).cast::<c_int>().read_unaligned()))
    }
}

/// The whole file. A copy and not a mapping: a file that is cut short while it
/// is mapped kills the reader.
fn read_file(file: &File) -> io::Result<Vec<u8>> {
    let m = file.metadata()?;
    if !m.is_file() || m.size() > LARGEST {
        return Err(io::Error::other("not a file of a reasonable size"));
    }
    let mut data = vec![0u8; m.size() as usize];
    let mut have = 0;
    while have < data.len() {
        match file.read_at(&mut data[have..], have as u64)? {
            0 => break,
            n => have += n,
        }
    }
    data.truncate(have);
    Ok(data)
}

/// "OK", or one "score rule" per line, or "ERROR why"; ends with a zero byte.
fn reply(result: Result<Vec<(i64, String)>, String>) -> String {
    let mut text = match result {
        Ok(hits) if hits.is_empty() => "OK".to_string(),
        Ok(hits) => hits.iter().map(|(score, rule)| format!("{score} {rule}")).collect::<Vec<_>>().join("\n"),
        Err(e) => format!("ERROR {}", e.replace('\0', "?")),
    };
    text.push('\0');
    text
}

struct Busy {
    files: usize,
    last: Instant,
}

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// How much of the files may be in memory together. With many workers the limit of the
/// service (MemoryMax) would end the engine in the middle of twelve big pieces.
struct Room {
    most: u64,
    used: Mutex<u64>,
    bell: Condvar,
}

struct Space<'a>(&'a Room, u64);

impl Room {
    fn new(most: u64) -> Room {
        Room { most, used: Mutex::new(0), bell: Condvar::new() }
    }

    /// Waits until there is space. Something bigger than all of it goes alone.
    fn take(&self, size: u64) -> Space<'_> {
        let mut used = held(&self.used);
        while *used > 0 && *used + size > self.most {
            used = self.bell.wait(used).unwrap_or_else(|p| p.into_inner());
        }
        *used += size;
        Space(self, size)
    }
}

impl Drop for Space<'_> {
    fn drop(&mut self) {
        *held(&self.0.used) -= self.1;
        self.0.bell.notify_all();
    }
}

fn serve(listener: &UnixListener, busy: &Mutex<Busy>, room: &Room, rules: &Result<Rules, String>) -> ! {
    let mut scanner = rules.as_ref().map_err(String::clone).and_then(Scanner::new);
    loop {
        let mut p = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        unsafe { libc::poll(&mut p, 1, -1) };
        // Counted while accepting: main() never ends between the two.
        let stream = {
            let mut b = held(busy);
            let Ok((s, _)) = listener.accept() else { continue }; // the other thread was faster
            b.files += 1;
            s
        };
        let answer = (|| {
            let wait = Some(Duration::from_secs(10));
            stream.set_read_timeout(wait).and_then(|()| stream.set_write_timeout(wait)).map_err(|e| e.to_string())?;
            let file = receive_file(&stream).map_err(|e| e.to_string())?;
            let _space = room.take(file.metadata().map_or(0, |m| m.size().min(LARGEST)));
            let data = read_file(&file).map_err(|e| e.to_string())?;
            scanner.as_mut().map_err(|e| e.clone())?.scan(&data)
        })();
        let _ = (&stream).write_all(reply(answer).as_bytes());
        drop(stream);
        let mut b = held(busy);
        b.files -= 1;
        b.last = Instant::now();
    }
}

/// The socket systemd holds for us (LISTEN_FDS), or one of our own for tests.
fn listener(own: Option<&Path>) -> io::Result<UnixListener> {
    let l = match own {
        Some(p) => UnixListener::bind(p)?,
        None => {
            let var = |n: &str| std::env::var(n).ok().and_then(|v| v.parse::<u32>().ok());
            if var("LISTEN_PID") != Some(std::process::id()) || var("LISTEN_FDS") != Some(1) {
                return Err(io::Error::other("started by hand? systemd starts it through spine-yara.socket"));
            }
            // SAFETY: systemd's protocol: descriptor 3 is the socket, ours alone.
            UnixListener::from(unsafe { OwnedFd::from_raw_fd(3) })
        }
    };
    l.set_nonblocking(true)?;
    Ok(l)
}

/// "--name value" pairs.
fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.chunks(2).find(|c| c[0] == name).and_then(|c| c.get(1)).map(String::as_str)
}

fn file_option(args: &[String], name: &str) -> Result<PathBuf, String> {
    option(args, name).map(PathBuf::from).ok_or_else(|| format!("{name} <file> is missing"))
}

fn finish(what: &str, r: Result<String, String>) -> i32 {
    match r {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(e) => {
            eprintln!("spine {what}: {e}");
            1
        }
    }
}

fn number(args: &[String], name: &str, otherwise: u64) -> Result<u64, String> {
    option(args, name).map_or(Ok(otherwise), |s| s.parse().ok().filter(|n| *n > 0).ok_or_else(|| format!("{name}: not a number: {s}")))
}

/// `spine yara --lib <library> --rules <compiled rules> [--workers 2] [--memory-mb 512]`
pub fn run(args: &[String]) -> i32 {
    finish("yara", work(args))
}

fn work(args: &[String]) -> Result<String, String> {
    util::return_big_buffers();
    let path = file_option(args, "--rules")?;
    let idle = option(args, "--idle").and_then(|s| s.parse().ok()).map_or(Duration::from_secs(60), Duration::from_secs);
    let workers = number(args, "--workers", WORKERS as u64)?;
    let room = Room::new(number(args, "--memory-mb", TOGETHER >> 20)? << 20);
    let listener = listener(option(args, "--socket").map(Path::new)).map_err(|e| e.to_string())?;
    let stamp = || fs::metadata(&path).ok().map(|m| (m.ino(), m.mtime(), m.mtime_nsec()));
    let loaded = stamp();
    // Without rules it still answers, so the gate hears the reason.
    let rules = Lib::open(&file_option(args, "--lib")?).and_then(|lib| Rules::load(lib, &path));
    util::give_back_memory();

    let busy = Mutex::new(Busy { files: 0, last: Instant::now() });
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| serve(&listener, &busy, &room, &rules));
        }
        loop {
            thread::sleep(Duration::from_secs(1));
            let b = held(&busy);
            if b.files == 0 && (b.last.elapsed() >= idle || stamp() != loaded) {
                // The lock is still held, so no thread can take a new question.
                // One that arrives now waits in the socket, and systemd starts
                // the next run for it.
                std::process::exit(0);
            }
        }
    })
}

/// `spine yara-build --lib <library> --source <rules.yar> --out <compiled>`:
/// compiles the rules and writes their number and date next to them (.json).
/// Old files are replaced only when everything went well.
pub fn build(args: &[String]) -> i32 {
    finish("yara-build", compile(args))
}

/// `spine yara-scan --lib <library> --rules <compiled> --file <file>`: the answer
/// for one file. The package build uses it to try the library it was given, so a
/// YARA-X that changed cannot slip in unnoticed.
pub fn scan_once(args: &[String]) -> i32 {
    let answer = || -> Result<String, String> {
        let rules = Rules::load(Lib::open(&file_option(args, "--lib")?)?, &file_option(args, "--rules")?)?;
        let data = File::open(file_option(args, "--file")?).and_then(|f| read_file(&f)).map_err(|e| e.to_string())?;
        Ok(reply(Ok(Scanner::new(&rules)?.scan(&data)?)).trim_end_matches('\0').to_string())
    };
    finish("yara-scan", answer())
}

/// YARA Forge: " * Creation Date: 2026-12-20"
fn made(source: &str) -> &str {
    source.lines().take(40).find_map(|l| l.split_once("Creation Date:")).map_or("", |(_, d)| d.trim())
}

fn compile(args: &[String]) -> Result<String, String> {
    let (from, to) = (file_option(args, "--source")?, file_option(args, "--out")?);
    let lib = Lib::open(&file_option(args, "--lib")?)?;
    let source = String::from_utf8_lossy(&fs::read(&from).map_err(|e| format!("{}: {e}", from.display()))?).into_owned();
    let date = made(&source).to_string();
    let text = CString::new(source).map_err(|e| e.to_string())?;
    let (mut compiler, mut buffer) = (null_mut(), null_mut::<Buffer>());
    // SAFETY: every object goes from one call to the next as yara_x.h asks; the
    // process ends right after, so nothing is freed by hand.
    let (count, data) = unsafe {
        lib.check((lib.compiler_create)(RELAXED_SYNTAX | NO_INCLUDES, &mut compiler))?;
        // A newer rule set can use something this YARA-X does not know. The
        // rules it understands are kept; how many is checked below.
        if let Err(e) = lib.check((lib.compiler_add_source)(compiler, text.as_ptr())) {
            eprintln!("some rules were left out: {}", e.lines().next().unwrap_or(""));
        }
        let rules = (lib.compiler_build)(compiler);
        let count = usize::try_from((lib.rules_count)(rules)).unwrap_or(0);
        lib.check((lib.rules_serialize)(rules, &mut buffer))?;
        (count, std::slice::from_raw_parts((*buffer).data, (*buffer).length))
    };
    if count < FEWEST_RULES {
        return Err(format!("only {count} rules: this is not a complete rule set"));
    }
    let info = json!({"rules": count, "made": date}).to_string();
    for (path, content) in [(to.clone(), data), (to.with_extension("json"), info.as_bytes())] {
        let tmp = path.with_extension("tmp");
        let write = || -> io::Result<()> {
            let mut f = File::create(&tmp)?;
            f.write_all(content)?;
            f.sync_all()?;
            fs::rename(&tmp, &path)
        };
        write().map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(format!("{count} rules from {date}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;
    use crate::witness::send_fd;

    #[test]
    fn a_file_travels_through_the_socket() {
        let p = Paths::temp("sendfd");
        fs::write(&p.state, b"hello").unwrap();
        let (a, b) = UnixStream::pair().unwrap();
        send_fd(&a, &File::open(&p.state).unwrap()).unwrap();
        assert_eq!(read_file(&receive_file(&b).unwrap()).unwrap(), b"hello");
        (&a).write_all(b"x").unwrap(); // a question without a file
        assert!(receive_file(&b).is_err());
        assert!(read_file(&File::open("/dev/null").unwrap()).is_err());
    }

    #[test]
    fn many_workers_share_the_memory() {
        let room = Room::new(100);
        let most = Mutex::new(0);
        thread::scope(|s| {
            for size in [60, 60, 30, 30, 10, 250] {
                let (room, most) = (&room, &most);
                s.spawn(move || {
                    let _space = room.take(size);
                    let now = *held(&room.used);
                    assert!(now <= 100 || now == 250, "{now}");
                    let mut m = held(most);
                    *m = now.max(*m);
                    drop(m);
                    thread::sleep(Duration::from_millis(20));
                });
            }
        });
        assert_eq!((*held(&room.used), *held(&most)), (0, 250));
        let args = ["--workers", "12", "--memory-mb", "x"].map(String::from);
        assert_eq!((number(&args, "--workers", 2), number(&args, "--other", 2)), (Ok(12), Ok(2)));
        assert!(number(&args, "--memory-mb", 2).is_err());
    }

    #[test]
    fn answers_and_options() {
        assert_eq!(reply(Ok(vec![])), "OK\0");
        assert_eq!(reply(Ok(vec![(75, "A".into()), (65, "B".into())])), "75 A\n65 B\0");
        assert_eq!(reply(Err("no\0pe".into())), "ERROR no?pe\0");
        let args = ["--lib", "/l", "--rules", "/r", "--idle"].map(String::from);
        assert_eq!(option(&args, "--rules"), Some("/r"));
        assert_eq!(option(&args, "--idle"), None);
        assert_eq!(option(&args, "/l"), None);
        assert!(file_option(&args, "--out").is_err());
        assert_eq!(made("/*\n * Name: core\n * Creation Date: 2026-12-20\n */"), "2026-12-20");
        assert_eq!(made("rule x { condition: true }"), "");
    }

    #[test]
    fn metadata_has_the_size_the_library_uses() {
        assert_eq!((mem::size_of::<Meta>(), mem::offset_of!(Meta, value)), (32, 16));
    }
}
