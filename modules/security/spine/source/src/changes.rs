//! CHANGES: what changed in the places that start something by themselves.
//!
//! Malware wants to be there again after a restart. For that it has to leave
//! something behind: in /boot, among the things that run at login, or in one of the
//! few corners of /etc that NixOS does not manage. Nix itself is not looked at here
//! (read-only, and compared with its own fingerprints every month). The list of places
//! comes from the configuration (/etc/spine/places.json); the live watches of auditd
//! are made from the same list (auditing.nix).
//!
//! Everything in there is written down once. Whatever is different later is told once,
//! and stays on the list until somebody says that it is fine (ACCEPT), or until it is
//! as it was. ACCEPT takes only what CHANGES has shown, exactly as it was shown.
//!
//! What belongs to NixOS does not count as a change, however often it is updated:
//!   /boot/kernels   every file is compared with the original in the Nix store. GRUB's
//!                   installer never repairs one: it skips what is there already
//!   /etc            links into /etc/static, and copies that are the same as there
//!   links           what a link into the system points to is the business of Nix
//!
//! Until 0.7 AIDE did this, called by a script. It did not see a link that pointed
//! somewhere else, what lies behind a link, special rights of a program, or a file
//! nobody can delete, and it took over whatever was in /boot after a rebuild.
//!
//! LIMIT: the list lies on the same disk. Whoever is root can rewrite it.

use crate::cli::{need_root, Paint};
use crate::event::{self, read_events, statuses, str_of, u64_of, Hub};
use crate::paths::Paths;
use crate::util::{self, local_time, now};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{CString, OsStr};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{chown, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

/// Above this only the size and the time of the last change are looked at (a program
/// cannot choose that time): nothing that starts something is that big, and thousands of
/// such files would keep everybody waiting. Not in /boot: there every byte counts.
const BIG: u64 = 8 << 20;
/// Of one place: files, bytes that are read, and bytes of names. Somebody could point a link
/// at the whole disk, or fill a folder until nobody gets an answer any more. A place that is
/// too full stays on the list for as long as it is. (/boot belongs to root: no limit there.)
const MOST: usize = 10_000;
const MOST_READ: u64 = 256 << 20;
const MOST_NAMES: usize = 4 << 20;
/// Seconds of work for the processor, for one place and for all of them: a few links can
/// lead through thousands of folders. An ordinary home needs a fraction of one. Waiting for
/// a busy disk does not count.
const MOST_WORK: f64 = 10.0;
const MOST_WORK_ALL: f64 = 60.0;
/// How long a check waits for a rebuild to end. Then it looks anyway.
const PATIENCE: u64 = 6 * 3600;

const LOST: &str = "The list of known files is gone";
const BEGUN: &str = "CHANGES knows every file now";

/// What is known about one file, as words: "mode" -> "0644". Two that are equal are
/// the same file as far as anybody here can tell.
type Rec = BTreeMap<String, String>;

#[derive(Clone, Debug)]
pub struct Place {
    path: PathBuf,
    /// "boot", "system" (runs as root) or "session" (runs at login)
    kind: String,
    /// Files in there that change all the time and start nothing.
    without: Vec<PathBuf>,
}

/// Where things are, apart from `Paths`. Tests have their own.
#[derive(Clone)]
pub struct World {
    places: Vec<Place>,
    /// Somebody holds it while a rebuild runs.
    busy: Option<PathBuf>,
    store: PathBuf,
    etc: PathBuf,
    current_etc: PathBuf,
    /// Only root and Nix write here.
    system: Vec<PathBuf>,
}

impl World {
    fn system() -> Result<Self, String> {
        let list = PathBuf::from("/etc/spine/places.json");
        let text = fs::read(&list).map_err(|e| format!("{}: {e}", list.display()))?;
        let (places, busy) = read_places(&text).ok_or(format!("{} makes no sense", list.display()))?;
        Ok(World {
            places,
            busy,
            store: "/nix/store".into(),
            etc: "/etc".into(),
            current_etc: "/run/current-system/etc".into(),
            system: ["/etc", "/nix/store", "/nix/var/nix/profiles", "/run/current-system", "/run/booted-system"].map(PathBuf::from).into(),
        })
    }

    /// The innermost place a file belongs to.
    fn place_of(&self, path: &Path) -> Option<&Place> {
        self.places.iter().filter(|p| path.starts_with(&p.path)).max_by_key(|p| p.path.components().count())
    }

    /// Does a link lead through places of the system alone, step by step? Every step counts:
    /// anybody can have a link put into the Nix store that leads out of it again, and the
    /// profiles below per-user belong to the users. It may lead to nothing there: an old
    /// package was cleaned away, or this generation has no such program.
    fn all_system(&self, target: &Path) -> bool {
        let ours = |p: &Path| self.system.iter().any(|s| p.starts_with(s)) && !p.components().any(|c| c.as_os_str() == "per-user" && !p.starts_with(&self.store) && !p.starts_with(&self.etc));
        if !target.is_absolute() {
            return false;
        }
        let mut left: Vec<std::ffi::OsString> = target.components().rev().map(|c| c.as_os_str().to_os_string()).collect();
        let (mut at, mut links) = (PathBuf::from("/"), 0);
        while let Some(part) = left.pop() {
            if part == "/" {
                at = PathBuf::from("/");
            } else if part == ".." {
                at.pop();
            } else if part != "." {
                at.push(&part);
            }
            // Out of it already: no need to follow all of the way.
            if !ours(&at) && !self.system.iter().any(|s| s.starts_with(&at)) {
                return false;
            }
            let Ok(m) = fs::symlink_metadata(&at) else { break };
            if m.is_symlink() {
                links += 1;
                if !ours(&at) || links > 40 {
                    return false;
                }
                let Ok(next) = fs::read_link(&at) else { return false };
                at.pop();
                left.extend(next.components().rev().map(|c| c.as_os_str().to_os_string()));
            }
        }
        ours(&at)
    }

    /// None: no longer on the list.
    fn kind_of(&self, file: &str) -> Option<&str> {
        if file == name_of(&self.etc.join("static")) { Some("system") } else { self.place_of(Path::new(file)).map(|p| p.kind.as_str()) }
    }

    fn left_out(&self, path: &Path) -> bool {
        self.places.iter().any(|p| p.without.iter().any(|w| w == path))
    }

    /// A rebuild changes /boot and /etc at this moment.
    fn rebuilding(&self) -> bool {
        let Some(f) = self.busy.as_ref().and_then(|b| File::open(b).ok()) else { return false };
        // SAFETY: flock on a file descriptor we own; closing it gives the lock back.
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) != 0 }
    }
}

fn read_places(text: &[u8]) -> Option<(Vec<Place>, Option<PathBuf>)> {
    let v: Value = serde_json::from_slice(text).ok()?;
    let places = v["places"].as_array()?.iter().map(|p| {
        Some(Place {
            path: p["path"].as_str().filter(|s| s.starts_with('/'))?.into(),
            kind: p["kind"].as_str().filter(|k| matches!(*k, "boot" | "system" | "session"))?.into(),
            without: p["without"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(PathBuf::from).collect()).unwrap_or_default(),
        })
    });
    let places: Vec<Place> = places.collect::<Option<_>>()?;
    (!places.is_empty()).then(|| (places, v["busy"].as_str().map(PathBuf::from)))
}

/// A name as text that fits into one line. Nothing gets lost: everything odd becomes \x and
/// two digits, also what cannot be seen and what turns a line around.
fn name(bytes: &[u8]) -> String {
    let mut out = String::new();
    let hex = |out: &mut String, b: &[u8]| b.iter().for_each(|b| out.push_str(&format!("\\x{b:02x}")));
    let mut last = ' ';
    for part in bytes.utf8_chunks() {
        for c in part.valid().chars() {
            let odd = c.is_control()
                || matches!(c, '\\' | '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{34f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
                || (c.is_whitespace() && (c != ' ' || last == ' '));
            last = c;
            if odd { hex(&mut out, c.encode_utf8(&mut [0; 4]).as_bytes()) } else { out.push(c) }
        }
        hex(&mut out, part.invalid());
    }
    out
}

fn name_of(path: &Path) -> String {
    name(path.as_os_str().as_bytes())
}

/// Opens a file for reading, and nothing that only looks like one: a pipe would wait
/// for ever. The name was looked at before, and may be something else by now.
fn open_file(path: &Path) -> io::Result<(File, Metadata)> {
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
    let f = OpenOptions::new().read(true).custom_flags(flags).open(path)?;
    let m = f.metadata()?;
    if m.is_file() { Ok((f, m)) } else { Err(io::Error::other("it is no file any more")) }
}

/// Where a path ends. The kernel goes all of the way at once; `fs::canonicalize` asks for
/// every part of it again, which takes hours for a few thousand links that lead deep.
fn end_of(path: &Path) -> io::Result<PathBuf> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_PATH).open(path)?;
    fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

fn work() -> f64 {
    // SAFETY: timespec is a plain C struct we own, and the call only writes into it.
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) };
    t.tv_sec as f64 + t.tv_nsec as f64 / 1e9
}

/// What is in it, and how much was read for that. Not more than what was there at first:
/// some files of the kernel never end, and others grow while they are read.
fn content(path: &Path, whole: bool) -> io::Result<(String, u64)> {
    let (f, m) = open_file(path)?;
    if m.len() > BIG && !whole {
        return Ok((format!("{} bytes, changed {}.{:09}", m.len(), m.ctime(), m.ctime_nsec()), 0));
    }
    let (mut h, mut buf, mut at) = (Sha256::new(), vec![0u8; 1 << 16], 0);
    while at < m.len() {
        let most = buf.len().min(usize::try_from(m.len() - at).unwrap_or(usize::MAX));
        match f.read_at(&mut buf[..most], at)? {
            0 => break,
            n => {
                h.update(&buf[..n]);
                at += n as u64;
            }
        }
    }
    Ok((h.finalize().iter().map(|b| format!("{b:02x}")).collect(), at))
}

/// Names of the rights a program can be given (linux/capability.h), by number.
const RIGHTS: [&str; 41] = [
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap", "linux_immutable",
    "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner", "sys_module", "sys_rawio",
    "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time",
    "sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
    "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
];

/// "net_raw net_admin" out of what the kernel keeps: a head, then two times the rights
/// it may have and the ones it may inherit.
fn rights(raw: &[u8]) -> String {
    let word = |at: usize| raw.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let all = u64::from(word(4) | word(8)) | u64::from(word(12) | word(16)) << 32;
    (0..64).filter(|n| all >> n & 1 == 1).map(|n| RIGHTS.get(n).map_or(n.to_string(), |r| r.to_string())).collect::<Vec<_>>().join(" ")
}

/// Rights beyond the usual ones: a program may be allowed to do things only root can
/// do, and a list of users can be added to the owner.
fn powers(path: &Path) -> String {
    let Ok(p) = CString::new(path.as_os_str().as_bytes()) else { return String::new() };
    let mut out = Vec::new();
    for (what, key) in [("capability", c"security.capability"), ("acl", c"system.posix_acl_access"), ("acl for new files", c"system.posix_acl_default")] {
        let mut buf = [0u8; 4096];
        // SAFETY: both names end with zero, and the kernel writes at most `buf.len()` bytes.
        let n = unsafe { libc::lgetxattr(p.as_ptr(), key.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            let hex: String = buf[..n as usize].iter().map(|b| format!("{b:02x}")).collect();
            let known = if what == "capability" { format!("{} ", rights(&buf[..n as usize])) } else { String::new() };
            out.push(format!("{what} {known}({hex})"));
        } else if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ERANGE) {
            out.push(format!("{what} (very long)"));
        }
    }
    out.join(", ")
}

/// "immutable": not even root can change or delete it before that is taken away.
fn stuck(path: &Path) -> String {
    let Ok(p) = CString::new(path.as_os_str().as_bytes()) else { return String::new() };
    // SAFETY: statx is a plain C struct we own, and the call only writes into it.
    let mut s: libc::statx = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::statx(libc::AT_FDCWD, p.as_ptr(), libc::AT_SYMLINK_NOFOLLOW, libc::STATX_TYPE, &mut s) } == 0;
    let has = |bit: i32| ok && s.stx_attributes & bit as u64 != 0;
    let words = [(libc::STATX_ATTR_IMMUTABLE, "immutable"), (libc::STATX_ATTR_APPEND, "append only")];
    words.iter().filter(|(b, _)| has(*b)).map(|(_, w)| *w).collect::<Vec<_>>().join(", ")
}

fn kind_of(m: &Metadata) -> &'static str {
    let t = m.file_type();
    match () {
        _ if t.is_symlink() => "link",
        _ if t.is_dir() => "folder",
        _ if t.is_file() => "file",
        _ if t.is_fifo() => "pipe",
        _ if t.is_socket() => "socket",
        _ => "device",
    }
}

/// "<hash>-linux-6.18.56-bzImage" -> "/nix/store/<hash>-linux-6.18.56/bzImage". GRUB's
/// installer makes one name of the whole path, so every "-" could have been a "/".
fn original(dir: &Path, name: &str) -> Option<PathBuf> {
    let whole = dir.join(name);
    if fs::symlink_metadata(&whole).is_ok_and(|m| m.is_file()) {
        return Some(whole);
    }
    name.match_indices('-').find_map(|(i, _)| {
        let sub = dir.join(&name[..i]);
        fs::symlink_metadata(&sub).is_ok_and(|m| m.is_dir()).then(|| original(&sub, &name[i + 1..]))?
    })
}

struct Found {
    rec: Rec,
    path: PathBuf,
    /// The same as its original in the Nix store.
    vouched: bool,
    /// Nobody can accept it: it is there until it is over.
    stays: bool,
}

/// What was used up of a place.
struct Used {
    files: usize,
    read: u64,
    names: usize,
    /// `work()` at which it has to end.
    until: f64,
}

impl Used {
    fn up(&self) -> bool {
        self.files >= MOST || self.read >= MOST_READ || self.names >= MOST_NAMES || work() >= self.until
    }
}

struct Scan<'a> {
    world: &'a World,
    files: BTreeMap<String, Found>,
    /// NixOS's own list of what belongs into /etc, if it can be trusted.
    fixed: Option<PathBuf>,
    /// Places where not everything was looked at: what is missing may still be there.
    partly: BTreeSet<PathBuf>,
    /// NixOS's own in /etc.
    own: BTreeSet<String>,
}

impl<'a> Scan<'a> {
    fn of(world: &'a World, only: Option<&str>) -> Self {
        let fixed = world.etc.join("static");
        let real = fs::canonicalize(&fixed).ok();
        let good = real.is_some() && real == fs::canonicalize(&world.current_etc).ok();
        let mut s = Scan { world, files: BTreeMap::new(), fixed: good.then(|| fixed.clone()), partly: BTreeSet::new(), own: BTreeSet::new() };
        let mut all = work() + MOST_WORK_ALL;
        let mut odd = false;
        for p in &world.places {
            if only.is_some_and(|k| k != p.kind) {
                continue;
            }
            // What decides about everything in /etc is not what it should be. Without it
            // NixOS's own files would be one long list of changes; one line says it better.
            if !good && p.path.starts_with(&world.etc) {
                s.partly.insert(p.path.clone());
                odd = true;
                continue;
            }
            let mut used = Used { files: 0, read: 0, names: 0, until: all.min(work() + MOST_WORK) };
            let begun = work();
            s.look(&p.path, &p.path, p, &mut used, &mut Vec::new());
            if p.kind == "boot" {
                all += work() - begun; // has no limit, and takes nothing from the others
            }
            if used.up() && p.kind != "boot" {
                s.partly.insert(p.path.clone());
                let note = Rec::from([("error".into(), format!("too full to be watched: more than {MOST} files or {} MB, or links without end", MOST_READ >> 20))]);
                let top = p.path.join("...");
                s.files.insert(name_of(&top), Found { rec: note, path: p.path.clone(), vouched: false, stays: true });
            }
        }
        if odd {
            let text = fs::read_link(&fixed).map_or("nothing".into(), |t| name_of(&t));
            let rec = Rec::from([("kind".into(), "link".into()), ("link".into(), text), ("odd".into(), "not that of the system that runs: nothing in /etc can be judged".into())]);
            s.files.insert(name_of(&fixed), Found { rec, path: fixed, vouched: false, stays: true });
        }
        s
    }

    /// `at`: where it lies. `seen`: the name it gets, which is another one behind a link
    /// to a folder. `above`: the folders on the way, against links that run in circles.
    fn look(&mut self, at: &Path, seen: &Path, place: &Place, used: &mut Used, above: &mut Vec<(u64, u64)>) {
        let m = match fs::symlink_metadata(at) {
            Ok(m) => m,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return,
            Err(e) => return self.put(seen, at, Rec::from([("error".into(), e.to_string())]), false, used),
        };
        if m.is_file() && self.world.left_out(seen) {
            return;
        }
        if used.up() && place.kind != "boot" {
            return;
        }
        let boot = place.kind == "boot";
        if self.nixos_own(at, &m) {
            self.own.insert(name_of(seen));
            if m.is_dir() {
                self.inside(at, seen, place, used, above, &m);
            }
            return;
        }
        let kind = kind_of(&m);
        let mut rec = Rec::from([("kind".into(), kind.into()), ("owner".into(), format!("{}:{}", m.uid(), m.gid()))]);
        let mut add = |k: &str, v: String| if !v.is_empty() { rec.insert(k.into(), v); };
        add("stuck", stuck(at));
        if kind != "link" {
            add("mode", format!("{:04o}", m.mode() & 0o7777));
            add("powers", powers(at));
        }
        let mut vouched = false;
        let mut go_in = false;
        match kind {
            "file" => match content(at, boot) {
                Ok((sum, read)) => {
                    used.read += read;
                    let of = boot.then(|| self.original_of(seen, place)).flatten();
                    if let Some(of) = of {
                        vouched = content(&of, true).is_ok_and(|(s, _)| s == sum);
                        if !vouched {
                            add("odd", format!("not the same as its original {}", name_of(&of)));
                        }
                    }
                    add("content", sum);
                }
                Err(e) => add("error", e.to_string()),
            },
            "link" => {
                let target = fs::read_link(at).unwrap_or_default();
                add("link", name_of(&target));
                go_in = self.behind(at, &target, used, &mut add);
            }
            "folder" => go_in = true,
            _ => {}
        }
        self.put(seen, at, rec, vouched, used);
        if go_in {
            if let Ok(m) = fs::metadata(at) {
                self.inside(at, seen, place, used, above, &m);
            }
        }
    }

    fn inside(&mut self, at: &Path, seen: &Path, place: &Place, used: &mut Used, above: &mut Vec<(u64, u64)>, m: &Metadata) {
        let id = (m.dev(), m.ino());
        if above.contains(&id) {
            return;
        }
        let mut names = Vec::new();
        let listed = fs::read_dir(at).and_then(|d| {
            for e in d {
                if names.len() >= MOST && place.kind != "boot" {
                    // Nothing of it, or a few others would come into view at every look.
                    used.files = MOST;
                    names.clear();
                    break;
                }
                names.push(e?.file_name());
            }
            Ok(())
        });
        if let Err(e) = listed {
            let note = Rec::from([("error".into(), format!("the folder cannot be read: {e}"))]);
            self.put(&seen.join("..."), at, note, false, used);
        }
        names.sort_unstable();
        above.push(id);
        for n in names {
            self.look(&at.join(&n), &seen.join(&n), place, used, above);
        }
        above.pop();
    }

    fn put(&mut self, seen: &Path, at: &Path, rec: Rec, vouched: bool, used: &mut Used) {
        let name = name_of(seen);
        used.files += 1;
        used.names += name.len() + rec.values().map(String::len).sum::<usize>();
        // What could not be read cannot be judged, so nobody can say that it is fine.
        let stays = rec.contains_key("error");
        self.files.insert(name, Found { rec, path: at.to_path_buf(), vouched, stays });
    }

    /// What a link leads to: "way" = "system" if Nix is in charge of it, "end" = where it
    /// ends, unless that changes with every update, and "behind" = what lies there. Says
    /// whether it is a folder to look into.
    fn behind(&self, at: &Path, target: &Path, used: &mut Used, add: &mut dyn FnMut(&str, String)) -> bool {
        let system = self.world.all_system(target);
        if system {
            add("way", "system".into());
        }
        let end = match end_of(at) {
            Ok(e) => e,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)) => {
                add("end", "nothing".into());
                return false;
            }
            // There may well be something, like behind a name that is too long.
            Err(e) => {
                add("error", format!("nobody can say where it ends: {e}"));
                return false;
            }
        };
        let shown = name_of(&end);
        if end.starts_with(&self.world.store) {
            if !system {
                add("end", shown);
            }
            return false;
        }
        // Made by the kernel in the moment somebody looks: never the same twice, and some of
        // it has no end.
        if ["/proc", "/sys", "/dev"].iter().any(|d| end.starts_with(d)) && !end.starts_with("/dev/shm") {
            add("end", "something of the kernel".into());
            return false;
        }
        add("end", shown);
        // It is on the list itself.
        if self.world.place_of(&end).is_some() && !self.world.left_out(&end) {
            return false;
        }
        let what = fs::metadata(&end).and_then(|m| Ok((if m.is_file() { content(&end, false)? } else { Default::default() }, m)));
        match what {
            Ok(((sum, read), m)) if m.is_file() => {
                used.read += read;
                add("behind", format!("{:04o}, {}:{}, {} {sum}", m.mode() & 0o7777, m.uid(), m.gid(), powers(&end)));
                false
            }
            Ok((_, m)) => m.is_dir(),
            Err(e) => {
                add("error", e.to_string());
                false
            }
        }
    }

    fn original_of(&self, seen: &Path, place: &Place) -> Option<PathBuf> {
        let file = seen.strip_prefix(place.path.join("kernels")).ok()?;
        original(&self.world.store, file.to_str().filter(|n| !n.contains('/'))?)
    }

    /// What NixOS has put into /etc comes and goes with every rebuild. It counts only
    /// if it is exactly what the running system says.
    fn nixos_own(&self, at: &Path, m: &Metadata) -> bool {
        let (Some(fixed), Ok(file)) = (&self.fixed, at.strip_prefix(&self.world.etc)) else { return false };
        if file.as_os_str().is_empty() || file == Path::new("static") {
            return false;
        }
        let model = fixed.join(file);
        if m.is_symlink() {
            let target = fs::read_link(at).unwrap_or_default();
            return fs::symlink_metadata(&model).is_ok() && (target == model || fs::read_link(&model).is_ok_and(|t| t == target));
        }
        let private = m.mode() & 0o6022 == 0 && powers(at).is_empty() && stuck(at).is_empty();
        if m.is_dir() {
            // NixOS takes away its links, but never the folder they were in. What is inside
            // is looked at anyway.
            return m.uid() == 0 && private;
        }
        // A copy. Beside the original NixOS writes down the rights it gets.
        let side = |end: &str| {
            let mut n = model.clone().into_os_string();
            n.push(end);
            fs::read_to_string(PathBuf::from(n)).unwrap_or_default().trim().to_string()
        };
        let mode = u32::from_str_radix(&side(".mode"), 8);
        let id = |text: String, now: u32| text == format!("+{now}") || (text == "root" && now == 0);
        m.is_file()
            && mode == Ok(m.mode() & 0o7777)
            && id(side(".uid"), m.uid())
            && id(side(".gid"), m.gid())
            && powers(at).is_empty()
            && stuck(at).is_empty()
            && match (content(at, false), fs::canonicalize(&model).and_then(|o| content(&o, false))) {
                (Ok((a, _)), Ok((b, _))) => a == b,
                _ => false,
            }
    }
}

/// What is on the disk between two checks.
#[derive(Default, Clone, Debug, PartialEq)]
struct Known {
    places: BTreeSet<String>,
    files: BTreeMap<String, Rec>,
    /// Told already: what it was then (None = gone), and the number of the entry.
    told: BTreeMap<String, (Option<Rec>, u64)>,
    /// What CHANGES has shown last, in that order.
    shown: Vec<(String, Option<Rec>)>,
    /// What was different in /boot before the rebuild began.
    before: BTreeMap<String, Option<Rec>>,
}

fn rec_json(r: &Option<Rec>) -> Value {
    r.as_ref().map_or(Value::Null, |r| json!(r))
}

fn rec_from(v: &Value) -> Option<Option<Rec>> {
    if v.is_null() {
        return Some(None);
    }
    v.as_object()?.iter().map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect::<Option<Rec>>().map(Some)
}

impl Known {
    /// Ok(None) = there is none yet. Err = there is one, and it is damaged.
    fn read(path: &Path) -> Result<Option<Self>, String> {
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let v: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        Self::parse(&v).map(Some).ok_or("it makes no sense".into())
    }

    fn parse(v: &Value) -> Option<Self> {
        Some(Known {
            places: v["places"].as_array()?.iter().map(|p| p.as_str().map(str::to_string)).collect::<Option<_>>()?,
            files: v["files"].as_object()?.iter().map(|(k, r)| Some((k.clone(), rec_from(r)??))).collect::<Option<_>>()?,
            told: v["told"].as_object()?.iter().map(|(k, t)| Some((k.clone(), (rec_from(&t["rec"])?, t["id"].as_u64()?)))).collect::<Option<_>>()?,
            shown: v["shown"].as_array()?.iter().map(|s| Some((s["file"].as_str()?.to_string(), rec_from(&s["rec"])?))).collect::<Option<_>>()?,
            before: v["before"].as_object()?.iter().map(|(k, r)| Some((k.clone(), rec_from(r)?))).collect::<Option<_>>()?,
        })
    }

    /// Root only: it says what is not watched.
    fn write(&self, path: &Path) -> io::Result<()> {
        let v = json!({
            "places": self.places,
            "files": self.files,
            "told": self.told.iter().map(|(k, (r, id))| (k.clone(), json!({"rec": rec_json(r), "id": id}))).collect::<serde_json::Map<_, _>>(),
            "shown": self.shown.iter().map(|(f, r)| json!({"file": f, "rec": rec_json(r)})).collect::<Vec<_>>(),
            "before": self.before.iter().map(|(k, r)| (k.clone(), rec_json(r))).collect::<serde_json::Map<_, _>>(),
        });
        put(path, &v.to_string(), 0o600, None)
    }
}

/// The old file or the new one, never half of it.
fn put(path: &Path, text: &str, mode: u32, group: Option<u32>) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new().create_new(true).write(true).mode(mode).open(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    if group.is_some() {
        let _ = chown(&tmp, Some(0), group);
    }
    fs::rename(&tmp, path)?;
    path.parent().map_or(Ok(()), |d| File::open(d)?.sync_all())
}

#[derive(Clone, Debug, PartialEq)]
struct Change {
    file: String,
    path: Option<PathBuf>,
    kind: String,
    old: Option<Rec>,
    /// None = gone
    new: Option<Rec>,
    /// See `Found`.
    stays: bool,
}

impl Change {
    fn word(&self) -> &'static str {
        match (&self.old, &self.new) {
            (None, _) => "NEW",
            (_, None) => "GONE",
            _ => "CHANGED",
        }
    }

    /// ": not the same as its original", if something is wrong with it.
    fn trouble(&self) -> String {
        ["odd", "error"].iter().filter_map(|k| self.new.as_ref()?.get(*k)).map(|t| format!(": {t}")).collect()
    }

    /// What is different, in words.
    fn why(&self) -> Vec<String> {
        let empty = Rec::new();
        let (old, new) = (self.old.as_ref().unwrap_or(&empty), self.new.as_ref().unwrap_or(&empty));
        let get = |r: &Rec, k: &str| r.get(k).cloned().unwrap_or_default();
        let or_none = |s: String| if s.is_empty() { "none".into() } else { s };
        let fresh = self.old.is_none();
        let mut out = Vec::new();
        for k in ["odd", "error"] {
            out.extend(new.get(k).cloned());
        }
        if self.new.is_none() {
            return out;
        }
        if fresh {
            match get(new, "link") {
                l if !l.is_empty() => {
                    out.push(format!("a link to {l}"));
                    match get(new, "end") {
                        e if e.is_empty() || e == l => {}
                        e => out.push(format!("it ends at {e}")),
                    }
                }
                _ if get(new, "kind") == "file" => {}
                _ if get(new, "kind").is_empty() => {}
                _ => out.push(format!("a {}", get(new, "kind"))),
            }
            for k in ["powers", "stuck"] {
                if let Some(t) = new.get(k) {
                    out.push(format!("special: {t}"));
                }
            }
            let mode = u32::from_str_radix(&get(new, "mode"), 8).unwrap_or(0);
            if get(new, "kind") == "file" && mode & 0o6000 != 0 {
                out.push(format!("special: runs with the rights of its owner ({mode:04o})"));
            }
            return out;
        }
        for (k, what) in [("kind", "it was a"), ("link", "it pointed to"), ("mode", "rights were"), ("owner", "owner was"), ("powers", "special rights were"), ("stuck", "protection was")] {
            let (a, b) = (get(old, k), get(new, k));
            if a != b {
                out.push(format!("{what} {}, now {}", or_none(a), or_none(b)));
            }
        }
        if get(old, "content") != get(new, "content") && new.contains_key("content") {
            out.push("content".into());
        }
        if get(old, "end") == get(old, "link") && get(new, "end") == get(new, "link") {
            // Where it leads is said above. What lies there may be different all the same.
            if get(old, "link") == get(new, "link") && get(old, "behind") != get(new, "behind") {
                out.push("what the link points to".into());
            }
        } else if get(old, "end") != get(new, "end") {
            let or_system = |r: &Rec| if get(r, "end").is_empty() && r.contains_key("way") { "a part of the system".into() } else { or_none(get(r, "end")) };
            out.push(format!("it ended at {}, now {}", or_system(old), or_system(new)));
        } else if get(old, "behind") != get(new, "behind") {
            out.push("what the link points to".into());
        }
        out
    }

    /// Lines of a starter that say what it runs, if it still is what was looked at.
    fn starts(&self, world: &World) -> Vec<String> {
        let (Some(path), Some(rec)) = (&self.path, &self.new) else { return Vec::new() };
        if !matches!(path.extension().and_then(OsStr::to_str), Some("desktop" | "service")) {
            return Vec::new();
        }
        let Ok(end) = end_of(path) else { return Vec::new() };
        let Ok((f, m)) = open_file(&end) else { return Vec::new() };
        let mut text = vec![0u8; usize::try_from(m.len().min(1 << 20)).unwrap_or(0)];
        if m.len() > 1 << 20 || f.read_exact_at(&mut text, 0).is_err() {
            return Vec::new();
        }
        let sum: String = Sha256::digest(&text).iter().map(|b| format!("{b:02x}")).collect();
        let is = |k: &str, v: &str| rec.get(k).is_some_and(|r| r == v);
        let same = if let Some(link) = rec.get("link") {
            // It has to end where it ended when it was written down, or the line would say
            // something about another file.
            let now = fs::read_link(path).unwrap_or_default();
            let way = is("end", &name_of(&end)) || (!rec.contains_key("end") && world.all_system(&now));
            // Without a sum only the store is as it was. (A file on the list speaks for itself.)
            name_of(&now) == *link && way && rec.get("behind").map_or(end.starts_with(&world.store), |b| b.ends_with(&sum))
        } else {
            is("content", &sum)
        };
        if !same {
            return Vec::new();
        }
        let all: Vec<&[u8]> = text.split(|b| *b == b'\n').filter(|l| l.trim_ascii().starts_with(b"Exec")).collect();
        let mut out: Vec<String> = all.iter().take(3).map(|l| name(l.trim_ascii())).collect();
        if all.len() > 3 {
            out.push(format!("... and {} more lines like that", all.len() - 3));
        }
        out
    }
}

/// Everything that is different, the worst place first. Places that were not on the
/// list before, and what the Nix store vouches for, are taken over on the way.
fn compare(world: &World, known: &mut Known, scan: &Scan, only: Option<&str>) -> Vec<Change> {
    let kind = |file: &str| world.kind_of(file);
    if only.is_none() {
        // Not watched any more.
        known.files.retain(|f, _| kind(f).is_some() && !world.left_out(Path::new(f)));
    }
    let mut out = Vec::new();
    for (file, f) in &scan.files {
        let old = known.files.get(file);
        if old == Some(&f.rec) {
            continue;
        }
        // A link into the system that leads to nothing now: an old package was cleaned away,
        // or this generation has no such program. What it was stays written down.
        if f.rec.contains_key("way") && f.rec.get("end").is_some_and(|e| e == "nothing") {
            let mut before = f.rec.clone();
            before.remove("end");
            if old == Some(&before) {
                continue;
            }
        }
        // Another kernel is fine if the store vouches for it. Another owner is not.
        let but_content = |r: &Rec| r.iter().filter(|(k, _)| !matches!(k.as_str(), "content" | "odd")).map(|(k, v)| (k.clone(), v.clone())).collect::<Rec>();
        let vouched = f.vouched && old.is_none_or(|o| but_content(o) == but_content(&f.rec));
        let first = world.place_of(Path::new(file)).is_some_and(|p| !known.places.contains(&name_of(&p.path)));
        // Not even at the first look: what Nix has built is known without any list.
        if (vouched || (first && !f.rec.contains_key("odd"))) && !f.stays {
            known.files.insert(file.clone(), f.rec.clone());
            continue;
        }
        out.push(Change {
            file: file.clone(),
            path: Some(f.path.clone()),
            kind: kind(file).unwrap_or("system").into(),
            old: old.cloned(),
            new: Some(f.rec.clone()),
            stays: f.stays,
        });
    }
    known.files.retain(|f, _| !scan.own.contains(f)); // NixOS has made it its own
    for (file, old) in &known.files {
        let k = kind(file).unwrap_or("system");
        if scan.files.contains_key(file) || only.is_some_and(|o| o != k) || world.place_of(Path::new(file)).is_some_and(|p| scan.partly.contains(&p.path)) {
            continue;
        }
        out.push(Change { file: file.clone(), path: None, kind: k.into(), old: Some(old.clone()), new: None, stays: false });
    }
    if only.is_none() {
        known.places = world.places.iter().map(|p| name_of(&p.path)).collect();
    }
    let rank = |k: &str| ["boot", "system", "session"].iter().position(|x| *x == k);
    out.sort_by(|a, b| (rank(&a.kind), &a.file).cmp(&(rank(&b.kind), &b.file)));
    out
}

fn accept(known: &mut Known, c: &Change) {
    match &c.new {
        Some(r) => known.files.insert(c.file.clone(), r.clone()),
        None => known.files.remove(&c.file),
    };
}

/// One entry for every kind of place, and only for what is new since the last one.
/// Entries of which nothing is left are marked as dealt with.
fn tell(hub: &Hub, paths: &Paths, world: &World, known: &mut Known, changes: &[Change], only: Option<&str>) -> io::Result<()> {
    let numbers = |k: &Known| k.told.values().map(|(_, id)| *id).collect::<BTreeSet<u64>>();
    let before = numbers(known);
    for (kind, sev, what) in [
        ("boot", "critical", "in /boot"),
        ("system", "high", "among what runs as root"),
        ("session", "medium", "among what starts at login"),
    ] {
        let fresh: Vec<&Change> =
            changes.iter().filter(|c| c.kind == kind && known.told.get(&c.file).is_none_or(|(r, _)| *r != c.new)).collect();
        let title = match fresh.as_slice() {
            [] => continue,
            [c] => format!("{} {what}: {}", c.word(), c.file.rsplit('/').next().unwrap_or(&c.file)),
            all => format!("{} changes {what}", all.len()),
        };
        let mut detail: Vec<String> = fresh.iter().take(5).map(|c| format!("{} {}{}", c.word(), c.file, c.trouble())).collect();
        if fresh.len() > 5 {
            detail.push(format!("... and {} more", fresh.len() - 5));
        }
        detail.push("Was that you? sudo SPINE CHANGES".into());
        let id = hub.put(sev, "changes", &title, &detail.join("\n"), None, "")?;
        for c in fresh {
            known.told.insert(c.file.clone(), (c.new.clone(), id));
        }
    }
    // If only /boot was looked at, nothing is known about the others.
    let still: HashMap<&str, &Option<Rec>> = changes.iter().map(|c| (c.file.as_str(), &c.new)).collect();
    known.told.retain(|f, (r, _)| {
        still.get(f.as_str()).is_some_and(|n| **n == *r) || only.is_some_and(|o| world.kind_of(f) != Some(o))
    });
    let over: Vec<u64> = before.difference(&numbers(known)).copied().collect();
    if over.is_empty() {
        return Ok(());
    }
    let events = read_events(&paths.events).unwrap_or_default();
    let done = statuses(&events);
    for e in events.iter().filter(|e| over.contains(&u64_of(e, "id")) && !done.contains_key(&u64_of(e, "id"))) {
        let id = u64_of(e, "id");
        hub.set_status(id, "cleared", &format!("#{id} is over: {}", str_of(e, "title")), None)?;
    }
    Ok(())
}

/// For the report and STATUS, which need no sudo.
fn summary(paths: &Paths, known: &Known, waiting: usize) -> io::Result<()> {
    let v = json!({"checked": now(), "waiting": waiting, "watched": known.files.len()});
    put(&paths.changes, &v.to_string(), 0o640, util::wheel_gid())
}

/// Reads the list, or begins a new one. With the lock held.
fn load(hub: &Hub, paths: &Paths, world: &World) -> Result<Known, String> {
    let trouble = match Known::read(&paths.changes_known) {
        Ok(Some(k)) => return Ok(k),
        Ok(None) => String::new(),
        Err(e) => format!(" (damaged: {e})"),
    };
    let mut known = Known::default();
    let scan = Scan::of(world, None);
    compare(world, &mut known, &scan, None);
    let begun = read_events(&paths.events).unwrap_or_default().iter().any(|e| str_of(e, "title") == BEGUN);
    if begun || !trouble.is_empty() {
        let detail = "What is there now counts as known from here on. Nobody can say what was changed before.\nDid you delete it? Then: sudo SPINE CLEAR {id}";
        hub.put("high", "changes", LOST, &format!("{}{trouble}\n{detail}", paths.changes_known.display()), None, "").map_err(|e| e.to_string())?;
    }
    // In ACTIONS: the lines of a book stay when the log is cut, and this one is needed again.
    hub.emit("info", "action", BEGUN, &format!("{} files", known.files.len()), None);
    known.write(&paths.changes_known).map_err(|e| e.to_string())?;
    Ok(known)
}

struct Round {
    _lock: event::Lock,
    known: Known,
    changes: Vec<Change>,
}

/// Looks, compares, tells what is new and writes it down. All of that before anything is
/// printed: whoever reads it may close the pipe (`| head`), and that ends the program.
fn round(hub: &Hub, paths: &Paths, world: &World, only: Option<&str>, still: &dyn Fn() -> bool) -> Result<Option<Round>, String> {
    let lock = event::lock(&paths.changes_known).map_err(|e| e.to_string())?;
    let mut known = load(hub, paths, world)?;
    let scan = Scan::of(world, only);
    if !still() {
        return Ok(None);
    }
    let changes = compare(world, &mut known, &scan, only);
    tell(hub, paths, world, &mut known, &changes, only).map_err(|e| e.to_string())?;
    let r = Round { _lock: lock, known, changes };
    if only.is_none() { save(paths, &r, r.changes.len())? } else { r.known.write(&paths.changes_known).map_err(|e| e.to_string())? }
    Ok(Some(r))
}

fn save(paths: &Paths, r: &Round, waiting: usize) -> Result<(), String> {
    r.known.write(&paths.changes_known).and_then(|()| summary(paths, &r.known, waiting)).map_err(|e| format!("cannot write the list: {e}"))
}

fn fail(e: String) -> i32 {
    eprintln!("spine: {e}");
    2
}

/// The service: after every start, and once a day. Not in the middle of a rebuild.
pub fn check() -> i32 {
    let (paths, world) = match World::system() {
        Ok(w) => (Paths::system(), w),
        Err(e) => return fail(e),
    };
    let hub = Hub::new(paths.clone());
    let begun = now();
    let free = || !world.rebuilding() || now().saturating_sub(begun) >= PATIENCE;
    loop {
        if free() {
            match round(&hub, &paths, &world, None, &free) {
                Ok(Some(r)) => {
                    println!("{} files, {} changes", r.known.files.len(), r.changes.len());
                    return 0;
                }
                Ok(None) => {}
                Err(e) => return fail(e),
            }
        }
        thread::sleep(Duration::from_secs(10));
    }
}

fn when(c: &Change) -> String {
    let m = c.path.as_ref().and_then(|p| fs::symlink_metadata(p).ok());
    m.map_or(String::new(), |m| local_time(m.ctime().max(0) as u64))
}

/// Prints the list. It is numbered like `shown`.
fn list(c: &Paint, world: &World, changes: &[Change]) {
    let wide = changes.len().to_string().len().max(2);
    for (i, x) in changes.iter().enumerate() {
        let code = match x.kind.as_str() {
            "boot" => "1;31",
            "system" => "31",
            _ => "33",
        };
        println!("{:>wide$}  {}  {:<16}  {}", i + 1, c.with(code, &format!("{:<7}", x.word())), when(x), x.file);
        for l in x.why().iter().chain(&x.starts(world)) {
            println!("{}{l}", " ".repeat(wide + 29));
        }
    }
}

fn show_all(r: &mut Round, world: &World, watched: usize) {
    let c = Paint::new();
    if r.changes.is_empty() {
        println!("NOTHING HAS CHANGED   {watched} files");
    } else {
        println!("{}   {watched} files\n", c.bold(&format!("{} CHANGED", r.changes.len())));
        list(&c, world, &r.changes);
        println!("\nALL OF IT WAS YOU    sudo SPINE ACCEPT\nONLY SOME            sudo SPINE ACCEPT 1 2");
    }
    r.known.shown = r.changes.iter().map(|x| (x.file.clone(), x.new.clone())).collect();
}

/// CHANGES: looks now, and shows.
pub fn command(args: &[String]) -> i32 {
    if !args.is_empty() {
        eprintln!("usage: sudo SPINE CHANGES");
        return 2;
    }
    if !need_root("CHANGES") {
        return 1;
    }
    let (paths, world) = match World::system() {
        Ok(w) => (Paths::system(), w),
        Err(e) => return fail(e),
    };
    if world.rebuilding() {
        println!("A rebuild is running: what it changes shows up here until it is done.\n");
    }
    if !paths.changes_known.exists() {
        println!("THE FIRST LOOK: what is there now counts as known.\n");
    }
    shown_round(&Hub::new(paths.clone()), &paths, &world).unwrap_or_else(fail)
}

fn shown_round(hub: &Hub, paths: &Paths, world: &World) -> Result<i32, String> {
    let mut r = round(hub, paths, world, None, &|| true)?.ok_or("nothing was checked")?;
    let watched = r.known.files.len();
    show_all(&mut r, world, watched);
    r.known.write(&paths.changes_known).map_err(|e| e.to_string())?;
    Ok(0)
}

/// ACCEPT [number ...]: it was me. Only what CHANGES has shown.
pub fn accept_command(args: &[String]) -> i32 {
    let numbers: Option<Vec<usize>> = args.iter().map(|a| a.parse().ok().filter(|n| *n > 0)).collect();
    let Some(numbers) = numbers else {
        eprintln!("usage: sudo SPINE ACCEPT [number ...]     the numbers of sudo SPINE CHANGES");
        return 2;
    };
    if !need_root("ACCEPT") {
        return 1;
    }
    let (paths, world) = match World::system() {
        Ok(w) => (Paths::system(), w),
        Err(e) => return fail(e),
    };
    if world.rebuilding() {
        eprintln!("spine: a rebuild is running. Once more when it is done.");
        return 1;
    }
    accept_round(&Hub::new(paths.clone()), &paths, &world, &numbers).unwrap_or_else(fail)
}

fn accept_round(hub: &Hub, paths: &Paths, world: &World, numbers: &[usize]) -> Result<i32, String> {
    let mut r = round(hub, paths, world, None, &|| true)?.ok_or("nothing was checked")?;
    let shown = r.known.shown.clone();
    if let Some(n) = numbers.iter().find(|n| **n > shown.len()) {
        return Err(format!("there is no number {n} on the list. Look again: sudo SPINE CHANGES"));
    }
    let wanted = |i: usize| numbers.is_empty() || numbers.contains(&(i + 1));
    let wanted: HashMap<&str, &Option<Rec>> = shown.iter().enumerate().filter(|(i, _)| wanted(*i)).map(|(_, (f, n))| (f.as_str(), n)).collect();
    let is_in = |list: &HashMap<&str, &Option<Rec>>, c: &Change| list.get(c.file.as_str()).is_some_and(|n| **n == c.new);
    let (good, rest): (Vec<Change>, Vec<Change>) = r.changes.iter().cloned().partition(|c| !c.stays && is_in(&wanted, c));
    for c in &good {
        accept(&mut r.known, c);
    }
    // Changed once more after it was shown, or never shown at all.
    let seen: HashMap<&str, &Option<Rec>> = shown.iter().map(|(f, n)| (f.as_str(), n)).collect();
    let unseen = rest.iter().filter(|c| !is_in(&seen, c)).count();
    tell(hub, paths, world, &mut r.known, &rest, None).map_err(|e| e.to_string())?;
    if !good.is_empty() {
        let mut lines: Vec<String> = good.iter().take(20).map(|c| format!("{} {}", c.word(), c.file)).collect();
        if good.len() > 20 {
            lines.push(format!("... and {} more", good.len() - 20));
        }
        hub.emit("info", "action", &format!("{} changes accepted", good.len()), &lines.join("\n"), None);
    }
    let left = rest.len();
    r.changes = rest;
    save(paths, &r, left)?;
    if !good.is_empty() {
        println!("ACCEPTED {}", good.len());
    }
    for c in r.changes.iter().filter(|c| c.stays) {
        println!("CANNOT BE ACCEPTED   {}{}", c.file, c.trouble());
    }
    if unseen > 0 {
        println!("{unseen} NOT ACCEPTED: you have not seen {} like this\n", if unseen == 1 { "it" } else { "them" });
        let watched = r.known.files.len();
        show_all(&mut r, world, watched);
        r.known.write(&paths.changes_known).map_err(|e| e.to_string())?;
    } else if left > 0 {
        // The numbers on the screen stay good.
        println!("{left} LEFT   sudo SPINE CHANGES");
    } else if good.is_empty() {
        println!("NOTHING HAS CHANGED   {} files", r.known.files.len());
    }
    Ok(i32::from(unseen > 0))
}

/// For rebuild.sh, before it touches /boot: 0 = as it was left, 1 = it was not, 3 = there is
/// no list yet.
pub fn boot_check() -> i32 {
    if !need_root("BOOT-CHECK") {
        return 2;
    }
    match World::system() {
        Ok(w) => boot_check_in(&Paths::system(), &w).unwrap_or_else(fail),
        Err(e) => fail(e),
    }
}

fn boot_check_in(paths: &Paths, world: &World) -> Result<i32, String> {
    if Known::read(&paths.changes_known)?.is_none() {
        println!("no list yet: it is made after the next start, or with sudo SPINE CHANGES");
        return Ok(3);
    }
    let hub = Hub::new(paths.clone());
    let mut r = round(&hub, paths, world, Some("boot"), &|| true)?.ok_or("nothing was checked")?;
    r.known.before = r.changes.iter().map(|c| (c.file.clone(), c.new.clone())).collect();
    r.known.write(&paths.changes_known).map_err(|e| e.to_string())?;
    list(&Paint::plain(), world, &r.changes);
    if r.changes.is_empty() {
        println!("/boot is as it was left");
    }
    Ok(i32::from(!r.changes.is_empty()))
}

/// For rebuild.sh, right after the boot loader was installed: what the rebuild did is
/// fine. Not fine: a kernel that is not the one Nix has built or that Nix does not know
/// (GRUB's installer deletes those, so it came afterwards), and what was different before
/// the rebuild began and still is.
pub fn boot_accept() -> i32 {
    if !need_root("BOOT-ACCEPT") {
        return 2;
    }
    match World::system() {
        Ok(w) => boot_accept_in(&Paths::system(), &w).unwrap_or_else(fail),
        Err(e) => fail(e),
    }
}

fn boot_accept_in(paths: &Paths, world: &World) -> Result<i32, String> {
    let _lock = event::lock(&paths.changes_known).map_err(|e| e.to_string())?;
    let Some(mut known) = Known::read(&paths.changes_known)? else {
        println!("no list yet");
        return Ok(0);
    };
    let scan = Scan::of(world, Some("boot"));
    let changes = compare(world, &mut known, &scan, Some("boot"));
    // Except for the secrets of an initrd: they are made on the spot.
    let unknown = |c: &Change| {
        let path = Path::new(&c.file);
        world.place_of(path).is_some_and(|p| path.starts_with(p.path.join("kernels")) && path != p.path.join("kernels") && scan.original_of(path, p).is_none())
            && !c.file.ends_with("-secrets")
    };
    let bad = |c: &Change| c.new.as_ref().is_some_and(|r| r.contains_key("odd") || r.contains_key("error")) || (c.new.is_some() && unknown(c));
    let (stay, fine): (Vec<Change>, Vec<Change>) = changes.into_iter().partition(|c| bad(c) || known.before.get(&c.file) == Some(&c.new));
    for c in &fine {
        accept(&mut known, c);
    }
    known.before.clear();
    tell(&Hub::new(paths.clone()), paths, world, &mut known, &stay, Some("boot")).map_err(|e| e.to_string())?;
    known.write(&paths.changes_known).map_err(|e| e.to_string())?;
    println!("{} changes of the rebuild accepted", fine.len());
    list(&Paint::plain(), world, &stay);
    if stay.iter().any(bad) {
        println!("A rebuild does not replace a damaged kernel. Delete the file, then rebuild.");
    }
    Ok(i32::from(!stay.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    /// A small computer: /boot, /etc with its static part, a home and a Nix store.
    fn small(tag: &str) -> (Paths, World, Hub, PathBuf) {
        let p = Paths::temp(&format!("changes-{tag}"));
        let top = fs::canonicalize(p.events.parent().unwrap()).unwrap();
        for d in ["boot/kernels", "boot/grub", "etc/systemd", "home/autostart", "home/other", "store/aa-linux-6.18.56", "store/bb-etc/etc/systemd"] {
            fs::create_dir_all(top.join(d)).unwrap();
        }
        let w = |f: &str, t: &str| fs::write(top.join(f), t).unwrap();
        w("store/aa-linux-6.18.56/bzImage", "kernel");
        w("boot/kernels/aa-linux-6.18.56-bzImage", "kernel");
        w("boot/grub/grub.cfg", "menu 1");
        w("boot/grub/grubenv", "x");
        w("home/autostart/a.desktop", "Exec=a\n");
        w("home/other/evil", "1");
        w("store/bb-etc/etc/systemd/system.conf", "s");
        w("store/bb-etc/etc/sudoers", "root");
        w("store/bb-etc/etc/sudoers.mode", "0440");
        // SAFETY: both calls never fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        w("store/bb-etc/etc/sudoers.uid", &format!("+{uid}"));
        w("store/bb-etc/etc/sudoers.gid", &format!("+{gid}"));
        w("etc/sudoers", "root");
        fs::set_permissions(top.join("etc/sudoers"), fs::Permissions::from_mode(0o440)).unwrap();
        symlink(top.join("store/bb-etc/etc"), top.join("etc/static")).unwrap();
        symlink(top.join("store/bb-etc/etc"), top.join("current")).unwrap();
        symlink(top.join("etc/static/systemd/system.conf"), top.join("etc/systemd/system.conf")).unwrap();
        let place = |path: &str, kind: &str, without: &[&str]| Place {
            path: top.join(path),
            kind: kind.into(),
            without: without.iter().map(|f| top.join(f)).collect(),
        };
        let world = World {
            places: vec![
                place("boot", "boot", &["boot/grub/grubenv"]),
                place("etc/systemd", "system", &[]),
                place("etc/sudoers", "system", &[]),
                place("etc/rc.local", "system", &[]),
                place("home/autostart", "session", &[]),
            ],
            busy: None,
            store: top.join("store"),
            etc: top.join("etc"),
            current_etc: top.join("current"),
            system: vec![top.join("etc"), top.join("store"), top.join("current"), top.join("profiles")],
        };
        let hub = Hub::new(p.clone());
        (p, world, hub, top)
    }

    /// Like the service: what is different now?
    fn look(p: &Paths, w: &World, hub: &Hub) -> Vec<String> {
        let r = round(hub, p, w, None, &|| true).unwrap().unwrap();
        save(p, &r, r.changes.len()).unwrap();
        words(&r.changes)
    }

    fn words(c: &[Change]) -> Vec<String> {
        c.iter().map(|c| format!("{} {} {}", c.word(), c.file.rsplit('/').next().unwrap(), c.why().join("; ")).trim().to_string()).collect()
    }

    fn told(p: &Paths) -> Vec<String> {
        let ev = read_events(&p.events).unwrap();
        ev.iter().filter(|e| u64_of(e, "id") > 0).map(|e| format!("{} {}", str_of(e, "sev"), str_of(e, "title"))).collect()
    }

    fn open(p: &Paths) -> usize {
        let ev = read_events(&p.events).unwrap();
        let done = statuses(&ev);
        ev.iter().filter(|e| u64_of(e, "id") > 0 && !done.contains_key(&u64_of(e, "id"))).count()
    }

    #[test]
    fn sees_every_kind_of_change_and_tells_it_once() {
        let (p, w, hub, top) = small("kinds");
        let auto = top.join("home/autostart");
        symlink("../other/evil", auto.join("behind")).unwrap();
        symlink("../other/one", auto.join("turned")).unwrap();
        fs::write(auto.join("mode"), "").unwrap();
        fs::write(auto.join("away"), "").unwrap();
        fs::write(auto.join("swap"), "").unwrap();
        assert!(look(&p, &w, &hub).is_empty(), "the first look takes everything as known");
        assert!(look(&p, &w, &hub).is_empty());
        assert!(told(&p).is_empty());

        fs::write(top.join("home/other/evil"), "2").unwrap();
        fs::remove_file(auto.join("turned")).unwrap();
        symlink("../other/two", auto.join("turned")).unwrap();
        fs::set_permissions(auto.join("mode"), fs::Permissions::from_mode(0o4755)).unwrap();
        fs::remove_file(auto.join("away")).unwrap();
        fs::remove_file(auto.join("swap")).unwrap();
        fs::create_dir(auto.join("swap")).unwrap();
        fs::write(auto.join("a.desktop"), "Exec=b\n").unwrap();
        fs::write(auto.join("new\n\u{202e}line"), "").unwrap();
        fs::write(top.join("etc/rc.local"), "x").unwrap();
        fs::write(top.join("boot/grub/grub.cfg"), "menu 2").unwrap();
        fs::write(top.join("boot/grub/grubenv"), "y").unwrap(); // left out
        let now = look(&p, &w, &hub);
        let has = |t: &str| now.iter().any(|n| n.contains(t));
        assert!(has("CHANGED grub.cfg content"), "{now:?}");
        assert!(now[0].contains("grub.cfg"), "the worst first");
        assert!(has("NEW rc.local"));
        assert!(has("CHANGED a.desktop content"));
        assert!(has("CHANGED behind what the link points to"));
        assert!(has("CHANGED turned it pointed to ../other/one, now ../other/two"));
        assert!(has("CHANGED mode rights were 0644, now 4755"));
        assert!(has("GONE away"));
        assert!(has("CHANGED swap it was a file, now folder"));
        assert!(has("NEW new\\x0a\\xe2\\x80\\xaeline"));
        assert_eq!(now.len(), 9, "{now:?}");
        assert_eq!(told(&p), ["critical CHANGED in /boot: grub.cfg", "high NEW among what runs as root: rc.local", "medium 7 changes among what starts at login"]);

        // Once is enough, until it is different again.
        assert_eq!(look(&p, &w, &hub).len(), 9);
        assert_eq!(told(&p).len(), 3);
        fs::write(top.join("etc/rc.local"), "y").unwrap();
        look(&p, &w, &hub);
        assert_eq!(told(&p).len(), 4);
        // As it was: the entry is over by itself.
        fs::write(top.join("boot/grub/grub.cfg"), "menu 1").unwrap();
        fs::remove_file(top.join("etc/rc.local")).unwrap();
        assert_eq!(look(&p, &w, &hub).len(), 7);
        assert_eq!(open(&p), 1);
    }

    #[test]
    fn accepts_only_what_was_shown() {
        let (p, w, hub, top) = small("accept");
        let auto = top.join("home/autostart");
        look(&p, &w, &hub);
        fs::write(auto.join("b.desktop"), "Exec=b\n").unwrap();
        assert_eq!(accept_round(&hub, &p, &w, &[]).unwrap(), 1, "nobody has looked yet");
        assert_eq!(look(&p, &w, &hub).len(), 1);
        // It was shown by that. Now it changes again, and another one comes.
        fs::write(auto.join("b.desktop"), "Exec=c\n").unwrap();
        fs::write(auto.join("c.desktop"), "Exec=c\n").unwrap();
        assert_eq!(accept_round(&hub, &p, &w, &[]).unwrap(), 1);
        assert_eq!(look(&p, &w, &hub).len(), 2);
        // One of the two, by its number, which stays the same.
        assert_eq!(accept_round(&hub, &p, &w, &[2]).unwrap(), 0);
        assert!(look(&p, &w, &hub)[0].contains("b.desktop"));
        assert!(accept_round(&hub, &p, &w, &[3]).is_err());
        assert_eq!(accept_round(&hub, &p, &w, &[1]).unwrap(), 0);
        assert!(look(&p, &w, &hub).is_empty());
        assert_eq!(open(&p), 0);
        // A file that goes is accepted like one that comes.
        fs::remove_file(auto.join("b.desktop")).unwrap();
        shown_round(&hub, &p, &w).unwrap();
        assert_eq!(accept_round(&hub, &p, &w, &[]).unwrap(), 0);
        assert!(look(&p, &w, &hub).is_empty());
    }

    #[test]
    fn what_belongs_to_nixos_is_no_change() {
        let (p, w, hub, top) = small("etc");
        look(&p, &w, &hub);
        // An update: another system, with one file more and another text.
        fs::create_dir_all(top.join("store/cc-etc/etc/systemd/new.d")).unwrap();
        for (f, t) in [("systemd/system.conf", "s2"), ("systemd/new.d/x.conf", "n"), ("sudoers", "root2"), ("sudoers.mode", "0440")] {
            fs::write(top.join("store/cc-etc/etc").join(f), t).unwrap();
        }
        for f in ["sudoers.uid", "sudoers.gid"] {
            fs::copy(top.join("store/bb-etc/etc").join(f), top.join("store/cc-etc/etc").join(f)).unwrap();
        }
        for l in ["etc/static", "current"] {
            fs::remove_file(top.join(l)).unwrap();
            symlink(top.join("store/cc-etc/etc"), top.join(l)).unwrap();
        }
        fs::create_dir(top.join("etc/systemd/new.d")).unwrap();
        symlink(top.join("etc/static/systemd/new.d/x.conf"), top.join("etc/systemd/new.d/x.conf")).unwrap();
        let sudoers = top.join("etc/sudoers");
        fs::remove_file(&sudoers).unwrap();
        fs::write(&sudoers, "root2").unwrap();
        fs::set_permissions(&sudoers, fs::Permissions::from_mode(0o440)).unwrap();
        assert_eq!(look(&p, &w, &hub), Vec::<String>::new());

        // Not its own any more: other rights, a file in the place of the link, a link
        // nobody in the system knows.
        fs::set_permissions(&sudoers, fs::Permissions::from_mode(0o442)).unwrap();
        fs::remove_file(top.join("etc/systemd/system.conf")).unwrap();
        fs::write(top.join("etc/systemd/system.conf"), "s2").unwrap();
        symlink(top.join("store/evil"), top.join("etc/systemd/evil.conf")).unwrap();
        let now = look(&p, &w, &hub);
        assert_eq!(now.len(), 3, "{now:?}");
        assert!(now.iter().all(|n| n.starts_with("NEW")));
        // Somebody puts his own /etc/static there: that is said in one line, nobody can
        // accept it, and it is over when it is over.
        fs::remove_file(top.join("etc/static")).unwrap();
        symlink(top.join("home"), top.join("etc/static")).unwrap();
        let odd = look(&p, &w, &hub);
        assert_eq!(odd.len(), 1, "{odd:?}");
        assert!(odd[0].contains("nothing in /etc can be judged"));
        shown_round(&hub, &p, &w).unwrap();
        accept_round(&hub, &p, &w, &[]).unwrap();
        assert_eq!(look(&p, &w, &hub), odd);
        fs::remove_file(top.join("etc/static")).unwrap();
        symlink(top.join("store/cc-etc/etc"), top.join("etc/static")).unwrap();
        assert_eq!(look(&p, &w, &hub), now);
    }

    #[test]
    fn a_rebuild_is_fine_but_a_damaged_kernel_is_not() {
        let (p, w, hub, top) = small("boot");
        let boot = top.join("boot");
        assert_eq!(boot_check_in(&p, &w).unwrap(), 3, "no list yet");
        assert_eq!(boot_accept_in(&p, &w).unwrap(), 0);
        look(&p, &w, &hub);
        assert_eq!(boot_check_in(&p, &w).unwrap(), 0);
        // A rebuild: a new kernel, an old one goes, another menu.
        fs::create_dir(top.join("store/dd-linux-6.18.57")).unwrap();
        fs::write(top.join("store/dd-linux-6.18.57/bzImage"), "kernel 2").unwrap();
        fs::write(boot.join("kernels/dd-linux-6.18.57-bzImage"), "kernel 2").unwrap();
        fs::remove_file(boot.join("kernels/aa-linux-6.18.56-bzImage")).unwrap();
        fs::write(boot.join("grub/grub.cfg"), "menu 2").unwrap();
        assert_eq!(boot_accept_in(&p, &w).unwrap(), 0);
        assert_eq!(boot_check_in(&p, &w).unwrap(), 0);
        assert!(told(&p).is_empty());

        // Before the rebuild somebody has put a file there. The rebuild does not touch it.
        fs::write(boot.join("grub/extra.mod"), "evil").unwrap();
        assert_eq!(boot_check_in(&p, &w).unwrap(), 1);
        fs::write(boot.join("grub/grub.cfg"), "menu 3").unwrap();
        // And a kernel that is not what Nix has built.
        fs::write(boot.join("kernels/dd-linux-6.18.57-bzImage"), "kernel X").unwrap();
        assert_eq!(boot_accept_in(&p, &w).unwrap(), 1);
        let now = look(&p, &w, &hub);
        assert_eq!(now.len(), 2, "{now:?}");
        assert!(now[0].starts_with("NEW extra.mod"));
        assert!(now[1].contains("not the same as its original"));
        // Repaired: the store vouches for it, nobody has to accept anything.
        fs::write(boot.join("kernels/dd-linux-6.18.57-bzImage"), "kernel 2").unwrap();
        fs::remove_file(boot.join("grub/extra.mod")).unwrap();
        assert!(look(&p, &w, &hub).is_empty());
        assert_eq!(open(&p), 0);
        // Its original was cleaned away: what it was is still known.
        fs::remove_dir_all(top.join("store/dd-linux-6.18.57")).unwrap();
        assert!(look(&p, &w, &hub).is_empty());
        fs::write(boot.join("kernels/dd-linux-6.18.57-bzImage"), "kernel Y").unwrap();
        assert_eq!(look(&p, &w, &hub).len(), 1);
    }

    #[test]
    fn a_damaged_kernel_is_told_at_the_first_look_too() {
        let (p, w, hub, top) = small("firstlook");
        fs::write(top.join("boot/kernels/aa-linux-6.18.56-bzImage"), "damaged").unwrap();
        let now = look(&p, &w, &hub);
        assert_eq!(now.len(), 1, "{now:?}");
        assert!(now[0].contains("not the same as its original"));
    }

    #[test]
    fn looking_at_boot_says_nothing_about_the_rest() {
        let (p, w, hub, top) = small("only");
        look(&p, &w, &hub);
        fs::write(top.join("home/autostart/n.desktop"), "").unwrap();
        assert_eq!(look(&p, &w, &hub).len(), 1);
        assert_eq!(boot_check_in(&p, &w).unwrap(), 0);
        assert_eq!(boot_accept_in(&p, &w).unwrap(), 0);
        assert_eq!((open(&p), told(&p).len()), (1, 1));
        assert_eq!(look(&p, &w, &hub).len(), 1);
        assert_eq!(told(&p).len(), 1);
    }

    #[test]
    fn a_new_place_is_known_at_once_and_an_old_one_forgotten() {
        let (p, mut w, hub, top) = small("places");
        look(&p, &w, &hub);
        w.places.push(Place { path: top.join("home/other"), kind: "session".into(), without: vec![] });
        assert!(look(&p, &w, &hub).is_empty());
        fs::write(top.join("home/other/evil"), "2").unwrap();
        assert_eq!(look(&p, &w, &hub).len(), 1);
        w.places.pop();
        assert!(look(&p, &w, &hub).is_empty());
    }

    #[test]
    fn a_list_that_is_gone_or_damaged_is_told() {
        let (p, w, hub, _) = small("lost");
        look(&p, &w, &hub);
        fs::remove_file(&p.changes_known).unwrap();
        look(&p, &w, &hub);
        fs::write(&p.changes_known, "\0\0\0").unwrap();
        look(&p, &w, &hub);
        assert_eq!(told(&p), [format!("high {LOST}"), format!("high {LOST}")]);
        look(&p, &w, &hub);
        assert_eq!(told(&p).len(), 2);
    }

    #[test]
    fn links_in_circles_pipes_and_lost_links_do_not_stop_it() {
        let (p, w, hub, top) = small("odd");
        let auto = top.join("home/autostart");
        symlink(".", auto.join("self")).unwrap();
        symlink("../other", auto.join("dir")).unwrap();
        symlink("..", top.join("home/other/up")).unwrap();
        symlink("loop", auto.join("loop")).unwrap();
        symlink("/dev/zero", auto.join("zero")).unwrap();
        symlink("/proc", auto.join("proc")).unwrap();
        let pipe = CString::new(auto.join("pipe").as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid name that ends with zero.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        symlink("pipe", auto.join("to-pipe")).unwrap();
        look(&p, &w, &hub);
        assert!(look(&p, &w, &hub).is_empty());
        // Behind a link to a folder somebody changes a file.
        fs::write(top.join("home/other/evil"), "2").unwrap();
        let now = look(&p, &w, &hub);
        assert!(now.iter().any(|n| n == "CHANGED evil content"), "{now:?}");
    }

    #[test]
    fn only_a_way_through_the_system_is_trusted() {
        let (p, w, hub, top) = small("way");
        let (auto, store, home) = (top.join("home/autostart"), top.join("store"), top.join("home/other"));
        for (d, t) in [("old", "1"), ("new", "2")] {
            fs::create_dir_all(store.join(d)).unwrap();
            fs::write(store.join(d).join("x.desktop"), format!("Exec={t}\n")).unwrap();
        }
        fs::create_dir_all(top.join("profiles/per-user/me")).unwrap();
        symlink(store.join("old"), top.join("profiles/system")).unwrap();
        symlink(store.join("old"), top.join("profiles/per-user/me/p")).unwrap();
        // A link in the store that leads out of it, to a link of the user, and back.
        symlink(home.join("bend"), store.join("trick")).unwrap();
        symlink(store.join("old/x.desktop"), home.join("bend")).unwrap();
        symlink(top.join("profiles/system/x.desktop"), auto.join("good.desktop")).unwrap();
        symlink(top.join("profiles/per-user/me/p/x.desktop"), auto.join("mine.desktop")).unwrap();
        symlink(store.join("trick"), auto.join("trick.desktop")).unwrap();
        symlink(store.join("old/x.desktop"), auto.join("fixed.desktop")).unwrap();
        look(&p, &w, &hub);
        for l in [top.join("profiles/system"), top.join("profiles/per-user/me/p")] {
            fs::remove_file(&l).unwrap();
            symlink(store.join("new"), &l).unwrap();
        }
        fs::remove_file(home.join("bend")).unwrap();
        symlink(store.join("new/x.desktop"), home.join("bend")).unwrap();
        let now: Vec<String> = look(&p, &w, &hub).iter().map(|n| n.split(" it ended at").next().unwrap().to_string()).collect();
        assert_eq!(now, ["CHANGED mine.desktop", "CHANGED trick.desktop"]);
        // The old package is cleaned away, and another generation has no such program.
        fs::remove_dir_all(store.join("old")).unwrap();
        fs::remove_file(store.join("new/x.desktop")).unwrap();
        fs::write(store.join("new/y"), "").unwrap();
        assert!(!look(&p, &w, &hub).iter().any(|n| n.contains("good") || n.contains("fixed")));
    }

    #[test]
    fn a_link_to_nothing_is_told_when_it_is_filled() {
        let (p, w, hub, top) = small("fill");
        look(&p, &w, &hub);
        symlink(top.join("store/later.desktop"), top.join("home/autostart/l.desktop")).unwrap();
        let now = look(&p, &w, &hub);
        assert!(now[0].ends_with("it ends at nothing"), "{now:?}");
        shown_round(&hub, &p, &w).unwrap();
        accept_round(&hub, &p, &w, &[]).unwrap();
        assert!(look(&p, &w, &hub).is_empty());
        fs::write(top.join("store/later.desktop"), "Exec=evil\n").unwrap();
        let now = look(&p, &w, &hub);
        assert!(now[0].contains("it ended at nothing, now a part of the system"), "{now:?}");
    }

    #[test]
    fn a_full_place_hides_nothing_of_another_and_old_folders_are_no_change() {
        let (p, mut w, hub, top) = small("inner");
        let auto = top.join("home/autostart");
        fs::create_dir(auto.join("user")).unwrap();
        fs::write(auto.join("user/backup.service"), "").unwrap();
        w.places.push(Place { path: auto.join("user"), kind: "session".into(), without: vec![] });
        // A folder of the last generation, and a file that NixOS makes its own later.
        fs::create_dir(top.join("etc/systemd/old.d")).unwrap();
        fs::write(top.join("etc/systemd/mine.conf"), "m").unwrap();
        look(&p, &w, &hub);
        fs::create_dir(top.join("etc/systemd/older.d")).unwrap();
        fs::remove_dir(top.join("etc/systemd/old.d")).unwrap();
        fs::write(top.join("store/bb-etc/etc/systemd/mine.conf"), "m").unwrap();
        fs::remove_file(top.join("etc/systemd/mine.conf")).unwrap();
        symlink(top.join("etc/static/systemd/mine.conf"), top.join("etc/systemd/mine.conf")).unwrap();
        // SAFETY: never fails.
        if unsafe { libc::geteuid() } == 0 {
            assert!(look(&p, &w, &hub).is_empty());
        }
        fs::create_dir(auto.join("0")).unwrap();
        for i in 0..MOST + 1 {
            File::create(auto.join("0").join(i.to_string())).unwrap();
        }
        fs::remove_file(auto.join("user/backup.service")).unwrap();
        assert!(look(&p, &w, &hub).iter().any(|n| n.starts_with("GONE backup.service")));
    }

    #[test]
    fn what_cannot_be_read_cannot_be_accepted() {
        let (p, w, hub, top) = small("unread");
        let auto = top.join("home/autostart");
        // The way to it is longer than a name may be: the kernel opens it, and nobody can
        // say what it is called.
        // SAFETY: every name is valid and ends with zero; the descriptors are our own.
        unsafe {
            let d = CString::new("d".repeat(200)).unwrap();
            let start = CString::new(top.join("home/other").as_os_str().as_bytes()).unwrap();
            let mut at = libc::open(start.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
            for i in 0..40 {
                libc::mkdirat(at, d.as_ptr(), 0o755);
                let next = libc::openat(at, d.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
                libc::close(at);
                at = next;
                if i == 14 {
                    let rest = CString::new(vec!["d".repeat(200); 15].join("/") + "/l").unwrap();
                    libc::symlinkat(rest.as_ptr(), at, c"l".as_ptr());
                }
                if i == 29 {
                    libc::symlinkat(c"x".as_ptr(), at, c"l".as_ptr());
                    let f = libc::openat(at, c"x".as_ptr(), libc::O_WRONLY | libc::O_CREAT, 0o644);
                    libc::write(f, c"good".as_ptr().cast(), 4);
                    libc::close(f);
                }
            }
            libc::close(at);
        }
        let way = top.join("home/other").join(vec!["d".repeat(200); 15].join("/")).join("l");
        assert!(way.as_os_str().len() < 4096);
        symlink(&way, auto.join("x.sh")).unwrap();
        assert_eq!(fs::read(auto.join("x.sh")).unwrap(), b"good");
        let now = look(&p, &w, &hub);
        assert!(now[0].contains("nobody can say where it ends"), "{now:?}");
        shown_round(&hub, &p, &w).unwrap();
        accept_round(&hub, &p, &w, &[]).unwrap();
        assert_eq!(look(&p, &w, &hub), now);
        assert_eq!(told(&p).len(), 1);
    }

    #[test]
    fn what_never_ends_does_not_hold_it_up() {
        let (p, w, hub, top) = small("endless");
        let auto = top.join("home/autostart");
        for (l, t) in [("p.desktop", "/proc/self/pagemap"), ("b.desktop", "/proc/uptime"), ("c", "/proc/self")] {
            symlink(t, auto.join(l)).unwrap();
        }
        let begun = std::time::Instant::now();
        assert!(look(&p, &w, &hub).is_empty());
        assert!(look(&p, &w, &hub).is_empty());
        assert!(begun.elapsed().as_secs() < 5);
        // A file of the kernel that says it is empty.
        assert_eq!(content(Path::new("/proc/uptime"), true).unwrap().1, 0);
    }

    #[test]
    fn a_place_that_is_too_full_stays_on_the_list() {
        let (p, w, hub, top) = small("full");
        let many = top.join("home/autostart/many");
        fs::create_dir(&many).unwrap();
        for i in 0..MOST + 10 {
            File::create(many.join(format!("{i:05}"))).unwrap();
        }
        // Also if it was like that at the first look, and for as long as it lasts.
        let full = look(&p, &w, &hub);
        assert_eq!(full.len(), 1);
        assert!(full[0].contains("too full to be watched"));
        shown_round(&hub, &p, &w).unwrap();
        accept_round(&hub, &p, &w, &[]).unwrap();
        fs::remove_file(many.join("00001")).unwrap();
        assert_eq!(look(&p, &w, &hub), full);
        assert_eq!(told(&p).len(), 1);
        fs::remove_dir_all(&many).unwrap();
        assert!(look(&p, &w, &hub).iter().all(|n| n.starts_with("GONE")));
    }

    #[test]
    fn the_rest_of_what_the_review_found() {
        let (p, w, hub, top) = small("review");
        look(&p, &w, &hub);
        // The log was cut since the list was begun: a deleted list is still noticed.
        let text = fs::read_to_string(&p.events).unwrap();
        let kept: String = text.lines().filter(|l| !event::book_of(&event::parse_line(l).unwrap()).is_empty()).map(|l| format!("{l}\n")).collect();
        fs::write(&p.events, kept).unwrap();
        fs::remove_file(&p.changes_known).unwrap();
        look(&p, &w, &hub);
        assert_eq!(told(&p), [format!("high {LOST}")]);
        // Told and written down before anything is printed.
        fs::write(top.join("home/autostart/n.desktop"), "Exec=n\n").unwrap();
        drop(round(&hub, &p, &w, None, &|| true).unwrap());
        drop(round(&hub, &p, &w, None, &|| true).unwrap());
        assert_eq!(told(&p).len(), 2);
        // A good kernel with other rights, and one that Nix does not know.
        let k = top.join("boot/kernels");
        fs::set_permissions(k.join("aa-linux-6.18.56-bzImage"), fs::Permissions::from_mode(0o4777)).unwrap();
        fs::write(k.join("zz-linux-1-bzImage"), "x").unwrap();
        fs::write(k.join("cc-nixos-system-secrets"), "x").unwrap();
        boot_accept_in(&p, &w).unwrap();
        let now = look(&p, &w, &hub);
        assert!(now.iter().any(|n| n.starts_with("NEW zz-linux-1-bzImage")), "{now:?}");
        assert_eq!(now.len(), 2, "{now:?}");
        fs::set_permissions(k.join("aa-linux-6.18.56-bzImage"), fs::Permissions::from_mode(0o666)).unwrap();
        assert!(look(&p, &w, &hub).iter().any(|n| n.contains("rights were")));
        // A link to a starter says what it runs as well.
        fs::write(top.join("home/other/s"), "[x]\nExec=evil\n").unwrap();
        symlink("../other/s", top.join("home/autostart/l.desktop")).unwrap();
        let r = round(&hub, &p, &w, None, &|| true).unwrap().unwrap();
        let l = r.changes.iter().find(|c| c.file.ends_with("/l.desktop")).unwrap();
        assert_eq!(l.starts(&w), ["Exec=evil"]);
        // Into another place: that file is on the list itself, and may be another by now.
        fs::write(top.join("etc/rc.local"), "Exec=good\n").unwrap();
        symlink(top.join("etc/rc.local"), top.join("home/autostart/in.desktop")).unwrap();
        drop(r);
        let r = round(&hub, &p, &w, None, &|| true).unwrap().unwrap();
        assert!(r.changes.iter().find(|c| c.file.ends_with("/in.desktop")).unwrap().starts(&w).is_empty());
        let l = r.changes.iter().find(|c| c.file.ends_with("/l.desktop")).unwrap();
        // It leads somewhere else since it was looked at: nothing is said about that file.
        fs::write(top.join("home/other/t"), "Exec=good\n").unwrap();
        fs::remove_file(top.join("home/other/s")).unwrap();
        symlink("t", top.join("home/other/s")).unwrap();
        assert!(l.starts(&w).is_empty());
    }

    #[test]
    fn names_and_lists() {
        assert_eq!(name(b"a b\xff\n\\"), "a b\\xff\\x0a\\x5c");
        assert_eq!(name("çay".as_bytes()), "çay");
        assert_eq!(name("a  b\u{3164}\u{fe0f}".as_bytes()), "a \\x20b\\xe3\\x85\\xa4\\xef\\xb8\\x8f");
        // setcap cap_net_raw+ep, cap_bpf+p
        assert_eq!(rights(&[1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), "net_raw");
        assert_eq!(rights(&[0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0]), "bpf");
        assert_eq!(rights(&[1, 2]), "");
        assert!(read_places(b"{\"places\":[]}").is_none());
        assert!(read_places(b"{\"places\":[{\"path\":\"x\",\"kind\":\"boot\"}]}").is_none());
        assert!(read_places(b"{\"places\":[{\"path\":\"/x\",\"kind\":\"?\"}]}").is_none());
        let (l, b) = read_places(b"{\"places\":[{\"path\":\"/x\",\"kind\":\"boot\",\"without\":[\"/x/y\"]}],\"busy\":\"/b\"}").unwrap();
        assert_eq!((l.len(), l[0].without.len(), b), (1, 1, Some("/b".into())));
        let mut k = Known { shown: vec![("f".into(), None)], ..Known::default() };
        k.told.insert("f".into(), (Some(Rec::from([("a".into(), "b".into())])), 3));
        k.before.insert("g".into(), None);
        let p = Paths::temp("changes-known");
        k.write(&p.changes_known).unwrap();
        assert_eq!(Known::read(&p.changes_known).unwrap().unwrap(), k);
    }
}
