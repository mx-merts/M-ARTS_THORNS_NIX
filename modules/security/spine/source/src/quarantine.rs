//! Quarantine: a locked place for files SPINE does not trust.
//!
//!   /var/lib/spine/quarantine/12.json              what it was, where it was
//!   /var/lib/spine/quarantine/files/<kind>/...     the file itself (root only)
//!
//! Nothing is lost here: every entry can go back to its place, and only DELETE
//! deletes. The record is on the disk BEFORE anything is moved, so an unplugged
//! drive leaves either the file in its old place or a complete entry; `settle`
//! finishes what was cut off.
//!
//! Which part of a folder is taken is decided the careful way round: only the
//! file, unless everything speaks for the whole folder (`Places::candidate` and
//! `arrived_together`).
//!
//! These functions run as root on paths a user program can change at any
//! moment. So no symbolic link is ever followed, a file is moved relative to its
//! opened folder, and afterwards it is checked that the right one was moved.

use crate::allow;
use crate::event::{self, read_events, threats, Hub, ThreatView};
use crate::paths::Paths;
use crate::util;
use serde_json::{json, Value};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, DirBuilder, File, FileTimes, OpenOptions, Permissions};
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{chown, fchown, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

/// A folder is "just unpacked" if it is not older than this when the threat in
/// it is found.
const FRESH: Duration = Duration::from_secs(86_400);
/// Things that arrive together follow each other without a longer pause.
const PAUSE: Duration = Duration::from_secs(60);
/// A bigger folder is no download; also a limit for the time this may take.
const MANY: usize = 100_000;
/// FIX waits until nothing was written for this long.
const QUIET: Duration = Duration::from_secs(10);

fn other(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// Where files may be taken from and put back to. Everything else (the system,
/// other programs' data, /home itself) is out of reach.
pub struct Places {
    pub homes: PathBuf,
    /// The guarded folders (Downloads, Desktop).
    pub folders: Vec<PathBuf>,
    /// The drives that are connected now.
    pub drives: Vec<PathBuf>,
}

impl Places {
    /// The folder a file must stay below: the user's home, or its drive.
    pub fn base(&self, path: &Path) -> Option<PathBuf> {
        let plain = path.components().skip(1).all(|c| matches!(c, Component::Normal(_)));
        if !path.is_absolute() || !plain {
            return None;
        }
        if let Some(d) = self.drives.iter().find(|d| path.starts_with(d) && path != d.as_path()) {
            return Some(d.clone());
        }
        let mut rest = path.strip_prefix(&self.homes).ok()?.components();
        let user = rest.next()?;
        rest.next()?; // the home itself is not a file in it
        Some(self.homes.join(user))
    }

    /// The only folder that may ever be taken whole: one that lies directly in a
    /// guarded folder. So never a home, never Downloads, Desktop or Documents
    /// themselves, never a drive, and nothing that contains one of these.
    fn candidate(&self, file: &Path) -> Option<PathBuf> {
        let guarded = self.folders.iter().filter(|g| file.starts_with(g)).max_by_key(|g| g.components().count())?;
        let home = self.base(file).filter(|b| b.starts_with(&self.homes))?;
        if !guarded.starts_with(&home) || *guarded == home {
            return None;
        }
        let mut rest = file.strip_prefix(guarded).ok()?.components();
        let top = guarded.join(rest.next()?);
        rest.next()?; // the file lies directly in the guarded folder
        let special = |p: &PathBuf| p.starts_with(&top);
        let hidden = top.file_name()?.as_bytes().starts_with(b".");
        (!hidden && !self.folders.iter().any(special) && !self.drives.iter().any(special)).then_some(top)
    }
}

/// A folder that may be taken whole.
struct Whole {
    files: u64,
    bytes: u64,
    /// When the last part of it arrived.
    last: SystemTime,
}

/// A folder that was made in one go and not touched since; None = no, or not
/// sure. `seen`: when the threat in it was found.
fn arrived_together(top: &Path, seen: SystemTime) -> Option<Whole> {
    let first = fs::symlink_metadata(top).ok()?;
    if !first.is_dir() {
        return None; // also: a link to a folder
    }
    let mut born = vec![first.created().ok()?];
    let mut worked_on = first.modified().ok()?;
    let (mut files, mut bytes) = (0, 0);
    let mut todo = vec![top.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in fs::read_dir(dir).ok()? {
            let entry = entry.ok()?;
            let m = fs::symlink_metadata(entry.path()).ok()?;
            let project = [".git", ".hg", ".svn"].iter().any(|p| entry.file_name() == *p);
            if project || m.dev() != first.dev() || born.len() >= MANY {
                return None;
            }
            born.push(m.created().ok()?);
            worked_on = worked_on.max(m.modified().ok()?);
            if m.is_dir() {
                todo.push(entry.path());
            } else {
                files += 1;
                bytes += m.size();
            }
        }
    }
    let ok = together(&mut born, worked_on, seen); // sorts them
    ok.then(|| Whole { files, bytes, last: worked_on.max(born[born.len() - 1]) })
}

/// `born`: when each part was made. `worked_on`: the newest change of a content.
fn together(born: &mut [SystemTime], worked_on: SystemTime, seen: SystemTime) -> bool {
    born.sort();
    let (Some(first), Some(last)) = (born.first(), born.last()) else { return false };
    let pause = born.windows(2).any(|w| w[1].duration_since(w[0]).is_ok_and(|d| d > PAUSE));
    // An unpacked file keeps its old date; a newer one was edited here.
    let edited = worked_on.duration_since(*last).is_ok_and(|d| d > PAUSE);
    // Found long before the folder was made: that was another folder.
    let fresh = seen.duration_since(*first).map_or_else(|e| e.duration() <= PAUSE, |d| d <= FRESH);
    !pause && !edited && fresh
}

/// One entry of the quarantine.
#[derive(Clone, Debug)]
pub struct Entry {
    pub id: u64,
    /// "moving" -> "kept" -> "restoring" or "deleting"
    pub state: String,
    pub ts: u64,
    pub kind: String,
    pub sev: String,
    /// Where it was.
    pub from: PathBuf,
    /// Where it is, below files/.
    item: PathBuf,
    pub folder: bool,
    pub files: u64,
    pub bytes: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    /// Times of a file that had to be copied (another drive).
    mtime: i64,
    /// All threats that lie in it, with the state they had: (number, state).
    pub threats: Vec<(u64, String)>,
    /// The one the user asked to restore.
    asked: u64,
}

/// Paths can hold any bytes; JSON cannot.
fn hex(p: &Path) -> String {
    p.as_os_str().as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<PathBuf> {
    let one = |i: usize| s.get(i..i + 2).and_then(|x| u8::from_str_radix(x, 16).ok());
    let bytes: Option<Vec<u8>> = (0..s.len()).step_by(2).map(one).collect();
    bytes.filter(|b| !b.is_empty()).map(|b| OsString::from_vec(b).into())
}

impl Entry {
    fn json(&self) -> Value {
        json!({"id": self.id, "state": self.state, "ts": self.ts, "kind": self.kind, "sev": self.sev,
            "from": self.from.to_string_lossy(), "from_hex": hex(&self.from), "item": self.item.to_string_lossy(),
            "folder": self.folder, "files": self.files, "bytes": self.bytes, "uid": self.uid, "gid": self.gid,
            "mode": self.mode, "mtime": self.mtime, "threats": self.threats, "asked": self.asked})
    }

    fn from_json(v: &Value) -> Option<Entry> {
        let text = |k: &str| v.get(k)?.as_str().map(str::to_string);
        let num = |k: &str| v.get(k)?.as_u64();
        let small = |k: &str| num(k).and_then(|n| u32::try_from(n).ok());
        let item = PathBuf::from(text("item")?);
        if !item.is_relative() || !item.components().all(|c| matches!(c, Component::Normal(_))) {
            return None;
        }
        Some(Entry {
            id: num("id")?,
            state: text("state")?,
            ts: num("ts")?,
            kind: text("kind")?,
            sev: text("sev")?,
            from: unhex(&text("from_hex")?)?,
            item,
            folder: v.get("folder")?.as_bool()?,
            files: num("files")?,
            bytes: num("bytes")?,
            uid: small("uid")?,
            gid: small("gid")?,
            mode: small("mode")?,
            mtime: v.get("mtime")?.as_i64()?,
            threats: serde_json::from_value(v.get("threats")?.clone()).ok()?,
            asked: num("asked")?,
        })
    }

    pub fn holds(&self, id: u64) -> bool {
        self.threats.iter().any(|(t, _)| *t == id)
    }
}

/// Every complete record, oldest first. Readable without sudo (wheel).
pub fn entries(dir: &Path) -> Vec<Entry> {
    let mut all: Vec<Entry> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|f| f.path().extension() == Some(OsStr::new("json")))
        .filter_map(|f| Entry::from_json(&serde_json::from_slice(&fs::read(f.path()).ok()?).ok()?))
        .collect();
    all.sort_by_key(|e| (e.ts, e.id));
    all
}

fn cstring(s: &OsStr) -> io::Result<CString> {
    Ok(CString::new(s.as_bytes())?)
}

/// Opens a folder; fails if any part of the path is a symbolic link. Step by step
/// and not with openat2(), which could do it in one call: systemd turns that off
/// ("Function not implemented") in services with RestrictSUIDSGID.
fn open_dir(path: &Path) -> io::Result<File> {
    let mut dir = File::open("/")?;
    let mut parts = path.components();
    if parts.next() != Some(Component::RootDir) {
        return Err(other("not a full path"));
    }
    for part in parts {
        let Component::Normal(name) = part else { return Err(other("not a plain path")) };
        dir = open_in(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    }
    Ok(dir)
}

fn open_in(dir: &File, name: &OsStr, flags: i32, mode: u32) -> io::Result<File> {
    let c = cstring(name)?;
    let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: valid descriptor and NUL-terminated name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), flags, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created, owned by nobody else.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn unlink_in(dir: &File, name: &OsStr) -> io::Result<()> {
    let c = cstring(name)?;
    // SAFETY: valid descriptor and NUL-terminated name.
    match unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Moves within one filesystem and never replaces anything.
fn rename(from: (&File, &OsStr), to: (&File, &OsStr)) -> io::Result<()> {
    let (a, b) = (cstring(from.1)?, cstring(to.1)?);
    let call = |flags| {
        // SAFETY: valid descriptors and NUL-terminated names.
        match unsafe { libc::renameat2(from.0.as_raw_fd(), a.as_ptr(), to.0.as_raw_fd(), b.as_ptr(), flags) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    };
    match call(libc::RENAME_NOREPLACE) {
        // Some drives (NTFS through FUSE) do not know this flag: look first.
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => match open_in(to.0, to.1, libc::O_PATH, 0) {
            Err(e) if e.kind() == ErrorKind::NotFound => call(0),
            Err(e) => Err(e),
            Ok(_) => Err(ErrorKind::AlreadyExists.into()),
        },
        r => r,
    }
}

fn split(path: &Path) -> io::Result<(&Path, &OsStr)> {
    path.parent().zip(path.file_name()).ok_or_else(|| other("not a file in a folder"))
}

/// The log shows bytes that are no valid text as U+FFFD (old zip files are full
/// of such names): finds the real name, if only one fits.
fn real_path(shown: &str) -> io::Result<PathBuf> {
    let shown = Path::new(shown);
    let mut real = PathBuf::new();
    for part in shown.components() {
        let name = part.as_os_str();
        if !name.to_string_lossy().contains('\u{FFFD}') {
            real.push(name);
            continue;
        }
        let mut fits = fs::read_dir(&real)?.flatten().filter(|e| e.file_name().to_string_lossy() == name.to_string_lossy());
        match (fits.next(), fits.next()) {
            (Some(one), None) => real.push(one.file_name()),
            (None, _) => return Err(ErrorKind::NotFound.into()),
            _ => return Err(other("several files have a name like that")),
        }
    }
    Ok(real)
}

/// "trojan or similar malware" -> "trojan-or-similar-malware"
fn plain(s: &str, longest: usize, keep: &str) -> String {
    let s: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || keep.contains(c) { c } else { '-' }).take(longest).collect();
    s.trim_matches(|c| c == '-' || c == '.').to_string()
}

/// Copies and makes sure that it is on the disk.
fn copy(from: &mut File, to: &mut File) -> io::Result<()> {
    io::copy(from, to)?;
    to.sync_all()
}

/// Does a program have this file open for writing? The kernel gives a read lease
/// only if nobody does. (The caller must ignore SIGIO.)
fn written_to(file: &File) -> bool {
    // SAFETY: plain system calls on a descriptor we own.
    unsafe {
        if libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_RDLCK) == 0 {
            libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_UNLCK);
            return false;
        }
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN)
}

/// Programs that were started from this file or folder and still run.
fn running(path: &Path) -> Vec<(i32, String)> {
    let list = fs::read_dir("/proc").into_iter().flatten().flatten();
    list.filter_map(|p| {
        let pid: i32 = p.file_name().to_str()?.parse().ok()?;
        let exe = fs::read_link(p.path().join("exe")).ok()?;
        exe.starts_with(path).then(|| (pid, exe.file_name().unwrap_or_default().to_string_lossy().into_owned()))
    })
    .collect()
}

/// What became of a request, for the command line.
#[derive(Debug)]
pub struct Done {
    pub entry: Entry,
    /// Take: programs from it that still run.
    pub running: Vec<(i32, String)>,
    /// Take: the same content has other names (hard links).
    pub names: u64,
    /// Restore: where it is now.
    pub to: PathBuf,
}

pub struct Quarantine {
    paths: Paths,
    hub: Hub,
    /// FIX does it, not the user.
    by_itself: bool,
    /// QUIET, except in tests.
    pub quiet: Duration,
}

impl Quarantine {
    pub fn new(paths: Paths) -> Self {
        Quarantine { hub: Hub::new(paths.clone()), paths, by_itself: false, quiet: QUIET }
    }

    /// For FIX: takes only what is still blocked, and tells the user itself.
    pub fn by_itself(paths: Paths) -> Self {
        Quarantine { by_itself: true, ..Self::new(paths) }
    }

    fn files(&self) -> PathBuf {
        self.paths.quarantine.join("files")
    }

    fn place(&self, e: &Entry) -> PathBuf {
        self.files().join(&e.item)
    }

    fn record(&self, id: u64) -> PathBuf {
        self.paths.quarantine.join(format!("{id}.json"))
    }

    /// Makes the folders; one at a time works in here.
    fn begin(&self) -> io::Result<event::Lock> {
        let root = &self.paths.quarantine;
        DirBuilder::new().recursive(true).mode(0o750).create(root)?;
        DirBuilder::new().recursive(true).mode(0o700).create(self.files())?;
        let _ = chown(root, Some(0), util::wheel_gid());
        event::lock(&root.join("records"))
    }

    fn write(&self, e: &Entry) -> io::Result<()> {
        let (path, tmp) = (self.record(e.id), self.paths.quarantine.join("record.tmp"));
        let mut f = OpenOptions::new().create(true).write(true).truncate(true).mode(0o640).open(&tmp)?;
        f.write_all(e.json().to_string().as_bytes())?;
        f.sync_all()?;
        let _ = chown(&tmp, Some(0), util::wheel_gid());
        fs::rename(&tmp, path)?;
        File::open(&self.paths.quarantine)?.sync_all()
    }

    fn forget(&self, e: &Entry) -> io::Result<()> {
        fs::remove_file(self.record(e.id))?;
        if let Some(kind) = self.place(e).parent() {
            let _ = fs::remove_dir(kind); // only if it is empty
        }
        File::open(&self.paths.quarantine)?.sync_all()
    }

    fn status(&self, id: u64, status: &str, word: &str, sum: Option<&str>) -> io::Result<()> {
        self.hub.set_status(id, status, &format!("#{id} {word}"), sum)
    }

    fn act(&self, title: &str) {
        self.hub.emit("info", "action", title, "", None);
    }

    /// Takes the rights from what was moved here: a program that still stands in
    /// that folder cannot go on using it.
    fn lock_up(&self, e: &Entry) -> io::Result<()> {
        let p = self.place(e);
        // Only root can come here, so the path cannot be changed under us.
        chown(&p, Some(0), Some(0))?;
        fs::set_permissions(&p, Permissions::from_mode(if e.folder { 0o700 } else { 0o600 }))
    }

    /// The move is done: everything that is left to write down.
    fn kept(&self, e: &mut Entry, sum: Option<&str>) -> io::Result<()> {
        self.lock_up(e)?;
        e.state = "kept".into();
        self.write(e)?;
        for (id, _) in &e.threats {
            self.status(*id, "quarantined", "is in quarantine", sum.filter(|_| *id == e.id))?;
        }
        if self.by_itself {
            return Ok(());
        }
        let what = if e.folder { format!("folder, {} files", e.files) } else { "file".into() };
        self.act(&format!("Quarantined #{} {} ({what})", e.id, e.from.display()));
        Ok(())
    }

    /// Finishes what a power cut interrupted. Works only inside the quarantine.
    fn settle_all(&self) -> io::Result<()> {
        for mut e in entries(&self.paths.quarantine) {
            let here = fs::symlink_metadata(self.place(&e)).is_ok();
            match (e.state.as_str(), here) {
                ("kept", _) => {}
                ("moving", true) => self.kept(&mut e, None)?,
                ("moving", false) => {
                    let _ = fs::remove_file(part(&self.place(&e)));
                    self.forget(&e)?; // it never left its place
                }
                ("deleting", _) => self.erase(&e)?,
                (_, true) => {
                    self.lock_up(&e)?;
                    e.state = "kept".into();
                    self.write(&e)?;
                }
                (_, false) => self.is_back(&e, None)?,
            }
        }
        Ok(())
    }

    /// For the start of the daemon: touches nothing if nothing was cut off.
    pub fn settle(&self) -> io::Result<()> {
        if entries(&self.paths.quarantine).iter().all(|e| e.state == "kept") {
            return Ok(());
        }
        let _guard = self.begin()?;
        self.settle_all()
    }

    pub fn threats(&self) -> Vec<ThreatView> {
        threats(&read_events(&self.paths.events).unwrap_or_default())
    }

    /// Is the download or the unpacking over? Taking half of a folder would leave
    /// the other half behind.
    pub fn is_quiet(&self, t: &ThreatView, places: &Places) -> io::Result<bool> {
        let path = real_path(&t.path)?;
        let (dir, name) = split(&path)?;
        let file = open_in(&open_dir(dir)?, name, libc::O_RDONLY, 0)?;
        let m = file.metadata()?;
        let changed = SystemTime::UNIX_EPOCH + Duration::new(m.ctime().max(0) as u64, m.ctime_nsec() as u32);
        let calm = |last: SystemTime| last.elapsed().is_ok_and(|d| d >= self.quiet);
        if written_to(&file) || !calm(changed) {
            return Ok(false);
        }
        let seen = SystemTime::UNIX_EPOCH + Duration::from_secs(t.ts);
        let whole = places.candidate(&path).and_then(|top| arrived_together(&top, seen));
        Ok(whole.map_or(true, |w| calm(w.last)))
    }

    /// Takes the file of a threat, or the whole folder it was unpacked with.
    pub fn take(&self, id: u64, places: &Places, only_file: bool) -> io::Result<Done> {
        let _guard = self.begin()?;
        self.settle_all()?;
        let all = self.threats();
        let t = all.iter().find(|t| t.id == id && !t.path.is_empty()).ok_or_else(|| other(format!("#{id} is not a file in the THREATS book")))?;
        match t.status.as_str() {
            "quarantined" => return self.finish_copy(t),
            "deleted" => return Err(other(format!("#{id} was deleted"))),
            // Allowed or dealt with by the user in this very moment.
            s if self.by_itself && !matches!(s, "held" | "open") => return Err(ErrorKind::NotFound.into()),
            _ => {}
        }
        let path = real_path(&t.path)?;
        if places.base(&path).is_none() {
            return Err(other("SPINE only takes files from the home folders and from connected drives"));
        }
        let (dir, name) = split(&path)?;
        let dir_file = open_dir(dir)?;
        let mut file = open_in(&dir_file, name, libc::O_RDONLY, 0)?;
        let m = file.metadata()?;
        if !m.is_file() {
            return Err(other("this is not a file (any more)"));
        }
        let sum = allow::sha256(&file)?;
        if !t.sha256.is_empty() && t.sha256 != sum {
            return Err(other("the file was changed since it was found; if it is still dangerous, it gets a new number"));
        }

        let seen = SystemTime::UNIX_EPOCH + Duration::from_secs(t.ts);
        let store = fs::metadata(self.files())?.dev();
        let whole = places
            .candidate(&path)
            .filter(|_| !only_file && m.dev() == store)
            .and_then(|top| arrived_together(&top, seen).map(|w| (top, w)));
        let (from, folder, (files, bytes)) = match whole {
            Some((top, w)) => (top, true, (w.files, w.bytes)),
            None => (path.clone(), false, (1, m.size())),
        };
        let (from_dir, from_name) = split(&from)?;
        let from_file = open_dir(from_dir)?;
        let owner = if folder { open_in(&from_file, from_name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?.metadata()? } else { m.clone() };

        let kind = match plain(&t.kind, 60, "") {
            s if s.is_empty() => "unknown".into(),
            s => s,
        };
        let day = util::local_time(util::now()).chars().take(10).collect::<String>();
        let item = Path::new(&kind).join(format!("{day}_{id}_{}", plain(&from_name.to_string_lossy(), 80, "._")));
        let inside = |o: &&ThreatView| {
            o.id > 0 && !matches!(o.status.as_str(), "allowed" | "quarantined" | "deleted") && Path::new(&o.path).starts_with(&from)
        };
        let mut e = Entry {
            id,
            state: "moving".into(),
            ts: util::now(),
            kind: t.kind.clone(),
            sev: t.sev.into(),
            item,
            folder,
            files,
            bytes,
            uid: owner.uid(),
            gid: owner.gid(),
            mode: owner.mode() & 0o7777,
            mtime: m.mtime(),
            threats: if folder { all.iter().filter(inside).map(|o| (o.id, o.status.clone())).collect() } else { Vec::new() },
            asked: 0,
            from: from.clone(),
        };
        if !e.holds(id) {
            e.threats.push((id, t.status.clone()));
        }
        let place = self.place(&e);
        let (kind_dir, item_name) = split(&place)?;
        DirBuilder::new().recursive(true).mode(0o700).create(kind_dir)?;
        let kind_file = File::open(kind_dir)?;
        let running = running(&e.from);

        self.write(&e)?;
        let moved = match rename((&from_file, from_name), (&kind_file, item_name)) {
            Err(x) if x.raw_os_error() == Some(libc::EXDEV) && !e.folder => {
                self.copy_in(&mut file, &sum, &place).and_then(|()| {
                    // Only the file that was copied is removed, nothing newer.
                    let now = open_in(&dir_file, name, libc::O_RDONLY, 0)?.metadata()?;
                    if (now.dev(), now.ino(), now.mtime(), now.size()) != (m.dev(), m.ino(), m.mtime(), m.size()) {
                        fs::remove_file(&place)?;
                        return Err(other("the file was changed while it was being copied"));
                    }
                    unlink_in(&dir_file, name).inspect_err(|_| {
                        let _ = fs::remove_file(&place);
                    })
                })
            }
            Ok(()) => {
                // Was it the right one? Somebody could have swapped it.
                let bad = if e.folder { place.join(path.strip_prefix(&e.from).unwrap_or(&path)) } else { place.clone() };
                match fs::symlink_metadata(bad) {
                    Ok(x) if (x.dev(), x.ino()) == (m.dev(), m.ino()) => Ok(()),
                    _ => {
                        rename((&kind_file, item_name), (&from_file, from_name))?;
                        Err(other("the file was replaced while it was being moved"))
                    }
                }
            }
            r => r,
        };
        if let Err(x) = moved {
            self.forget(&e)?;
            return Err(x);
        }
        kind_file.sync_all()?;
        let _ = from_file.sync_all(); // some drives cannot do this for a folder
        self.kept(&mut e, Some(&sum))?;
        let names = if e.folder { 1 } else { m.nlink() };
        Ok(Done { entry: e, running, names, to: PathBuf::new() })
    }

    /// Its drive was unplugged after the copy was complete and before the original
    /// was removed: then it is still there, and this command ends the job.
    fn finish_copy(&self, t: &ThreatView) -> io::Result<Done> {
        let already = || other(format!("#{} is already in quarantine", t.id));
        let entry = self.find(t.id)?;
        let place = self.place(&entry);
        let (dir, name) = split(&entry.from)?;
        let dir = open_dir(dir).map_err(|_| already())?;
        let left = open_in(&dir, name, libc::O_RDONLY, 0).map_err(|_| already())?;
        let same_disk = left.metadata()?.dev() == fs::metadata(&place)?.dev();
        if entry.folder || same_disk || allow::sha256(&left)? != allow::sha256(&File::open(&place)?)? {
            return Err(already());
        }
        unlink_in(&dir, name)?;
        Ok(Done { entry, running: Vec::new(), names: 1, to: PathBuf::new() })
    }

    /// From another drive: complete and checked before the original goes.
    fn copy_in(&self, file: &mut File, sum: &str, place: &Path) -> io::Result<()> {
        let tmp = part(place);
        let _ = fs::remove_file(&tmp);
        let done = (|| {
            let mut out = OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&tmp)?;
            copy(file, &mut out)?;
            if allow::sha256(&out)? != sum {
                return Err(other("the copy is not the same as the file; nothing was changed"));
            }
            fs::rename(&tmp, place)?;
            File::open(place.parent().unwrap_or(place))?.sync_all()
        })();
        if done.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        done
    }

    fn find(&self, id: u64) -> io::Result<Entry> {
        entries(&self.paths.quarantine)
            .into_iter()
            .find(|e| e.holds(id))
            .ok_or_else(|| other(format!("#{id} is not in quarantine")))
    }

    /// Puts it back where it was and allows the content of #id. Other threats in
    /// the same folder come back as well, but stay blocked.
    pub fn restore(&self, id: u64, places: &Places) -> io::Result<Done> {
        let _guard = self.begin()?;
        self.settle_all()?;
        let mut e = self.find(id)?;
        let (dir, to) = self.way_back(&e, places)?;
        let place = self.place(&e);
        let (kind_dir, item_name) = split(&place)?;
        let kind_file = File::open(kind_dir)?;
        let sum = self.sum_of(&e, id, &place)?;
        let new = !allow::read(&self.paths.allowed).contains(&sum);

        e.state = "restoring".into();
        e.asked = id;
        self.write(&e)?;
        // Before it appears, or the gate would report it again.
        if new {
            allow::set(&self.paths.allowed, &sum, true)?;
        }
        let back = self.unlock(&e).and_then(|()| self.move_out(&e, &kind_file, item_name, &dir, &to));
        let name = match back {
            Ok(n) => n,
            Err(x) => {
                if new {
                    allow::set(&self.paths.allowed, &sum, false)?;
                }
                self.lock_up(&e)?;
                e.state = "kept".into();
                self.write(&e)?;
                return Err(x);
            }
        };
        let _ = dir.sync_all();
        kind_file.sync_all()?;
        let to = to.with_file_name(name);
        self.is_back(&e, Some(&to))?;
        Ok(Done { entry: e, running: Vec::new(), names: 1, to })
    }

    /// The content of a threat that lies in an entry. The weekly scan does not
    /// write it down, so it may have to be worked out here.
    fn sum_of(&self, e: &Entry, id: u64, place: &Path) -> io::Result<String> {
        let t = self.threats().into_iter().find(|t| t.id == id).ok_or_else(|| other(format!("#{id} is not in the log")))?;
        if !t.sha256.is_empty() {
            return Ok(t.sha256);
        }
        let file = match Path::new(&t.path).strip_prefix(&e.from) {
            Ok(rest) if e.folder => real_path(&place.join(rest).to_string_lossy())?,
            _ => place.to_path_buf(),
        };
        allow::sha256(&OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(file)?)
    }

    /// The opened folder it goes to, and the path it gets there. If its old
    /// folder is gone, the nearest one that is still there.
    fn way_back(&self, e: &Entry, places: &Places) -> io::Result<(File, PathBuf)> {
        let base = places.base(&e.from).ok_or_else(|| other(format!("connect its drive first: it was {}", e.from.display())))?;
        let (mut dir, name) = split(&e.from)?;
        loop {
            match open_dir(dir) {
                Ok(f) => return Ok((f, dir.join(name))),
                Err(x) if x.kind() == ErrorKind::NotFound && dir != base => {
                    dir = dir.parent().ok_or(x)?;
                }
                Err(x) => return Err(other(format!("{}: {x}", dir.display()))),
            }
        }
    }

    /// Gives it back to its owner, without the right to run as somebody else.
    fn unlock(&self, e: &Entry) -> io::Result<()> {
        let p = self.place(e);
        chown(&p, Some(e.uid), Some(e.gid))?;
        fs::set_permissions(&p, Permissions::from_mode(e.mode & if e.folder { 0o7777 } else { 0o777 }))
    }

    /// Never replaces a file: if the name is taken, the number is added.
    fn move_out(&self, e: &Entry, kind: &File, item: &OsStr, dir: &File, to: &Path) -> io::Result<OsString> {
        let first = split(to)?.1.to_os_string();
        let second = {
            let (stem, ext) = (to.file_stem().unwrap_or(&first), to.extension().filter(|_| !e.folder));
            let mut n = if e.folder { first.clone() } else { stem.to_os_string() };
            n.push(format!(" ({})", e.id));
            if let Some(x) = ext {
                n.push(".");
                n.push(x);
            }
            n
        };
        for name in [first, second] {
            match rename((kind, item), (dir, &name)) {
                Ok(()) => return Ok(name),
                Err(x) if x.kind() == ErrorKind::AlreadyExists => {}
                Err(x) if x.raw_os_error() == Some(libc::EXDEV) && !e.folder => match self.copy_out(e, dir, &name) {
                    Err(x) if x.kind() == ErrorKind::AlreadyExists => {
                        // Cut off last time, after the copy was complete?
                        let there = open_in(dir, &name, libc::O_RDONLY, 0).and_then(|f| allow::sha256(&f));
                        if there.ok() == Some(allow::sha256(&File::open(self.place(e))?)?) {
                            fs::remove_file(self.place(e))?;
                            return Ok(name);
                        }
                    }
                    r => return r.map(|()| name),
                },
                Err(x) => return Err(x),
            }
        }
        Err(other("there is already something with its name"))
    }

    fn copy_out(&self, e: &Entry, dir: &File, name: &OsStr) -> io::Result<()> {
        let place = self.place(e);
        let tmp = OsString::from(format!(".spine-{}.part", e.id));
        let _ = unlink_in(dir, &tmp);
        let mut out = open_in(dir, &tmp, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL, 0o600)?;
        let mut from = File::open(&place)?;
        let done = copy(&mut from, &mut out).and_then(|()| {
            if allow::sha256(&out)? != allow::sha256(&from)? {
                return Err(other("the copy is not the same as the file; it stays in quarantine"));
            }
            // A FAT drive has neither owners nor rights: not an error.
            let _ = fchown(&out, Some(e.uid), Some(e.gid));
            let _ = out.set_permissions(Permissions::from_mode(e.mode & 0o777));
            let _ = out.set_times(FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(e.mtime.max(0) as u64)));
            out.sync_all()?;
            rename((dir, &tmp), (dir, name))
        });
        if done.is_err() {
            let _ = unlink_in(dir, &tmp);
            return done;
        }
        fs::remove_file(place)
    }

    fn is_back(&self, e: &Entry, to: Option<&Path>) -> io::Result<()> {
        for (id, was) in &e.threats {
            match *id == e.asked {
                true => self.status(*id, "allowed", "was put back and is allowed", None)?,
                false => self.status(*id, was, "was put back, still not trusted", None)?,
            }
        }
        self.act(&format!("Restored #{} {}", e.asked, to.unwrap_or(&e.from).display()));
        self.forget(e)
    }

    /// Deletes for good. The only place in SPINE that deletes a user's file.
    pub fn delete(&self, id: u64) -> io::Result<Entry> {
        let _guard = self.begin()?;
        self.settle_all()?;
        let mut e = self.find(id)?;
        e.state = "deleting".into();
        self.write(&e)?;
        self.erase(&e)?;
        Ok(e)
    }

    fn erase(&self, e: &Entry) -> io::Result<()> {
        let p = self.place(e);
        // remove_dir_all does not follow links inside the folder.
        let gone = if e.folder { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
        gone.or_else(|x| if x.kind() == ErrorKind::NotFound { Ok(()) } else { Err(x) })?;
        for (id, _) in &e.threats {
            self.status(*id, "deleted", "was deleted", None)?;
        }
        self.act(&format!("Deleted #{} {}", e.id, e.from.display()));
        self.forget(e)
    }
}

fn part(place: &Path) -> PathBuf {
    let mut n = place.as_os_str().to_os_string();
    n.push(".part");
    n.into()
}

/// "yes" and nothing else.
pub fn confirmed() -> bool {
    let mut s = String::new();
    io::stdin().lock().take(64).read_line(&mut s).is_ok() && s.trim().eq_ignore_ascii_case("yes")
}

/// "4.2 MB"
pub fn size(bytes: u64) -> String {
    match bytes {
        0..=999 => format!("{bytes} B"),
        1_000..=999_999 => format!("{:.1} KB", bytes as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.1} MB", bytes as f64 / 1e6),
        _ => format!("{:.1} GB", bytes as f64 / 1e9),
    }
}

/// "file, 4.2 MB" or "folder, 12 files, 4.2 MB"
pub fn extent(e: &Entry) -> String {
    match e.folder {
        true => format!("folder, {} file{}, {}", e.files, if e.files == 1 { "" } else { "s" }, size(e.bytes)),
        false => format!("file, {}", size(e.bytes)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Threat;
    use std::os::unix::fs::symlink;
    use std::os::unix::process::CommandExt;
    use std::thread::sleep;

    struct World {
        home: PathBuf,
        places: Places,
        paths: Paths,
        q: Quarantine,
        hub: Hub,
    }

    /// A home with Downloads, Desktop and Documents; the first two are guarded.
    fn world(tag: &str) -> World {
        let paths = Paths::temp(tag);
        let dir = paths.state.parent().unwrap().canonicalize().unwrap();
        let home = dir.join("home/me");
        for d in ["Downloads", "Desktop", "Documents"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        let drive = dir.join("media/me/USB");
        fs::create_dir_all(&drive).unwrap();
        let folders = vec![home.join("Downloads"), home.join("Desktop")];
        let places = Places { homes: dir.join("home"), folders, drives: vec![drive] };
        World { home, places, q: Quarantine::new(paths.clone()), hub: Hub::new(paths.clone()), paths }
    }

    impl World {
        fn file(&self, path: &str, text: &str) -> PathBuf {
            let p = self.home.join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, text).unwrap();
            p
        }

        fn found(&self, p: &Path) -> u64 {
            let t = Threat {
                path: Some(p.to_string_lossy().into_owned()),
                says: vec![("ClamAV".into(), format!("Win.Trojan.{}", p.display()))],
                grade: "high",
                kind: "trojan or similar malware".into(),
                held: true,
                odd: false,
                sha256: Some(allow::sha256(&File::open(p).unwrap()).unwrap()),
                at: util::now(),
            };
            match self.hub.threat(&t).unwrap() {
                event::Recorded::New(id) => id,
                r => panic!("{r:?}"),
            }
        }

        fn state(&self, id: u64) -> String {
            self.q.threats().into_iter().find(|t| t.id == id).unwrap().status
        }

        fn candidate(&self, p: &str) -> Option<String> {
            let c = self.places.candidate(&self.home.join(p))?;
            Some(c.strip_prefix(&self.home).unwrap().to_string_lossy().into_owned())
        }
    }

    #[test]
    fn never_a_home_or_a_main_folder() {
        let mut w = world("qplaces");
        assert_eq!(w.candidate("Downloads/game/bin/x.exe").as_deref(), Some("Downloads/game"));
        assert_eq!(w.candidate("Desktop/a/x").as_deref(), Some("Desktop/a"));
        assert_eq!(w.candidate("Downloads/x.exe"), None);
        assert_eq!(w.candidate("Documents/work/x.exe"), None); // not guarded
        assert_eq!(w.candidate("x.exe"), None);
        assert_eq!(w.candidate("Downloads/.hidden/x"), None);
        assert_eq!(w.candidate("Downloads/../Documents/a/x"), None);
        assert_eq!(w.places.candidate(&w.places.drives[0].join("a/b/x")), None); // a drive

        // Even if somebody guards the whole home, or a folder in a folder.
        w.places.folders = vec![w.home.clone(), w.home.join("Downloads/deep/inner")];
        assert_eq!(w.candidate("Documents/work/x.exe"), None);
        assert_eq!(w.candidate("Downloads/deep/x.exe"), None);
        assert_eq!(w.candidate("Downloads/deep/inner/a/x.exe").as_deref(), Some("Downloads/deep/inner/a"));
        w.places.folders = vec![w.home.join("Downloads"), w.home.join("Downloads/deep/inner")];
        assert_eq!(w.candidate("Downloads/deep/x.exe"), None, "contains a guarded folder");
        w.places.folders = vec![w.places.homes.clone(), "/".into()];
        assert_eq!(w.candidate("Downloads/deep/x.exe"), None);

        for (path, ok) in [("/etc/passwd", false), ("/home", false), ("relative", false)] {
            assert_eq!(w.places.base(Path::new(path)).is_some(), ok, "{path}");
        }
        assert_eq!(w.places.base(&w.home), None);
        assert_eq!(w.places.base(&w.home.join("a/../../../etc/x")), None);
        assert_eq!(w.places.base(&w.places.drives[0]), None);
        assert_eq!(w.places.base(&w.home.join("x")), Some(w.home.clone()));
    }

    #[test]
    fn together_means_one_go() {
        let at = |s: i64| SystemTime::UNIX_EPOCH + Duration::from_secs((1_000_000 + s) as u64);
        let ok = |born: &[i64], edited: i64, seen: i64| together(&mut born.iter().map(|s| at(*s)).collect::<Vec<_>>(), at(edited), at(seen));
        assert!(ok(&[0, 1, 2, 30, 80], 1, 100));
        assert!(ok(&[80, 0, 30], -900_000, 100)); // any order, old dates
        assert!(!ok(&[0, 1, 200], 1, 300)); // something came later
        assert!(!ok(&[0, 1, 2], 500, 600)); // something was edited later
        assert!(!ok(&[0, 1, 2], 2, 90_000)); // more than a day old
        assert!(!ok(&[0, 1, 2], 2, -500)); // made again after it was found
        assert!(!ok(&[], 0, 0));
    }

    #[test]
    fn a_fresh_folder_moves_whole_and_comes_back() {
        let w = world("qfolder");
        let bad = w.file("Downloads/game/bin/x.exe", "virus");
        let two = w.file("Downloads/game/y.exe", "virus 2");
        w.file("Downloads/game/read me.txt", "hello");
        w.file("Downloads/other.txt", "mine");
        symlink("/etc/passwd", w.home.join("Downloads/game/link")).unwrap();
        let (id, id2) = (w.found(&bad), w.found(&two));
        let d = w.q.take(id, &w.places, false).unwrap();
        assert!(d.entry.folder);
        assert_eq!((d.entry.files, d.entry.threats.len()), (4, 2));
        assert!(!w.home.join("Downloads/game").exists() && w.home.join("Downloads/other.txt").exists());
        assert_eq!((w.state(id).as_str(), w.state(id2).as_str()), ("quarantined", "quarantined"));
        let place = w.q.place(&d.entry);
        assert!(place.starts_with(w.paths.quarantine.join("files/trojan-or-similar-malware")), "{place:?}");
        assert_eq!(fs::read(place.join("bin/x.exe")).unwrap(), b"virus");
        assert_eq!(fs::metadata(&place).unwrap().mode() & 0o777, 0o700);
        assert!(w.q.take(id, &w.places, false).unwrap_err().to_string().contains("already"));

        // Restored through one of the two: only that one is trusted.
        let d = w.q.restore(id, &w.places).unwrap();
        assert_eq!(d.to, w.home.join("Downloads/game"));
        assert_eq!(fs::read(&two).unwrap(), b"virus 2");
        assert_eq!(fs::metadata(&d.to).unwrap().mode() & 0o777, 0o755);
        assert_eq!((w.state(id).as_str(), w.state(id2).as_str()), ("allowed", "held"));
        assert_eq!(allow::read(&w.paths.allowed).len(), 1);
        assert!(entries(&w.paths.quarantine).is_empty());
        assert!(w.q.restore(id, &w.places).is_err());
    }

    #[test]
    fn only_the_file_when_in_doubt() {
        let w = world("qfile");
        for (n, prepare) in [
            &(|_: &Path| {}) as &dyn Fn(&Path), // asked for the file only
            &|d| fs::create_dir(d.join(".git")).unwrap(),
            &|d| {
                // Edited two minutes after everything was unpacked.
                let f = OpenOptions::new().write(true).open(d.join("mine.txt")).unwrap();
                f.set_modified(SystemTime::now() + Duration::from_secs(120)).unwrap();
            },
        ]
        .iter()
        .enumerate()
        {
            let bad = w.file(&format!("Downloads/p{n}/x.exe"), &format!("virus {n}"));
            let mine = w.file(&format!("Downloads/p{n}/mine.txt"), "mine");
            prepare(bad.parent().unwrap());
            let id = w.found(&bad);
            let d = w.q.take(id, &w.places, n == 0).unwrap();
            assert!(!d.entry.folder && !bad.exists() && mine.exists(), "{n}");
            assert_eq!(d.entry.threats.len(), 1);
        }
        // Directly in Downloads: nothing but the file, whatever else is there.
        let bad = w.file("Downloads/x.exe", "virus");
        let id = w.found(&bad);
        assert!(!w.q.take(id, &w.places, false).unwrap().entry.folder);
        assert!(w.home.join("Downloads/p0/mine.txt").exists());
    }

    #[test]
    fn follows_no_links_and_checks_the_content() {
        let w = world("qlinks");
        let secret = w.file("Documents/secret", "virus");
        let bad = w.file("Downloads/a/x", "virus");
        let id = w.found(&bad);
        // The file, then its folder, becomes a link to something else.
        fs::remove_file(&bad).unwrap();
        symlink(&secret, &bad).unwrap();
        assert!(w.q.take(id, &w.places, false).is_err());
        fs::remove_dir_all(w.home.join("Downloads/a")).unwrap();
        fs::rename(&secret, w.home.join("Documents/x")).unwrap();
        symlink(w.home.join("Documents"), w.home.join("Downloads/a")).unwrap();
        assert!(w.q.take(id, &w.places, false).is_err());
        assert!(w.home.join("Documents/x").exists());
        // Another content under the same name is not what was found.
        fs::remove_file(w.home.join("Downloads/a")).unwrap();
        w.file("Downloads/a/x", "my own text");
        assert!(w.q.take(id, &w.places, false).unwrap_err().to_string().contains("changed"));
        assert!(w.home.join("Downloads/a/x").exists());
        assert!(entries(&w.paths.quarantine).is_empty());
        // Outside of the homes and drives.
        let out = w.paths.state.with_file_name("system-file");
        fs::write(&out, "virus!").unwrap();
        assert!(w.q.take(w.found(&out), &w.places, false).is_err());
        assert!(out.exists());

        // On the way back a link is not followed either.
        let bad = w.file("Downloads/b/y", "virus y");
        let id = w.found(&bad);
        w.q.take(id, &w.places, true).unwrap();
        fs::remove_dir_all(w.home.join("Downloads/b")).unwrap();
        symlink("/etc", w.home.join("Downloads/b")).unwrap();
        assert!(w.q.restore(id, &w.places).is_err());
        assert_eq!(w.state(id), "quarantined");
        assert!(allow::read(&w.paths.allowed).is_empty(), "the permission is taken back");
        assert_eq!(entries(&w.paths.quarantine)[0].state, "kept");
    }

    #[test]
    fn opens_only_plain_paths() {
        let w = world("qopen");
        fs::create_dir_all(w.home.join("Documents/a/b")).unwrap();
        symlink(w.home.join("Documents"), w.home.join("Downloads/link")).unwrap();
        let ino = |p: &str| open_dir(&w.home.join(p)).and_then(|f| f.metadata()).map(|m| m.ino());
        assert_eq!(ino("Documents/a/b").unwrap(), fs::metadata(w.home.join("Documents/a/b")).unwrap().ino());
        assert!(ino("Downloads/link").is_err(), "a link at the end");
        assert!(ino("Downloads/link/a/b").is_err(), "a link on the way");
        assert!(ino("Documents/../Documents/a").is_err());
        assert_eq!(ino("Documents/none/b").unwrap_err().kind(), ErrorKind::NotFound);
        w.file("Documents/file", "x");
        assert!(ino("Documents/file").is_err());
        assert!(open_dir(Path::new("home")).is_err() && open_dir(Path::new("")).is_err());
        assert!(open_dir(Path::new("/")).is_ok());
    }

    #[test]
    fn never_replaces_anything_and_finds_another_place() {
        let w = world("qback");
        let bad = w.file("Downloads/a/b/x.tar.gz", "virus");
        let id = w.found(&bad);
        w.q.take(id, &w.places, true).unwrap();
        fs::write(&bad, "newer").unwrap();
        let d = w.q.restore(id, &w.places).unwrap();
        assert_eq!(d.to, bad.with_file_name(format!("x.tar ({id}).gz")));
        assert_eq!((fs::read(&bad).unwrap(), fs::read(&d.to).unwrap()), (b"newer".to_vec(), b"virus".to_vec()));

        let bad = w.file("Downloads/c/d/z", "virus z");
        let id = w.found(&bad);
        w.q.take(id, &w.places, true).unwrap();
        fs::remove_dir_all(w.home.join("Downloads/c")).unwrap();
        assert_eq!(w.q.restore(id, &w.places).unwrap().to, w.home.join("Downloads/z"));

        // Its drive is not connected: it stays where it is.
        let bad = w.places.drives[0].join("x");
        fs::write(&bad, "virus u").unwrap();
        let id = w.found(&bad);
        assert!(!w.q.take(id, &w.places, false).unwrap().entry.folder);
        let none = Places { drives: Vec::new(), folders: Vec::new(), homes: w.places.homes.clone() };
        assert!(w.q.restore(id, &none).unwrap_err().to_string().contains("connect its drive"));
        assert_eq!(w.q.restore(id, &w.places).unwrap().to, bad);
    }

    #[test]
    fn deletes_only_the_entry() {
        let w = world("qdelete");
        let keep = w.file("Documents/keep/me", "mine");
        let bad = w.file("Downloads/g/x", "virus");
        symlink(keep.parent().unwrap(), w.home.join("Downloads/g/way out")).unwrap();
        let id = w.found(&bad);
        assert!(w.q.delete(id).is_err(), "not in quarantine");
        assert!(w.q.take(id, &w.places, false).unwrap().entry.folder);
        w.q.delete(id).unwrap();
        assert!(keep.exists());
        assert_eq!(w.state(id), "deleted");
        assert!(entries(&w.paths.quarantine).is_empty());
        assert_eq!(fs::read_dir(w.q.files()).unwrap().count(), 0);
        // The same file again is a new threat.
        let again = w.file("Downloads/g/x", "virus");
        assert_ne!(w.found(&again), id);
    }

    #[test]
    fn an_interrupted_move_is_finished() {
        let w = world("qcut");
        let bad = w.file("Downloads/x", "virus");
        let id = w.found(&bad);
        let mut e = w.q.take(id, &w.places, false).unwrap().entry;
        let place = w.q.place(&e);
        let cut = |state: &str, e: &mut Entry| {
            e.state = state.into();
            e.asked = id;
            w.q.write(e).unwrap();
            w.q.settle().unwrap();
            entries(&w.paths.quarantine).first().map(|e| e.state.clone())
        };
        // The file had arrived; the way back or the deletion had only begun.
        assert_eq!(cut("moving", &mut e).as_deref(), Some("kept"));
        assert_eq!(cut("restoring", &mut e).as_deref(), Some("kept"));
        assert_eq!(w.state(id), "quarantined");
        // It had not left yet.
        fs::rename(&place, &bad).unwrap();
        assert_eq!(cut("moving", &mut e), None);
        assert!(bad.exists());
        // It was back already.
        assert_eq!(cut("restoring", &mut e), None);
        assert_eq!(w.state(id), "allowed");
        w.hub.set_status(id, "held", "x", None).unwrap();
        let mut e = w.q.take(id, &w.places, false).unwrap().entry;
        assert_eq!(cut("deleting", &mut e), None);
        assert!(!bad.exists() && !w.q.place(&e).exists());
        assert_eq!(w.state(id), "deleted");
    }

    #[test]
    fn copies_between_drives_completely() {
        let w = world("qcopy");
        let bad = w.file("Downloads/x", &"virus ".repeat(50_000));
        let sum = allow::sha256(&File::open(&bad).unwrap()).unwrap();
        let _guard = w.q.begin().unwrap();
        let place = w.q.files().join("x");
        assert!(w.q.copy_in(&mut File::open(&bad).unwrap(), "another sum", &place).is_err());
        assert_eq!(fs::read_dir(w.q.files()).unwrap().count(), 0, "nothing half done stays");
        w.q.copy_in(&mut File::open(&bad).unwrap(), &sum, &place).unwrap();
        assert_eq!(fs::read(&place).unwrap(), fs::read(&bad).unwrap());

        let m = fs::metadata(&bad).unwrap();
        let e = Entry {
            id: 1, state: "kept".into(), ts: 1, kind: "k".into(), sev: "high".into(), from: bad.clone(), item: "x".into(),
            folder: false, files: 1, bytes: m.size(), uid: m.uid(), gid: m.gid(), mode: 0o4755, mtime: 1_000_000,
            threats: vec![(1, "held".into())], asked: 1,
        };
        let dir = File::open(w.home.join("Desktop")).unwrap();
        w.q.copy_out(&e, &dir, OsStr::new("back")).unwrap();
        let back = w.home.join("Desktop/back");
        assert_eq!(allow::sha256(&File::open(&back).unwrap()).unwrap(), sum);
        let m = fs::metadata(&back).unwrap();
        assert_eq!((m.mode() & 0o7777, m.mtime()), (0o755, 1_000_000));
        assert!(!place.exists());
        assert_eq!(fs::read_dir(w.home.join("Desktop")).unwrap().count(), 1);
        // And a record survives its way through the file.
        let got = Entry::from_json(&e.json()).unwrap();
        assert_eq!((got.from, got.mode, got.threats), (e.from, e.mode, e.threats));
    }

    #[test]
    fn an_unplugged_drive_leaves_no_double() {
        // A second filesystem that every Linux has.
        let shm = Path::new("/dev/shm").join(format!("spine-test-{}", std::process::id()));
        let mut w = world("qdrive");
        let here = fs::metadata(&w.home).unwrap().dev();
        if fs::create_dir(&shm).is_err() || fs::metadata(&shm).unwrap().dev() == here {
            return;
        }
        w.places.drives = vec![shm.clone()];
        let bad = shm.join("x");
        fs::write(&bad, "virus").unwrap();
        let id = w.found(&bad);
        let e = w.q.take(id, &w.places, false).unwrap().entry;
        assert!(!bad.exists());
        // The original was still there when the drive went.
        fs::write(&bad, "virus").unwrap();
        w.q.take(id, &w.places, false).unwrap();
        assert!(!bad.exists() && w.q.place(&e).exists());
        fs::write(&bad, "something else").unwrap();
        assert!(w.q.take(id, &w.places, false).is_err());
        assert!(bad.exists());
        // And on the way back: the copy was complete, the entry not yet gone.
        fs::write(&bad, "virus").unwrap();
        assert_eq!(w.q.restore(id, &w.places).unwrap().to, bad);
        assert!(entries(&w.paths.quarantine).is_empty() && !w.q.place(&e).exists());
        assert_eq!(fs::read_dir(&shm).unwrap().count(), 1);
        fs::remove_dir_all(&shm).unwrap();
    }

    #[test]
    fn strange_names_are_found_and_kept() {
        let w = world("qnames");
        let dir = w.home.join("Downloads").join(OsStr::from_bytes(b"\xfe\xff"));
        fs::create_dir(&dir).unwrap();
        let bad = dir.join(OsStr::from_bytes(b"fat\xfdra \x1b[2J.exe"));
        fs::write(&bad, "virus").unwrap();
        let id = w.found(&bad);
        let d = w.q.take(id, &w.places, true).unwrap();
        assert_eq!(d.entry.from, bad);
        let name = d.entry.item.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)), "{name}");
        assert_eq!(w.q.restore(id, &w.places).unwrap().to, bad);
        // Two that look the same: no guessing.
        w.hub.set_status(id, "held", "x", None).unwrap();
        fs::write(dir.join(OsStr::from_bytes(b"fat\xfcra \x1b[2J.exe")), "mine").unwrap();
        assert!(w.q.take(id, &w.places, true).is_err());
    }

    #[test]
    fn sees_what_still_runs() {
        let w = world("qruns");
        let bad = w.home.join("Downloads/g/sleeper");
        fs::create_dir_all(bad.parent().unwrap()).unwrap();
        let sleep_bin = ["/bin/sleep", "/run/current-system/sw/bin/sleep"].iter().find(|p| Path::new(p).exists()).unwrap();
        fs::copy(sleep_bin, &bad).unwrap();
        // coreutils in one binary look at the name they are called by. Another
        // test may start a program at this moment and hold the file.
        let mut child = loop {
            match std::process::Command::new(&bad).arg0("sleep").arg("5").spawn() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => sleep(Duration::from_millis(20)),
                r => break r.unwrap(),
            }
        };
        let id = w.found(&bad);
        let d = w.q.take(id, &w.places, false).unwrap();
        assert!(d.running.iter().any(|(p, _)| *p == child.id() as i32), "{:?}", d.running);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn small_words() {
        assert_eq!(plain("web shell (remote control)", 60, ""), "web-shell--remote-control");
        assert_eq!(plain("../../etc/x", 60, "._"), "etc-x");
        assert_eq!((size(5), size(4_200_000)), ("5 B".into(), "4.2 MB".into()));
        assert_eq!(unhex(&hex(Path::new("/a/\u{e7} b"))), Some("/a/\u{e7} b".into()));
        assert_eq!((unhex(""), unhex("zz"), unhex("abc")), (None, None, None));
    }
}
