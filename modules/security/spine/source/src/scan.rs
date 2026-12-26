//! One file, looked at from beginning to end, whatever its size.
//!
//! ClamAV calls every file above 2 GB clean without a look, and looks for a program
//! hidden in another file only up to 40 MB. So big files go to the witnesses in
//! pieces (measured on 25 Dec 2026 with ClamAV 1.5.5 and files of 3 GB: a mark at
//! the end, across the border of two pieces and a hidden program; the whole file
//! was "OK" three times out of three, this way all three were found):
//!
//!   - the pieces overlap, so nothing can hide on the border
//!   - programs and archives inside are cut out and shown again on their own: a
//!     signature for a program only fits where the program begins
//!   - programs and archives as such are shown whole as well, as far as ClamAV
//!     goes: only then it can unpack them
//!
//! Some files can be read, but nobody can see what is in them: encrypted ones, and
//! packed ones of a kind nobody here can open. "Clean" would be a lie, so they get
//! an answer of their own (`Verdict::Closed`).

use crate::pace::{Slots, Turn};
use crate::witness::{judge, Opinion, Verdict, Witness};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

pub const PIECE: u64 = 64 << 20;
const OVERLAP: u64 = 8 << 20;
/// The most ClamAV looks at in one go.
const WHOLE: u64 = (2 << 30) - 1;
/// The biggest thing that is cut out of another file (YARA takes no more either).
const LARGEST_CUT: u64 = 256 << 20;
/// Smaller files that nobody can look into are everywhere (caches, keys).
pub const CLOSED_FROM: u64 = 16 << 20;
/// Below that nothing is searched for hidden programs: ClamAV does it.
const SEARCH_FROM: u64 = 64 << 10;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Form {
    /// Runs: Windows, Linux.
    Program,
    /// ClamAV can unpack it.
    Archive,
    /// Packed by nature, and everybody can open it: pictures, films, music.
    Media,
    /// Packed, and nobody here can open it.
    Sealed(&'static str),
    Other,
}

/// What a file is, from its first bytes. The name does not count.
pub fn form(head: &[u8]) -> Form {
    let at = |i: usize, what: &[u8]| head.get(i..i + what.len()) == Some(what);
    if at(0, b"\x7fELF") {
        // An AppImage carries a packed file system.
        return if at(8, b"AI") { Form::Sealed("an AppImage") } else { Form::Program };
    }
    if at(0, b"MZ") {
        return Form::Program;
    }
    const ARCHIVES: [&[u8]; 10] = [
        b"PK\x03\x04", b"PK\x05\x06", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\0", b"MSCF",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", b"%PDF",
    ];
    if ARCHIVES.iter().any(|a| at(0, a)) || at(257, b"ustar") {
        return Form::Archive;
    }
    const MEDIA: [&[u8]; 14] = [
        b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"RIFF", b"ID3", b"\xff\xfb", b"\xff\xf3", b"OggS", b"fLaC", b"\x1a\x45\xdf\xa3",
        b"wOF2", b"wOFF", b"\xff\x0a", b"\0\0\0\x0cJXL ",
    ];
    if MEDIA.iter().any(|m| at(0, m)) || [&b"ftyp"[..], b"moof", b"styp", b"sidx"].iter().any(|m| at(4, m)) {
        return Form::Media;
    }
    const SEALED: [(&[u8], &str); 4] =
        [(b"\x28\xb5\x2f\xfd", "packed with zstd"), (b"hsqs", "a packed file system"), (b"ArC\x01", "packed with FreeArc"), (b"PACK\0\0\0", "a Git pack")];
    SEALED.iter().find(|(m, _)| at(0, m)).map_or(Form::Other, |(_, name)| Form::Sealed(name))
}

/// Does it run, or is it a script?
pub fn is_program(file: &File) -> bool {
    let mut head = [0u8; 512];
    let n = file.read_at(&mut head, 0).unwrap_or(0);
    matches!(form(&head[..n]), Form::Program | Form::Sealed("an AppImage")) || head.starts_with(b"#!")
}

/// How evenly the bytes are spread, in bits per byte: text 4 to 5, a program 6, and
/// close to 8 what is packed or encrypted.
fn entropy(data: &[u8]) -> f64 {
    let mut n = [0u32; 256];
    data.iter().for_each(|b| n[usize::from(*b)] += 1);
    let all = data.len().max(1) as f64;
    n.iter().filter(|n| **n > 0).map(|n| f64::from(*n) / all).map(|p| -p * p.log2()).sum()
}

/// Looks packed or encrypted nearly everywhere? 64 samples.
fn is_noise(file: &File, size: u64) -> bool {
    const SAMPLE: usize = 4096;
    let mut buf = [0u8; SAMPLE];
    let samples = (0..64u64).filter(|i| {
        let at = (size - SAMPLE as u64) / 64 * i;
        file.read_exact_at(&mut buf, at).is_ok() && entropy(&buf) > 7.8
    });
    size > 64 * SAMPLE as u64 && samples.count() >= 56
}

/// A piece of a file in memory, as a file of its own that can be handed over.
struct Piece {
    file: File,
    map: *mut libc::c_void,
    len: usize,
}

// SAFETY: only read after it was filled, and nobody else has the file.
unsafe impl Sync for Piece {}

impl Piece {
    fn of(file: &File, from: u64, len: u64) -> io::Result<Piece> {
        // SAFETY: plain system calls; every result is checked before use.
        unsafe {
            let fd = libc::memfd_create(c"spine".as_ptr(), libc::MFD_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let own = File::from_raw_fd(fd);
            let (mut at, end) = (from as libc::off_t, (from + len) as libc::off_t);
            while at < end {
                match libc::sendfile(fd, file.as_raw_fd(), &mut at, (end - at) as usize) {
                    0 => break, // it became shorter: noticed by its times
                    n if n < 0 => return Err(io::Error::last_os_error()),
                    _ => {}
                }
            }
            let len = (at - from as libc::off_t) as usize;
            if len == 0 {
                return Ok(Piece { file: own, map: std::ptr::null_mut(), len });
            }
            let map = libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ, libc::MAP_SHARED, fd, 0);
            if map == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            Ok(Piece { file: own, map, len })
        }
    }

    fn data(&self) -> &[u8] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: mapped with this length, unmapped only when it is dropped.
        unsafe { std::slice::from_raw_parts(self.map.cast(), self.len) }
    }
}

impl Drop for Piece {
    fn drop(&mut self) {
        if self.len > 0 {
            // SAFETY: mapped in `of` with this length.
            unsafe { libc::munmap(self.map, self.len) };
        }
    }
}

fn find(data: &[u8], what: &[u8]) -> Option<usize> {
    // SAFETY: both pointers go with their lengths; memmem only reads.
    let hit = unsafe { libc::memmem(data.as_ptr().cast(), data.len(), what.as_ptr().cast(), what.len()) };
    (!hit.is_null()).then(|| hit as usize - data.as_ptr() as usize)
}

fn number(d: &[u8], at: usize, bytes: usize) -> Option<u64> {
    d.get(at..at.checked_add(bytes)?).map(|b| b.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b)))
}

/// How long is the Windows program that begins here? None = it is none.
fn windows_program(d: &[u8]) -> Option<u64> {
    let pe = usize::try_from(number(d, 60, 4)?).ok()?;
    if d.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let (sections, table) = (number(d, pe + 6, 2)? as usize, pe + 24 + number(d, pe + 20, 2)? as usize);
    // The last section ends where the program ends.
    (0..sections.min(96)).filter_map(|i| Some(number(d, table + 40 * i + 16, 4)? + number(d, table + 40 * i + 20, 4)?)).max()
}

fn linux_program(d: &[u8]) -> Option<u64> {
    // Version 1, a program or library, for a machine that exists.
    if number(d, 6, 1)? != 1 || !(1..=4).contains(&number(d, 16, 2)?) || !(1..=300).contains(&number(d, 18, 2)?) {
        return None;
    }
    match number(d, 4, 1)? {
        1 => Some(number(d, 32, 4)? + number(d, 46, 2)? * number(d, 48, 2)?),
        2 => number(d, 40, 8)?.checked_add(number(d, 58, 2)? * number(d, 60, 2)?),
        _ => None,
    }
}

/// A zip is a chain: every file in it begins with its own header.
fn zip(d: &[u8]) -> Option<u64> {
    // Four letters alone are found in any list of file types.
    let (version, method, name) = (number(d, 4, 1)?, number(d, 8, 2)?, number(d, 26, 2)? as usize);
    let text = d.get(30..30 + name)?.iter().take(8).all(|b| *b >= 32);
    if version > 63 || !matches!(method, 0 | 8 | 9 | 12 | 14 | 93 | 95 | 98 | 99) || !(1..=4096).contains(&name) || !text {
        return None;
    }
    let mut at = 0usize;
    while d.get(at..at + 4) == Some(b"PK\x03\x04") {
        let packed = number(d, at + 18, 4)? as usize;
        let head = 30 + number(d, at + 26, 2)? as usize + number(d, at + 28, 2)? as usize;
        at = at.checked_add(head + packed)?;
        // Bit 3: the length stands behind the data. Then the next header counts.
        if packed == 0 || number(d, at.checked_sub(packed + head)? + 6, 2)? & 8 != 0 {
            match find(d.get(at..)?, b"PK\x03\x04") {
                Some(next) => at += next,
                None => return Some(d.len() as u64),
            }
        }
    }
    // What follows is the list of contents.
    Some((at as u64 + (1 << 20)).min(d.len() as u64))
}

/// (start, length, is it an archive) of what lies inside. A length can lead out of
/// this piece.
fn inside(d: &[u8]) -> Vec<(usize, u64, bool)> {
    let rest = |d: &[u8]| Some(d.len() as u64);
    type Length = fn(&[u8]) -> Option<u64>;
    let kinds: [(&[u8], Length); 7] = [
        (b"MZ", windows_program),
        (b"\x7fELF", linux_program),
        (b"PK\x03\x04", zip),
        (b"7z\xbc\xaf\x27\x1c\0", |d| number(d, 12, 8)?.checked_add(number(d, 20, 8)?)?.checked_add(32)),
        (b"Rar!\x1a\x07", rest),
        (b"\xfd7zXZ\0", rest),
        (b"MSCF\0\0\0\0", |d| number(d, 8, 4)),
    ];
    let mut out = Vec::new();
    for (mark, length) in kinds {
        let mut at = 0;
        while let Some(i) = d.get(at..).and_then(|rest| find(rest, mark)) {
            let start = at + i;
            match length(&d[start..]).filter(|n| *n >= 64) {
                Some(n) => {
                    let archive = !matches!(mark, b"MZ" | b"\x7fELF");
                    out.push((start, n, archive));
                    // What lies in an archive is seen by ClamAV when it unpacks it.
                    let skip = if archive { usize::try_from(n).unwrap_or(d.len()) } else { mark.len() };
                    at = start.saturating_add(skip.max(mark.len()));
                }
                None => at = start + mark.len(),
            }
        }
    }
    out.sort_unstable();
    out
}

fn borders(size: u64) -> Vec<(u64, u64)> {
    let mut all = Vec::new();
    let mut from = 0;
    loop {
        let len = PIECE.min(size - from);
        all.push((from, len));
        if from + len >= size {
            return all;
        }
        from += PIECE - OVERLAP;
    }
}

type Said = Vec<(&'static str, Opinion)>;

/// Asks the slow witnesses at the same time.
fn ask_all(file: &File, witnesses: &[Box<dyn Witness>], limit: Duration) -> Said {
    thread::scope(|s| {
        let asked: Vec<_> = witnesses.iter().filter(|w| w.slow()).map(|w| (w.name(), s.spawn(move || w.strictly(file, limit)))).collect();
        asked.into_iter().map(|(name, t)| (name, t.join().unwrap_or_else(|_| Opinion::NoAnswer("it crashed".into())))).collect()
    })
}

struct Reader<'a> {
    file: &'a File,
    size: u64,
    witnesses: &'a [Box<dyn Witness>],
    slots: &'a Slots,
    /// Whose turn is it? See `Slots::take`.
    turn: &'a (dyn Fn() -> Turn + Sync),
    /// Told how many bytes are done; false = stop.
    on: &'a (dyn Fn(u64) -> bool + Sync),
}

impl Reader<'_> {
    /// Programs and archives in a piece, each on its own.
    fn cut_out(&self, piece: &Piece, from: u64) -> Said {
        let mut said = Said::new();
        let mut done = 0;
        for (start, len, archive) in inside(piece.data()) {
            let at = from + start as u64;
            if at == 0 {
                continue; // the file itself
            }
            let mut len = len.min(self.size - at);
            if (archive && len > LARGEST_CUT) || done > 16 * PIECE {
                said.push(("SPINE", Opinion::Closed("a big archive inside".into())));
                break;
            }
            // Of a program the beginning tells what it is.
            len = len.min(LARGEST_CUT);
            done += len;
            match Piece::of(self.file, at, len) {
                // Where it only looks like an archive, ClamAV gives up. It has seen these
                // bytes before, as a part of the file.
                Ok(p) => said.extend(ask_all(&p.file, self.witnesses, Duration::from_secs(600)).into_iter().map(|(who, o)| match o {
                    Opinion::NoAnswer(why) if why.ends_with(" ERROR") => (who, Opinion::Clean),
                    o => (who, o),
                })),
                Err(e) => said.push(("SPINE", Opinion::NoAnswer(e.to_string()))),
            }
            if said.iter().any(|(_, o)| matches!(o, Opinion::Bad { .. })) {
                break;
            }
        }
        said
    }

    fn in_pieces(&self) -> Said {
        let all = borders(self.size);
        let next = AtomicUsize::new(0);
        let said: Mutex<Said> = Mutex::default();
        let one = || {
            while let Some((from, len)) = all.get(next.fetch_add(1, Relaxed)) {
                let _slot = self.slots.take(self.turn);
                let mut now = match Piece::of(self.file, *from, *len) {
                    Ok(p) => {
                        let mut s = ask_all(&p.file, self.witnesses, Duration::from_secs(600));
                        s.extend(self.cut_out(&p, *from));
                        s
                    }
                    Err(e) => vec![("SPINE", Opinion::NoAnswer(e.to_string()))],
                };
                // Read once is enough: hundreds of gigabytes must not push everything else
                // out of the memory. SAFETY: only advice about a file that is open.
                unsafe { libc::posix_fadvise(self.file.as_raw_fd(), *from as libc::off_t, *len as libc::off_t, libc::POSIX_FADV_DONTNEED) };
                let step = if from + len >= self.size { *len } else { PIECE - OVERLAP };
                let stop = !(self.on)(step);
                if stop {
                    now.push(("SPINE", Opinion::NoAnswer("stopped".into())));
                }
                now.retain(|(_, o)| *o != Opinion::Clean);
                let bad = now.iter().any(|(_, o)| matches!(o, Opinion::Bad { .. }));
                said.lock().unwrap_or_else(|p| p.into_inner()).append(&mut now);
                if bad || stop {
                    next.store(all.len(), Relaxed);
                }
            }
        };
        thread::scope(|s| (0..self.slots.most.min(all.len())).for_each(|_| drop(s.spawn(one))));
        once_each(said.into_inner().unwrap_or_else(|p| p.into_inner()))
    }
}

/// Every witness speaks once: the same name from ten pieces is one opinion.
fn once_each(said: Said) -> Said {
    let mut out = Said::new();
    for (who, o) in said {
        let same = |(w, p): &(&str, Opinion)| *w == who && std::mem::discriminant(p) == std::mem::discriminant(&o);
        if !out.iter().any(same) {
            out.push((who, o));
        }
    }
    out
}

/// Every witness, every byte. `on` is told about the progress and can stop it.
pub fn examine(file: &File, witnesses: &[Box<dyn Witness>], slots: &Slots, turn: &(dyn Fn() -> Turn + Sync), on: &(dyn Fn(u64) -> bool + Sync)) -> Verdict {
    let size = match file.metadata() {
        Ok(m) => m.len(),
        Err(e) => return Verdict::Unknown(e.to_string()),
    };
    let mut head = [0u8; 512];
    let n = file.read_at(&mut head, 0).unwrap_or(0);
    let form = form(&head[..n]);
    let quick = Duration::from_secs(120);
    let mut said: Said = witnesses.iter().filter(|w| !w.slow()).map(|w| (w.name(), w.examine(file, quick))).collect();
    let reader = Reader { file, size, witnesses, slots, turn, on };
    let packed = matches!(form, Form::Program | Form::Archive);

    if size <= PIECE {
        let _slot = slots.take(turn);
        said.extend(ask_all(file, witnesses, Duration::from_secs(600)));
        if !packed && size >= SEARCH_FROM {
            match Piece::of(file, 0, size) {
                Ok(p) => said.extend(reader.cut_out(&p, 0)),
                Err(e) => said.push(("SPINE", Opinion::NoAnswer(e.to_string()))),
            }
        }
        if !on(size) {
            said.push(("SPINE", Opinion::NoAnswer("stopped".into())));
        }
    } else {
        if packed && size <= WHOLE {
            let _slot = slots.take_long(turn);
            // At least 1 MB a second, or something is wrong.
            let limit = Duration::from_secs(600 + (size >> 20));
            said.extend(witnesses.iter().filter(|w| w.whole()).map(|w| (w.name(), w.examine(file, limit))));
        }
        if form != Form::Archive || size > WHOLE {
            said.extend(reader.in_pieces());
        } else if !on(size) {
            said.push(("SPINE", Opinion::NoAnswer("stopped".into())));
        }
    }
    if let Some(what) = sealed(file, size, &form) {
        said.push(("SPINE", Opinion::Closed(what.into())));
    }
    judge(once_each(said))
}

/// Why nobody can look inside this one, however well it is read.
fn sealed(file: &File, size: u64, form: &Form) -> Option<&'static str> {
    match form {
        _ if size < CLOSED_FROM => None,
        Form::Sealed(what) => Some(*what),
        Form::Archive if size > WHOLE => Some("an archive above 2 GB"),
        Form::Other if is_noise(file, size) => Some("packed or encrypted"),
        _ => None,
    }
}

/// The same for a file that was read before, and is remembered as one of these.
pub fn why_closed(file: &File, size: u64) -> &'static str {
    let mut head = [0u8; 512];
    let n = file.read_at(&mut head, 0).unwrap_or(0);
    sealed(file, size, &form(&head[..n])).unwrap_or("packed or encrypted")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;
    use std::io::Write;

    /// Stands in for ClamAV: knows one mark, and one program only if it is shown
    /// from its first byte on.
    struct Fake;

    impl Witness for Fake {
        fn name(&self) -> &'static str {
            "Fake"
        }
        fn ready(&self) -> bool {
            true
        }
        fn slow(&self) -> bool {
            true
        }
        fn whole(&self) -> bool {
            true
        }
        fn examine(&self, file: &File, _: Duration) -> Opinion {
            let size = file.metadata().unwrap().len();
            assert!(size <= WHOLE);
            let mut d = vec![0u8; size as usize];
            file.read_exact_at(&mut d, 0).unwrap();
            let bad = find(&d, b"BAD-MARK").is_some() || (d.starts_with(b"MZ") && find(&d[..d.len().min(4096)], b"bad program").is_some());
            if bad { Opinion::Bad { name: "Win.Trojan.X-1".into(), grade: "high", kind: "k" } } else { Opinion::Clean }
        }
    }

    /// A small Windows program: header, one section.
    fn program() -> Vec<u8> {
        let mut p = vec![0u8; 1024];
        p[..2].copy_from_slice(b"MZ");
        p[60] = 128;
        p[128..132].copy_from_slice(b"PE\0\0");
        p[134] = 1; // one section
        let table = 128 + 24;
        p[table + 16..table + 20].copy_from_slice(&512u32.to_le_bytes());
        p[table + 20..table + 24].copy_from_slice(&512u32.to_le_bytes());
        p[512..523].copy_from_slice(b"bad program");
        p
    }

    fn look(p: &Paths, size: u64, puts: &[(u64, &[u8])]) -> Verdict {
        let f = File::create(&p.state).unwrap();
        f.set_len(size).unwrap();
        puts.iter().for_each(|(at, what)| f.write_all_at(what, *at).unwrap());
        let w: Vec<Box<dyn Witness>> = vec![Box::new(Fake)];
        examine(&File::open(&p.state).unwrap(), &w, &Slots::new(2), &|| Turn::Program, &|_| true)
    }

    #[test]
    fn nothing_hides_in_a_big_file() {
        let p = Paths::temp("scan");
        let size = 200 << 20;
        let bad = |v: Verdict| matches!(v, Verdict::Bad { says, .. } if says.len() == 1);
        assert_eq!(look(&p, size, &[]), Verdict::Clean);
        assert!(bad(look(&p, size, &[(size - 8, b"BAD-MARK")])));
        // Across the border of the first piece.
        assert!(bad(look(&p, size, &[(PIECE - 4, b"BAD-MARK")])));
        assert!(bad(look(&p, size, &[(PIECE - OVERLAP - 4, b"BAD-MARK")])));
        // A program in the middle, also in a small file and across a border.
        for (size, at) in [(size, 150 << 20), (size, PIECE - 100), (1 << 20, 70_001)] {
            assert!(bad(look(&p, size, &[(at, &program())])), "{size} {at}");
        }
    }

    #[test]
    fn says_what_it_cannot_look_into() {
        let p = Paths::temp("closed");
        let mut noise = vec![0u8; CLOSED_FROM as usize];
        let mut x = 88_172_645_463_325_252u64;
        noise.chunks_mut(8).for_each(|c| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            c.copy_from_slice(&x.to_le_bytes());
        });
        assert!(matches!(look(&p, CLOSED_FROM, &[(0, &noise)]), Verdict::Closed(w) if w == "SPINE: packed or encrypted"));
        noise[..4].copy_from_slice(b"\x1a\x45\xdf\xa3"); // a film
        assert_eq!(look(&p, CLOSED_FROM, &[(0, &noise)]), Verdict::Clean);
        assert_eq!(look(&p, 1 << 20, &[(0, &noise[4096..1 << 20])]), Verdict::Clean); // small
        assert!(matches!(look(&p, CLOSED_FROM, &[(0, b"ArC\x01")]), Verdict::Closed(_)));
        let mut f = File::create(&p.state).unwrap();
        f.write_all(b"x").unwrap();
        let stopped = examine(&File::open(&p.state).unwrap(), &[], &Slots::new(1), &|| Turn::Program, &|_| false);
        assert!(matches!(stopped, Verdict::Unknown(_)));
    }

    #[test]
    fn finds_what_lies_inside() {
        let mut d = vec![0u8; 4000];
        d[100..1124].copy_from_slice(&program());
        d[2000..2002].copy_from_slice(b"MZ"); // only two letters
        assert_eq!(inside(&d), [(100, 1024, false)]);
        // Two files in one zip are one archive.
        let member = |name: &[u8], data: &[u8]| {
            let mut m = b"PK\x03\x04".to_vec();
            m.extend([20, 0, 0, 0, 8, 0]);
            m.extend([0; 8]);
            m.extend((data.len() as u32).to_le_bytes());
            m.extend([0; 4]);
            m.extend([name.len() as u8, 0, 0, 0]);
            m.extend(name);
            m.extend(data);
            m
        };
        let mut z = vec![1u8; 10];
        z.extend(member(b"a", b"hello"));
        z.extend(member(b"b", b"world"));
        z.extend([0u8; 100]);
        assert_eq!(inside(&z), [(10, z.len() as u64 - 10, true)]);
        // Damaged headers must not make it fail.
        for cut in 0..60 {
            let _ = inside(&z[..z.len().min(10 + cut)]);
            let _ = inside(&program()[..cut]);
        }
        let list = [&b"PK\x03\x04 a list of file types PK\x03\x04"[..], &[0; 100]].concat();
        assert!(inside(&list).is_empty() && inside(b"PK\x03\x04").is_empty() && inside(b"7z\xbc\xaf\x27\x1c\0").is_empty());
        assert!(inside(&[&b"\x7fELF is how programs begin"[..], &[7; 100]].concat()).is_empty());
        let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert!(inside(&me).contains(&(0, me.len() as u64, false)));
        assert_eq!(borders(10), [(0, 10)]);
        assert_eq!(borders(PIECE + 1), [(0, PIECE), (PIECE - OVERLAP, OVERLAP + 1)]);
        let all = borders(1 << 30);
        assert!(all.windows(2).all(|w| w[0].0 + w[0].1 >= w[1].0 + OVERLAP) && all.last().map(|(a, b)| a + b) == Some(1 << 30));
    }

    #[test]
    fn knows_files_by_their_first_bytes() {
        assert_eq!(form(b"MZ\x90"), Form::Program);
        assert_eq!(form(b"\x7fELF\x02\x01\x01\0AI\x02"), Form::Sealed("an AppImage"));
        assert_eq!(form(b"PK\x03\x04"), Form::Archive);
        assert_eq!(form(b"\0\0\0\x20ftypisom"), Form::Media);
        assert_eq!((form(b"hello"), form(b"")), (Form::Other, Form::Other));
        assert!(entropy(&[7; 4096]) < 0.1 && entropy(&(0..4096).map(|i| i as u8).collect::<Vec<_>>()) > 7.9);
    }
}
