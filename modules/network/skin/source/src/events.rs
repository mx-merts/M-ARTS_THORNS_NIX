//! What wakes the watcher. Until 0.2.5 it asked eight programs every three seconds whether
//! something had changed; now the others say so:
//!   - the kernel (netlink): interfaces, addresses, routes, and the tables of nft
//!   - NetworkManager (D-Bus): connections and VPNs, before their first packet
//!   - files (inotify): a command of SKIN, SPINE PANIC, a service or an app of the list that
//!     starts
//!
//! Only THAT something happened is used, never what a message says: the watcher looks for
//! itself. A lost message costs at most 15 seconds (watch.rs looks anyway).

use crate::sys::p;
use std::ffi::CString;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Why {
    /// Interfaces, addresses, routes, NetworkManager.
    pub net: bool,
    /// Tables of nft.
    pub nft: bool,
    /// One of our files.
    pub file: bool,
}

impl Why {
    pub fn any(&self) -> bool {
        self.net || self.nft || self.file
    }
}

/// Folders, and the names in them that matter. "" = every name, "app-*" = what begins so.
const FILES: [(&str, &[&str]); 5] = [
    ("/run/skin", &["state"]),
    ("/run/skin/run", &[""]),
    ("/var/lib/skin", &["exceptions", "known"]),
    ("/run/spine", &["panic"]),
    ("/run/spine/panic", &["net"]),
];

const BUS: &str = "/run/dbus/system_bus_socket";

pub struct Events {
    links: Option<OwnedFd>,
    tables: Option<OwnedFd>,
    files: Option<OwnedFd>,
    /// The number of the watch and the names that matter there.
    watched: Vec<(i32, Vec<String>)>,
    bus: Option<UnixStream>,
    bus_tried: Option<Instant>,
}

fn matters(names: &[String], name: &str) -> bool {
    names.iter().any(|x| x.is_empty() || x == name || x.strip_suffix('*').is_some_and(|start| name.starts_with(start)))
}

/// A netlink socket that hears the given groups.
fn netlink(family: i32, groups: &[u32]) -> Option<OwnedFd> {
    // SAFETY: plain system calls; the struct is ours, zeroed is a valid value for it, and
    // the descriptor is owned from the moment it exists.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, family);
        if fd < 0 {
            return None;
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut at: libc::sockaddr_nl = std::mem::zeroed();
        at.nl_family = libc::AF_NETLINK as u16;
        if libc::bind(fd.as_raw_fd(), (&at as *const libc::sockaddr_nl).cast(), size_of::<libc::sockaddr_nl>() as u32) != 0 {
            return None;
        }
        for g in groups {
            if libc::setsockopt(fd.as_raw_fd(), libc::SOL_NETLINK, libc::NETLINK_ADD_MEMBERSHIP, (g as *const u32).cast(), 4) != 0 {
                return None;
            }
        }
        Some(fd)
    }
}

/// One D-Bus message: a call without an answer that we would wait for.
fn call(serial: u32, member: &str, arg: Option<&str>) -> Vec<u8> {
    fn align(b: &mut Vec<u8>, n: usize) {
        while b.len() % n != 0 {
            b.push(0);
        }
    }
    fn string(b: &mut Vec<u8>, s: &str) {
        align(b, 4);
        b.extend((s.len() as u32).to_le_bytes());
        b.extend(s.as_bytes());
        b.push(0);
    }
    let mut body = Vec::new();
    if let Some(a) = arg {
        string(&mut body, a);
    }
    let mut fields = Vec::new();
    for (code, kind, value) in [(1u8, "o", "/org/freedesktop/DBus"), (2, "s", "org.freedesktop.DBus"), (3, "s", member), (6, "s", "org.freedesktop.DBus")] {
        align(&mut fields, 8);
        fields.extend([code, 1, kind.as_bytes()[0], 0]);
        string(&mut fields, value);
    }
    if arg.is_some() {
        align(&mut fields, 8);
        fields.extend([8, 1, b'g', 0, 1, b's', 0]);
    }
    let mut m = vec![b'l', 1, 0, 1];
    m.extend((body.len() as u32).to_le_bytes());
    m.extend(serial.to_le_bytes());
    m.extend((fields.len() as u32).to_le_bytes());
    m.extend(fields);
    align(&mut m, 8);
    m.extend(body);
    m
}

/// Asks the bus for every sign of NetworkManager that a connection changes.
fn bus(path: &Path) -> std::io::Result<UnixStream> {
    let mut s = UnixStream::connect(path)?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    s.set_write_timeout(Some(Duration::from_secs(2)))?;
    // SAFETY: geteuid has no preconditions.
    let uid: String = unsafe { libc::geteuid() }.to_string().bytes().map(|b| format!("{b:02x}")).collect();
    s.write_all(format!("\0AUTH EXTERNAL {uid}\r\n").as_bytes())?;
    let mut answer = Vec::new();
    let mut byte = [0u8];
    while !answer.ends_with(b"\r\n") && answer.len() < 512 {
        s.read_exact(&mut byte)?;
        answer.push(byte[0]);
    }
    if !answer.starts_with(b"OK") {
        return Err(std::io::Error::other("the bus refused"));
    }
    s.write_all(b"BEGIN\r\n")?;
    s.write_all(&call(1, "Hello", None))?;
    let nm = "type='signal',sender='org.freedesktop.NetworkManager'";
    for (i, more) in [
        "interface='org.freedesktop.NetworkManager.Connection.Active'",
        "interface='org.freedesktop.NetworkManager.VPN.Connection'",
        "interface='org.freedesktop.NetworkManager.Settings',member='NewConnection'",
        "interface='org.freedesktop.NetworkManager',member='StateChanged'",
    ].iter().enumerate() {
        s.write_all(&call(2 + i as u32, "AddMatch", Some(&format!("{nm},{more}"))))?;
    }
    s.set_nonblocking(true)?;
    Ok(s)
}

/// Empties a descriptor. False: it is broken.
fn drain(fd: RawFd) -> bool {
    let mut buf = [0u8; 16384];
    loop {
        // SAFETY: the buffer is ours and its length is passed.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n == 0 {
            return false;
        }
        if n < 0 {
            // Too much at once (ENOBUFS): something surely happened, that is all we need.
            let e = std::io::Error::last_os_error().raw_os_error();
            if e == Some(libc::ENOBUFS) || e == Some(libc::EINTR) {
                continue;
            }
            return e == Some(libc::EAGAIN);
        }
    }
}

impl Events {
    pub fn open() -> Events {
        // Numbers of the groups: linux/rtnetlink.h (link 1, IPv4 address 5, route 7, rule 8,
        // IPv6 address 9, route 11, rule 19), linux/netfilter/nfnetlink.h (nftables 7).
        // SAFETY: plain system call; the descriptor is owned at once.
        let files = unsafe {
            let fd = libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK);
            (fd >= 0).then(|| OwnedFd::from_raw_fd(fd))
        };
        let mut e = Events { links: netlink(libc::NETLINK_ROUTE, &[1, 5, 7, 8, 9, 11, 19]), tables: netlink(libc::NETLINK_NETFILTER, &[7]), files, watched: Vec::new(), bus: None, bus_tried: None };
        e.again(&[]);
        e
    }

    /// Folders come and go (/run/spine/panic), and the bus starts after us. `more`:
    /// other folders that matter now.
    pub fn again(&mut self, more: &[(String, Vec<String>)]) {
        if let Some(fd) = &self.files {
            self.watched.clear();
            let ours = FILES.iter().map(|(d, n)| (d.to_string(), n.iter().map(|n| n.to_string()).collect()));
            for (dir, names) in ours.chain(more.iter().cloned()) {
                let Ok(path) = CString::new(p(&dir).as_os_str().as_bytes()) else { continue };
                let mask = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_CREATE | libc::IN_DELETE | libc::IN_ONLYDIR;
                // SAFETY: the path is a valid C string. The same folder gives the same number.
                let wd = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), path.as_ptr(), mask) };
                if wd >= 0 {
                    self.watched.push((wd, names));
                }
            }
        }
        if self.bus.is_none() && self.bus_tried.is_none_or(|t| t.elapsed() > Duration::from_secs(5)) {
            self.bus_tried = Some(Instant::now());
            self.bus = bus(&p(BUS)).ok();
        }
    }

    /// Did something happen to a file that matters? Our own reports lie in the same folder.
    fn file(&self, fd: RawFd) -> bool {
        const HEAD: usize = size_of::<libc::inotify_event>();
        let mut buf = [0u8; 8192];
        let mut hit = false;
        loop {
            // SAFETY: the buffer is ours and its length is passed.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                return hit;
            }
            let (mut at, n) = (0, n as usize);
            while at + HEAD <= n {
                // SAFETY: the kernel writes whole events; read_unaligned needs no alignment.
                let e: libc::inotify_event = unsafe { std::ptr::read_unaligned(buf[at..].as_ptr().cast()) };
                let end = (at + HEAD + e.len as usize).min(n);
                let name = String::from_utf8_lossy(&buf[at + HEAD..end]).trim_end_matches('\0').to_string();
                hit |= e.mask & libc::IN_Q_OVERFLOW != 0;
                hit |= self.watched.iter().any(|(wd, names)| *wd == e.wd && matters(names, &name));
                at = end;
            }
        }
    }

    /// Sleeps until something happens, at most `most`.
    pub fn wait(&mut self, most: Duration) -> Why {
        let until = Instant::now() + most;
        loop {
            let mut why = Why::default();
            let fd = |f: &Option<OwnedFd>| f.as_ref().map(AsRawFd::as_raw_fd).unwrap_or(-1);
            let list = [fd(&self.links), fd(&self.tables), fd(&self.files), self.bus.as_ref().map(AsRawFd::as_raw_fd).unwrap_or(-1)];
            let mut polled = list.map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
            let left = until.saturating_duration_since(Instant::now());
            // SAFETY: the array is ours and its length is passed; a negative fd is ignored.
            let n = unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as u64, left.as_millis().min(60_000) as i32) };
            if n > 0 {
                if polled[0].revents != 0 {
                    why.net = true;
                    if !drain(list[0]) {
                        self.links = netlink(libc::NETLINK_ROUTE, &[1, 5, 7, 8, 9, 11, 19]);
                    }
                }
                if polled[1].revents != 0 {
                    why.nft = true;
                    if !drain(list[1]) {
                        self.tables = netlink(libc::NETLINK_NETFILTER, &[7]);
                    }
                }
                if polled[2].revents != 0 {
                    why.file = self.file(list[2]);
                }
                if polled[3].revents != 0 {
                    why.net = true;
                    if !drain(list[3]) {
                        self.bus = None;
                    }
                }
            }
            if why.any() || left.is_zero() {
                return why;
            }
            if n < 0 {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_for_the_bus_is_well_formed() {
        let m = call(2, "AddMatch", Some("type='signal'"));
        let at = |i: usize| u32::from_le_bytes(m[i..i + 4].try_into().unwrap()) as usize;
        assert_eq!((m[0], m[1], m[3], at(8)), (b'l', 1, 1, 2));
        let body = (16 + at(12)).div_ceil(8) * 8;
        assert_eq!(m.len(), body + at(4));
        assert_eq!(&m[body + 4..], b"type='signal'\0");
        assert_eq!(at(body), 13);
        assert!(call(1, "Hello", None).len() % 8 == 0);
    }

    #[test]
    fn only_the_names_that_matter_wake() {
        let m = |x: &str, name: &str| matters(&[x.to_string()], name);
        assert!(m("", "x") && m("state", "state") && m("app-*", "app-org.kde.okular@1.service"));
        assert!(!m("state", "states") && !m("app-*", "background.slice"));
    }

    #[test]
    fn sleeps_when_nothing_happens() {
        let mut e = Events { links: None, tables: None, files: None, watched: vec![], bus: None, bus_tried: None };
        let t = Instant::now();
        assert!(!e.wait(Duration::from_millis(60)).any() && t.elapsed() >= Duration::from_millis(60));
    }
}
