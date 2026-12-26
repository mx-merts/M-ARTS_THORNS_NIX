//! The exceptions: what may pass while SKIN is in SEVER. SKIN knows no names of programs or
//! companies here, only four kinds of thing, so that something new needs a line on the list
//! and no new code:
//!
//!   INTERFACE  another tunnel (proton0, wg0, tun0)
//!   ADDRESS    one address or network, with a port if wanted; a device in the own network too
//!   SERVICE    one service of the system
//!   PROGRAM    one program, for as long as it runs: `sudo SKIN RUN steam` (launch.rs)
//!
//! WARP and its own firewall let nothing but the own network pass beside the tunnel while it
//! is connected (seen on THORNS, 26 Dec 2026: "chain output ... policy drop"). So while an
//! interface, a service or a program of the list is in use WARP steps aside, and comes back
//! afterwards. The kill switch stays shut for everything else the whole time.
//!
//! /var/lib/skin/exceptions: one per line, on this machine only. Those from Nix
//! (programs.skin.exceptions) come first.

use crate::conf::{is_iface, Cidr, Conf};
use crate::model::{Layer, Mode};
use crate::net::{self, Net};
use crate::state::State;
use crate::sys::{self, p};

pub const FILE: &str = "/var/lib/skin/exceptions";
const GROUPS: &str = "/sys/fs/cgroup";

/// Private, link-local, CGNAT, multicast and broadcast: "the local network".
pub const LAN: [&str; 10] = ["10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255", "fc00::/7", "fe80::/10", "ff00::/8"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    Interface(String),
    /// The protocol ("tcp", "udp") and the port, if only that.
    Address(Cidr, Option<(&'static str, u16)>),
    Service(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub what: What,
    /// Stands in the configuration of NixOS: not to be removed here.
    pub nix: bool,
}

impl What {
    /// "interface proton0", "address 203.0.113.7 udp 51820", "service x.service".
    pub fn parse(words: &[&str]) -> Result<What, String> {
        let Some((kind, rest)) = words.split_first() else { return Err("INTERFACE, ADDRESS or SERVICE".into()) };
        match (kind.to_ascii_lowercase().as_str(), rest) {
            ("interface", [name]) if is_iface(name) => Ok(What::Interface(name.to_string())),
            ("address", [ip]) => Ok(What::Address(network(ip)?, None)),
            ("address", [ip, proto, port]) => {
                let proto = match proto.to_ascii_lowercase().as_str() {
                    "tcp" => "tcp",
                    "udp" => "udp",
                    _ => return Err("TCP OR UDP".into()),
                };
                let port = port.parse::<u16>().ok().filter(|n| *n > 0).ok_or("NOT A PORT")?;
                Ok(What::Address(network(ip)?, Some((proto, port))))
            }
            ("service", [name]) => {
                let name = if name.contains('.') { name.to_string() } else { format!("{name}.service") };
                let good = name.len() < 200 && name.ends_with(".service") && !name.starts_with('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.@:-".contains(&b));
                if good { Ok(What::Service(name)) } else { Err("NOT A SERVICE".into()) }
            }
            ("program", _) => Err("PROGRAM: sudo SKIN RUN <program>".into()),
            _ => Err("INTERFACE <name> | ADDRESS <ip> [TCP|UDP <port>] | SERVICE <name>".into()),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            What::Interface(_) => "INTERFACE",
            What::Address(..) => "ADDRESS",
            What::Service(_) => "SERVICE",
        }
    }

    pub fn name(&self) -> String {
        match self {
            What::Interface(n) | What::Service(n) => n.clone(),
            What::Address(ip, None) => ip.to_string(),
            What::Address(ip, Some((proto, port))) => format!("{ip} {proto} {port}"),
        }
    }

    pub fn line(&self) -> String {
        format!("{} {}", self.kind().to_lowercase(), self.name())
    }

    /// In the own network: WARP lets it pass by itself.
    pub fn local(&self) -> bool {
        matches!(self, What::Address(ip, _) if local(ip))
    }

    /// Does WARP step aside while it is in use?
    pub fn moves_warp(&self) -> bool {
        !matches!(self, What::Address(..))
    }
}

pub fn local(ip: &Cidr) -> bool {
    LAN.iter().filter_map(|n| Cidr::parse(n)).any(|n| n.holds(ip))
}

fn network(text: &str) -> Result<Cidr, String> {
    let ip = Cidr::parse(text).ok_or("NOT AN ADDRESS")?;
    // "Everything" is no exception, that is ROT.
    if ip.len < if ip.v6 { 16 } else { 8 } {
        return Err("TOO WIDE, that is ROT".into());
    }
    Ok(ip)
}

/// A card (Wi-Fi, Ethernet, USB), or whatever leads to the network now, and not a tunnel. As an exception it would let everything
/// out that the kill switch is there to hold.
pub fn is_card(name: &str, net: &Net) -> bool {
    net.iface.as_deref() == Some(name) || p(&format!("/sys/class/net/{name}/device")).exists()
}

fn read(text: &str) -> Vec<What> {
    text.lines().filter_map(|l| What::parse(&l.split_whitespace().collect::<Vec<_>>()).ok()).collect()
}

/// The whole list, in the order of its numbers, and the lines of Nix that make no sense.
pub fn load(conf: &Conf) -> (Vec<Entry>, Vec<String>) {
    let (mut list, mut bad): (Vec<Entry>, Vec<String>) = (Vec::new(), Vec::new());
    for line in &conf.except {
        match What::parse(&line.split_whitespace().collect::<Vec<_>>()) {
            Ok(what) => list.push(Entry { what, nix: true }),
            Err(_) => bad.push(format!("except={line}")),
        }
    }
    for what in read(&sys::read(&p(FILE)).unwrap_or_default()) {
        if !list.iter().any(|e| e.what == what) {
            list.push(Entry { what, nix: false });
        }
    }
    (list, bad)
}

fn save(list: &[Entry]) -> Result<(), String> {
    let text: String = list.iter().filter(|e| !e.nix).map(|e| e.what.line() + "\n").collect();
    sys::write_atomic(&p(FILE), &text)
}

pub fn add(what: What, conf: &Conf) -> Result<bool, String> {
    if matches!(&what, What::Interface(n) if n == "lo" || is_card(n, &net::scan())) {
        return Err("A CARD, NOT A TUNNEL".into());
    }
    let (mut list, _) = load(conf);
    if list.iter().any(|e| e.what == what) {
        return Ok(false);
    }
    list.push(Entry { what, nix: false });
    save(&list).map(|_| true)
}

pub fn remove(number: usize, conf: &Conf) -> Result<What, String> {
    let (mut list, _) = load(conf);
    if number == 0 || number > list.len() {
        return Err(format!("NO NUMBER {number}"));
    }
    if list[number - 1].nix {
        return Err("SET IN NIX: programs.skin.exceptions".into());
    }
    let gone = list.remove(number - 1);
    save(&list).map(|_| gone.what)
}

/// May the list be used at all? The tunnel has to give way AND the kill switch has to know
/// it, so both layers must have left SEAL.
pub fn allowed(st: &State) -> bool {
    st.mode(Layer::Tun) != Mode::Seal && st.mode(Layer::Ks) != Mode::Seal
}

/// Why one of them does nothing now: "NEEDS SEVER TUN KS".
pub fn blocked(what: Option<&What>, st: &State) -> Option<&'static str> {
    if matches!(what, Some(What::Address(_, port)) if crate::firewall::is_dns(*port)) && st.mode(Layer::Dns) == Mode::Seal {
        return Some("NEEDS SEVER DNS");
    }
    if what.is_some_and(What::local) {
        return (st.mode(Layer::Lan) == Mode::Seal).then_some("NEEDS SEVER LAN");
    }
    if matches!(what, Some(What::Address(..))) {
        return (st.mode(Layer::Ks) == Mode::Seal).then_some("NEEDS SEVER KS");
    }
    (!allowed(st)).then_some("NEEDS SEVER TUN KS")
}

/// Is the tunnel up? (IFF_UP)
pub fn is_up(iface: &str) -> bool {
    let flags = sys::read(&p(&format!("/sys/class/net/{iface}/flags"))).unwrap_or_default();
    u32::from_str_radix(flags.trim_start_matches("0x"), 16).is_ok_and(|f| f & 1 == 1)
}

/// A group of the kernel with programs in it: its path below /sys/fs/cgroup, and its number.
/// The rules of nft hold on to the number, and a service gets a new one with every start.
pub type Group = (String, u64);

pub fn group(path: &str) -> Option<Group> {
    use std::os::unix::fs::MetadataExt;
    let dir = p(&format!("{GROUPS}/{path}"));
    let alive = std::fs::read_to_string(dir.join("cgroup.events")).ok()?.lines().any(|l| l == "populated 1");
    alive.then(|| std::fs::metadata(&dir).ok().map(|m| (path.to_string(), m.ino())))?
}

/// The group of a service of the SYSTEM: "system.slice/x.service", or deeper in another
/// slice. Services of a user are left out on purpose: he could put any program into them.
pub fn service_group(name: &str) -> Option<Group> {
    fn look(dir: &str, name: &str, deep: u8) -> Option<Group> {
        if let Some(g) = group(&format!("{dir}{name}")) {
            return Some(g);
        }
        if deep == 0 {
            return None;
        }
        let below = std::fs::read_dir(p(&format!("{GROUPS}/{dir}"))).ok()?;
        below.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| n.ends_with(".slice") && n != "user.slice").find_map(|n| look(&format!("{dir}{n}/"), name, deep - 1))
    }
    look("", name, 3)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn what(t: &str) -> Result<What, String> {
        What::parse(&t.split_whitespace().collect::<Vec<_>>())
    }

    #[test]
    fn four_kinds_and_nothing_that_breaks_a_rule() {
        for good in ["interface proton0", "address 203.0.113.7 udp 51820", "address 192.168.1.40", "address 2a07:b944::/32", "service tailscaled.service", "service getty@tty1.service"] {
            assert_eq!(what(good).unwrap().line(), good);
        }
        assert_eq!(what("SERVICE tailscaled").unwrap().line(), "service tailscaled.service");
        for bad in ["", "interface", "interface a\"b", "interface sixteen-letters-x", "address x", "address 0.0.0.0/0", "address ::/0", "address 1.2.3.4 icmp 1", "address 1.2.3.4 udp 0", "address 1.2.3.4 udp 70000", "service a/b.service", "service ../x.service", "service user.slice", "program steam", "proton"] {
            assert!(what(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_what_leaves_the_own_network_moves_warp() {
        let w = |t: &str| what(t).unwrap();
        assert!(w("address 192.168.1.40").local() && !w("address 203.0.113.7").local() && w("address fe80::1").local());
        assert!(!w("address 203.0.113.7").moves_warp() && w("interface wg0").moves_warp() && w("service x").moves_warp());
    }

    #[test]
    fn an_exception_says_which_layer_it_waits_for() {
        let mut st = State::default();
        let (vpn, printer, server) = (what("interface wg0").unwrap(), what("address 192.168.1.40").unwrap(), what("address 203.0.113.7").unwrap());
        assert!(blocked(Some(&vpn), &st).is_some() && blocked(Some(&printer), &st).is_some() && blocked(None, &st).is_some());
        st.modes[Layer::Tun.index()] = Mode::Sever;
        assert_eq!(blocked(Some(&vpn), &st), Some("NEEDS SEVER TUN KS"));
        st.modes[Layer::Ks.index()] = Mode::Sever;
        assert!(blocked(Some(&vpn), &st).is_none() && blocked(Some(&server), &st).is_none() && blocked(None, &st).is_none());
        assert_eq!(blocked(Some(&printer), &st), Some("NEEDS SEVER LAN"));
        st.modes[Layer::Lan.index()] = Mode::Sever;
        assert!(blocked(Some(&printer), &st).is_none());
        let names = what("address 192.168.1.40 udp 53").unwrap();
        assert_eq!(blocked(Some(&names), &st), Some("NEEDS SEVER DNS"));
        st.modes[Layer::Dns.index()] = Mode::Sever;
        assert!(blocked(Some(&names), &st).is_none());
    }
}
