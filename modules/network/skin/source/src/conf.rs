//! The settings (/etc/skin/skin.conf, written by the NixOS module): one "key=value" per
//! line, a list is the same key again. Addresses that belong to somebody else (WARP, the
//! DNS servers) stand there and not in the code: when they change, a line changes.
//!
//! Every value is checked. One that makes no sense is left out and shown (`SKIN KS`),
//! because one bad word would make nft refuse all the rules.

use crate::sys::{self, p};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const FILE: &str = "/etc/skin/skin.conf";

/// An address or a network: "162.159.192.0/24", "2606:4700:d0::/48", "9.9.9.9".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cidr {
    pub v6: bool,
    /// Lowest address, as a number.
    addr: u128,
    pub len: u8,
}

impl Cidr {
    pub fn parse(text: &str) -> Option<Cidr> {
        let (ip, len) = match text.split_once('/') {
            Some((ip, len)) => (ip, Some(len.parse::<u8>().ok()?)),
            None => (text, None),
        };
        let (v6, addr, bits) = match ip.parse::<IpAddr>().ok()? {
            IpAddr::V4(a) => (false, u32::from(a) as u128, 32),
            IpAddr::V6(a) => (true, u128::from(a), 128),
        };
        let len = len.unwrap_or(bits);
        if len > bits {
            return None;
        }
        let host = bits - len;
        let addr = if host == 128 { 0 } else { addr >> host << host };
        Some(Cidr { v6, addr, len })
    }

    fn bits(&self) -> u8 {
        if self.v6 { 128 } else { 32 }
    }

    pub fn single(&self) -> bool {
        self.len == self.bits()
    }

    pub fn holds(&self, other: &Cidr) -> bool {
        let host = self.bits() - self.len;
        self.v6 == other.v6 && self.len <= other.len && (host == 128 || self.addr >> host == other.addr >> host)
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let ip = if self.v6 { IpAddr::V6(Ipv6Addr::from(self.addr)) } else { IpAddr::V4(Ipv4Addr::from(self.addr as u32)) };
        if self.single() { write!(f, "{ip}") } else { write!(f, "{ip}/{}", self.len) }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Conf {
    /// The interface of the tunnel: "CloudflareWARP".
    pub tunnel: String,
    /// Where WARP itself connects to.
    pub warp: Vec<Cidr>,
    /// Its connectivity checks: port 80 only.
    pub warpcheck: Vec<Cidr>,
    /// The encrypted DNS servers.
    pub dns: Vec<Cidr>,
    pub known: Vec<String>,
    /// Programs that only go through a tunnel (guard.rs): "firefox".
    pub guarded: Vec<String>,
    /// Lines that make no sense.
    pub bad: Vec<String>,
}

/// The name of an interface, as it may stand in a rule.
pub fn is_iface(name: &str) -> bool {
    !name.is_empty() && name.len() < 16 && !name.starts_with('-') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Adds a network, unless a wider one is there already: nft refuses overlaps.
fn add(list: &mut Vec<Cidr>, c: Cidr) {
    if !list.iter().any(|x| x.holds(&c)) {
        list.retain(|x| !c.holds(x));
        list.push(c);
    }
}

pub fn parse(text: &str) -> Conf {
    let mut c = Conf::default();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (key, value) = line.split_once('=').map(|(k, v)| (k.trim(), v.trim())).unwrap_or((line, ""));
        let net = Cidr::parse(value);
        let one = net.filter(Cidr::single);
        let good = match key {
            "tunnel" if is_iface(value) => {
                c.tunnel = value.into();
                true
            }
            "warp" => net.map(|n| add(&mut c.warp, n)).is_some(),
            "warpcheck" => one.filter(|n| !n.v6).map(|n| add(&mut c.warpcheck, n)).is_some(),
            "dns" => one.map(|n| add(&mut c.dns, n)).is_some(),
            "known" if !value.is_empty() => {
                c.known.push(value.into());
                true
            }
            "guarded" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b)) => {
                c.guarded.push(value.into());
                true
            }
            _ => false,
        };
        if !good {
            c.bad.push(line.into());
        }
    }
    c
}

pub fn load() -> Conf {
    parse(&sys::read(&p(FILE)).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_are_understood() {
        let c = |t: &str| Cidr::parse(t).unwrap();
        assert_eq!(c("162.159.192.7/24").to_string(), "162.159.192.0/24");
        assert_eq!(c("9.9.9.9").to_string(), "9.9.9.9");
        assert_eq!(c("2606:4700:d0::/48").to_string(), "2606:4700:d0::/48");
        assert!(c("10.0.0.0/8").holds(&c("10.9.8.7")) && !c("10.0.0.0/8").holds(&c("11.0.0.1")) && !c("10.9.8.7").holds(&c("10.0.0.0/8")));
        assert!(c("::/0").holds(&c("2a07::1")) && c("0.0.0.0/0").holds(&c("9.9.9.9")) && !c("0.0.0.0/0").holds(&c("::1")));
        for bad in ["", "x", "1.2.3", "1.2.3.4/33", "::/129", "1.2.3.4 }", "1.2.3.4/x"] {
            assert!(Cidr::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_bad_line_is_left_out_and_shown() {
        let c = parse("# x\ntunnel=CloudflareWARP\nwarp=162.159.198.2\nwarp=162.159.198.0/24\nwarp=162.159.198.9\nwarp=1.2.3.4 } accept\ndns=9.9.9.9\ndns=9.9.9.0/24\nwarpcheck=104.24.0.1\nknown=My Home=5G\ntunnel=a\"b\nnonsense\nguarded=firefox\nguarded=a/b\n");
        assert_eq!((c.tunnel.as_str(), c.warp.len(), c.warp[0].to_string().as_str()), ("CloudflareWARP", 1, "162.159.198.0/24"));
        assert_eq!((c.dns.len(), c.warpcheck.len(), c.known[0].as_str(), c.guarded.len()), (1, 1, "My Home=5G", 1));
        assert_eq!(c.bad, ["warp=1.2.3.4 } accept", "dns=9.9.9.0/24", "tunnel=a\"b", "nonsense", "guarded=a/b"]);
    }
}
