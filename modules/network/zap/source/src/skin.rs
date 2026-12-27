//! What SKIN (modules/network/skin) says about the network. ZAP only reads its files and
//! changes nothing there: whether anything may leave outside a tunnel is up to SKIN.
//!
//! /run/skin/live    "key<TAB>value": what its watcher saw last
//! /run/skin/state   "KS SEAL <since>": the modes that were asked for
//! /etc/skin/skin.conf   "guarded=firefox"

use crate::sys::{self, p};

/// Older than this: the watcher of SKIN does not run (the same limit as in SKIN).
const FRESH: u64 = 40;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Skin {
    /// Is there a SKIN on this computer?
    pub there: bool,
    pub fresh: bool,
    pub iface: String,
    pub ssid: String,
    /// The tunnel that carries the internet.
    pub tunnel: String,
    pub panic: bool,
    /// "SEAL", "SEVER", "ROT", "CUSTOM".
    pub mode: String,
    /// The mode of the kill switch.
    pub ks: String,
    pub guarded: Vec<String>,
}

fn read(live: &str, state: &str, conf: &str, now: u64) -> Skin {
    let mut s = Skin { there: true, ks: "SEAL".into(), ..Skin::default() };
    for (k, v) in live.lines().filter_map(|l| l.split_once('\t')) {
        let v = sys::printable(v);
        match k {
            "time" => s.fresh = now.saturating_sub(v.parse().unwrap_or(0)) < FRESH,
            "iface" => s.iface = v,
            "ssid" => s.ssid = v,
            "tunnel" => s.tunnel = v,
            "panic" => s.panic = v == "1",
            _ => {}
        }
    }
    // Without the file nothing was changed since the boot: SEAL.
    let mut modes: Vec<&str> = Vec::new();
    for line in state.lines() {
        if let [layer, mode, _] = line.split_whitespace().collect::<Vec<_>>()[..] {
            if layer == "timer" {
                continue;
            }
            if layer == "KS" {
                s.ks = sys::printable(mode);
            }
            modes.push(mode);
        }
    }
    s.mode = match modes.first() {
        None => "SEAL".into(),
        Some(first) if modes.iter().all(|m| m == first) => sys::printable(first),
        Some(_) => "CUSTOM".into(),
    };
    s.guarded = conf.lines().filter_map(|l| l.strip_prefix("guarded=")).map(sys::printable).collect();
    s
}

pub fn load() -> Skin {
    let file = |f: &str| sys::read(&p(f)).unwrap_or_default();
    let conf = file("/etc/skin/skin.conf");
    if conf.is_empty() {
        return Skin::default();
    }
    read(&file("/run/skin/live"), &file("/run/skin/state"), &conf, sys::now())
}

impl Skin {
    /// Why nothing gets to a site outside a tunnel now, and what helps.
    pub fn in_the_way(&self) -> Option<String> {
        if !self.there {
            None
        } else if self.panic {
            Some("SPINE PANIC HOLDS THE INTERNET".into())
        } else if self.fresh && self.iface.is_empty() {
            Some("NO NETWORK".into())
        } else if !self.tunnel.is_empty() {
            Some(format!("{} CARRIES EVERYTHING, FIRST: sudo SKIN SEVER", self.tunnel.to_uppercase()))
        } else if self.ks == "SEAL" {
            Some("SKIN LETS NOTHING OUT BESIDE THE TUNNEL, FIRST: sudo SKIN SEVER".into())
        } else {
            None
        }
    }

    /// Programs that SKIN holds although everybody else may go out.
    pub fn held(&self) -> &[String] {
        if self.there && self.ks == "SEVER" && self.tunnel.is_empty() { &self.guarded } else { &[] }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE: &str = "time\t100\niface\tenp4s0\nssid\t\ntunnel\t\npanic\t0\n";
    const CONF: &str = "tunnel=CloudflareWARP\nguarded=firefox\nguarded=qbittorrent\n";
    const SEVER: &str = "DNS SEVER 1\nTUN SEVER 1\nKS SEVER 1\nLAN SEVER 1\nID SEVER 1\n";

    #[test]
    fn sever_lets_it_work_but_holds_the_guarded_ones() {
        let s = read(LIVE, SEVER, CONF, 110);
        assert_eq!((s.mode.as_str(), s.in_the_way(), s.held()), ("SEVER", None, &["firefox".to_string(), "qbittorrent".to_string()][..]));
        let open = read(LIVE, "DNS SEAL 0\nTUN ROT 1\nKS ROT 1\nLAN SEAL 0\nID SEAL 0\n", CONF, 110);
        assert_eq!((open.mode.as_str(), open.in_the_way(), open.held().len()), ("CUSTOM", None, 0));
    }

    #[test]
    fn a_tunnel_or_the_kill_switch_is_in_the_way() {
        let warp = LIVE.replace("tunnel\t", "tunnel\tCloudflareWARP");
        assert!(read(&warp, "", CONF, 110).in_the_way().unwrap().starts_with("CLOUDFLAREWARP CARRIES"));
        assert!(read(&warp, SEVER, CONF, 110).in_the_way().is_some());
        // After the boot there is no file with modes: everything is in SEAL.
        assert!(read(LIVE, "", CONF, 110).in_the_way().unwrap().contains("sudo SKIN SEVER"));
        assert!(read(&LIVE.replace("panic\t0", "panic\t1"), SEVER, CONF, 110).in_the_way().unwrap().contains("PANIC"));
        assert_eq!(read(&LIVE.replace("enp4s0", ""), SEVER, CONF, 110).in_the_way().as_deref(), Some("NO NETWORK"));
        assert_eq!(Skin::default().in_the_way(), None);
    }
}
