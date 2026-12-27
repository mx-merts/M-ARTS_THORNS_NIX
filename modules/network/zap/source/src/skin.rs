//! What SKIN (modules/network/skin) says about the network. Whether anything may leave outside a
//! tunnel is up to SKIN: ZAP reads its files, and to change a mode it asks SKIN itself, with the
//! same command that the user types.
//!
//! /run/skin/live    "key<TAB>value": what its watcher saw last
//! /run/skin/state   "KS SEAL <since>": the modes that were asked for
//! /etc/skin/skin.conf   "guarded=firefox"
//!
//! SEVERED says that it was ZAP who took SKIN out of SEAL, so ZAP brings it back. After a restart
//! it is gone, like the modes of SKIN: every boot begins in SEAL.

use crate::sys::{self, p};

const SEVERED: &str = "/run/zap/severed";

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
    /// The interface of WARP.
    pub warp: String,
    /// The servers of WARP, IPv4: SKIN lets everybody talk to them, in SEAL too.
    pub servers: Vec<String>,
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
    let all = |key: &str| conf.lines().filter_map(|l| l.strip_prefix(key)?.strip_prefix('=')).map(sys::printable).collect::<Vec<_>>();
    s.guarded = all("guarded");
    s.warp = all("tunnel").pop().unwrap_or_default();
    // They go into the arguments of nfqws2.
    s.servers = all("warp").into_iter().filter(|n| n.contains('.') && n.bytes().all(|b| b.is_ascii_digit() || b == b'.' || b == b'/')).collect();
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

/// The last line of SKIN that says what went wrong: " ✖ TUNNEL: WARP not connected after 15s".
fn complaint(out: &str) -> String {
    out.lines().filter_map(|l| l.trim().strip_prefix('✖')).next_back().map(|l| sys::printable(l.trim())).unwrap_or_else(|| "IT DID NOT WORK".into())
}

/// `SKIN SEVER`, `SKIN SEAL`. A layer that failed is an error, but the others have moved.
fn ask(mode: &str) -> Result<(), String> {
    let (good, out, _) = sys::said("SKIN", &[mode], None, 120)?;
    if good { Ok(()) } else { Err(format!("SKIN {mode}: {}", complaint(&out))) }
}

/// Did ZAP take SKIN out of SEAL?
pub fn severed() -> bool {
    p(SEVERED).exists()
}

/// Out of SEAL, for the sites. The note is written first: whatever interrupts this, ZAP OFF
/// knows what to do.
pub fn sever() -> Result<(), String> {
    sys::write_atomic(&p(SEVERED), "SEAL\n")?;
    ask("SEVER").inspect_err(|_| {
        // "CLOSE FIRST, STARTED PAST SKIN: FIREFOX" changes nothing, another error may have left
        // it half open.
        if load().mode == "SEAL" { forget() } else { let _ = seal(); }
    })
}

/// Back to where ZAP has taken it from. The error is that of SKIN; it is closed nevertheless.
pub fn seal() -> Result<(), String> {
    let done = ask("SEAL");
    if load().ks == "SEAL" {
        forget();
    }
    done
}

/// SKIN stays where it is: that is what the user wants now.
pub fn forget() {
    let _ = std::fs::remove_file(p(SEVERED));
}

impl Skin {
    /// Is it WARP that carries everything?
    pub fn on_warp(&self) -> bool {
        !self.tunnel.is_empty() && self.tunnel == self.warp
    }

    /// Everything closed: this is where ZAP may take it out of, and brings it back to. A mix of
    /// modes was made by hand, and stays the way it is.
    pub fn sealed(&self) -> bool {
        self.there && self.mode == "SEAL"
    }

    /// Why ZAP can do nothing now, whatever SKIN lets out.
    pub fn blocked(&self) -> Option<String> {
        if !self.there {
            None
        } else if self.panic {
            Some("SPINE PANIC HOLDS THE INTERNET".into())
        } else if self.fresh && self.iface.is_empty() {
            Some("NO NETWORK".into())
        } else if !self.tunnel.is_empty() && !self.on_warp() {
            Some(format!("{} CARRIES EVERYTHING, END IT FIRST", self.tunnel.to_uppercase()))
        } else {
            None
        }
    }

    /// From SEAL ZAP goes by itself; a mix of modes, or another tunnel, is up to the user.
    fn way_out(&self) -> &'static str {
        if self.sealed() { "sudo ZAP ON" } else { "sudo SKIN SEVER" }
    }

    /// Why nothing gets to a site outside a tunnel now, and what helps.
    pub fn in_the_way(&self) -> Option<String> {
        if !self.there {
            None
        } else if self.panic {
            Some("SPINE PANIC HOLDS THE INTERNET".into())
        } else if self.fresh && self.iface.is_empty() {
            Some("NO NETWORK".into())
        } else if !self.tunnel.is_empty() {
            Some(format!("{} CARRIES EVERYTHING, FIRST: {}", self.tunnel.to_uppercase(), self.way_out()))
        } else if self.ks == "SEAL" {
            Some(format!("SKIN LETS NOTHING OUT BESIDE THE TUNNEL, FIRST: {}", self.way_out()))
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
    fn it_knows_when_it_may_take_skin_out_of_seal() {
        let conf = format!("{CONF}warp=162.159.198.0/24\nwarp=2606:4700:d0::/48\nwarp=1.2.3.4;id\n");
        let warp = LIVE.replace("tunnel\t", "tunnel\tCloudflareWARP");
        let s = read(&warp, "", &conf, 110);
        assert_eq!((s.sealed(), s.on_warp(), s.blocked(), s.servers.join(" ").as_str()), (true, true, None, "162.159.198.0/24"));
        let proton = read(&LIVE.replace("tunnel\t", "tunnel\tproton0"), SEVER, &conf, 110);
        assert_eq!((proton.sealed(), proton.blocked().as_deref()), (false, Some("PROTON0 CARRIES EVERYTHING, END IT FIRST")));
        assert!(read(&LIVE.replace("panic\t0", "panic\t1"), "", &conf, 110).blocked().is_some());
        assert!(!read(LIVE, "DNS SEAL 0\nTUN ROT 1\nKS SEAL 1\n", &conf, 110).sealed(), "made by hand");
        assert!(!Skin::default().sealed() && !Skin::default().on_warp());
        assert_eq!(complaint("SKIN\n\n ✖ CLOSE FIRST, STARTED PAST SKIN: FIREFOX\n"), "CLOSE FIRST, STARTED PAST SKIN: FIREFOX");
        assert_eq!(complaint(""), "IT DID NOT WORK");
    }

    #[test]
    fn a_tunnel_or_the_kill_switch_is_in_the_way() {
        let warp = LIVE.replace("tunnel\t", "tunnel\tCloudflareWARP");
        assert!(read(&warp, "", CONF, 110).in_the_way().unwrap().starts_with("CLOUDFLAREWARP CARRIES"));
        assert!(read(&warp, SEVER, CONF, 110).in_the_way().is_some());
        // After the boot there is no file with modes: everything is in SEAL.
        assert!(read(LIVE, "", CONF, 110).in_the_way().unwrap().contains("sudo ZAP ON"));
        assert!(read(LIVE, "DNS ROT 1\nTUN SEAL 0\nKS SEAL 0\n", CONF, 110).in_the_way().unwrap().contains("sudo SKIN SEVER"));
        assert!(read(&LIVE.replace("panic\t0", "panic\t1"), SEVER, CONF, 110).in_the_way().unwrap().contains("PANIC"));
        assert_eq!(read(&LIVE.replace("enp4s0", ""), SEVER, CONF, 110).in_the_way().as_deref(), Some("NO NETWORK"));
        assert_eq!(Skin::default().in_the_way(), None);
    }
}
