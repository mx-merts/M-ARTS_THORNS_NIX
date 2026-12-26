//! What the watcher last saw (/run/skin/live, "key<TAB>value" lines). Every screen is made
//! from this file: `SKIN` answers at once, needs no root, and says what IS and not only
//! what was asked for. The watcher writes it at least every 15 seconds.

use crate::held::Totals;
use crate::net::Warp;
use crate::state;
use crate::sys::{self, p, printable};

/// Older than this: the watcher does not run.
const FRESH: u64 = 40;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Facts {
    pub time: u64,
    pub iface: String,
    pub wifi: bool,
    pub ssid: String,
    pub known: bool,
    pub gateway: String,
    /// Is the real MAC address shown to the network?
    pub real_mac: bool,
    pub warp: Option<Warp>,
    /// What warp-cli said.
    pub said: String,
    /// "MASQUE", "WireGuard".
    pub proto: String,
    /// Since when the tunnel is up (0: it is not).
    pub up: u64,
    /// WARP has stepped aside for this one.
    pub aside: String,
    /// ... and it is another tunnel, not a program that goes out without one.
    pub vpn: bool,
    /// A tunnel that does not stand (yet, or any more): "CONNECTING", "GONE". WARP waits.
    pub trying: String,
    /// Our rules are in the kernel.
    pub loaded: bool,
    /// Does a name get an answer? None: not tried yet.
    pub dns: Option<bool>,
    pub held: Totals,
    pub panic: bool,
    /// One word per exception, in the order of the list.
    pub entries: Vec<String>,
    /// Programs started with SKIN RUN: (unit, name, open?).
    pub runs: Vec<(String, String, bool)>,
}

impl Facts {
    pub fn fresh(&self) -> bool {
        sys::now().saturating_sub(self.time) < FRESH
    }

    pub fn write(&self) {
        let _ = sys::write_atomic(&p(&format!("{}/live", state::DIR)), &self.text());
    }

    fn text(&self) -> String {
        let bit = |b: bool| if b { "1" } else { "0" }.to_string();
        let mut rows = vec![
            ("time", self.time.to_string()),
            ("iface", self.iface.clone()),
            ("wifi", bit(self.wifi)),
            ("ssid", self.ssid.clone()),
            ("known", bit(self.known)),
            ("gateway", self.gateway.clone()),
            ("real_mac", bit(self.real_mac)),
            ("warp", self.warp.map(Warp::word).unwrap_or("").into()),
            ("said", self.said.clone()),
            ("proto", self.proto.clone()),
            ("up", self.up.to_string()),
            ("aside", self.aside.clone()),
            ("vpn", bit(self.vpn)),
            ("trying", self.trying.clone()),
            ("loaded", bit(self.loaded)),
            ("dns", self.dns.map(bit).unwrap_or_default()),
            ("held", format!("{} {} {}", self.held.ks, self.held.lan, self.held.dns)),
            ("panic", bit(self.panic)),
        ];
        rows.extend(self.entries.iter().map(|e| ("entry", e.clone())));
        rows.extend(self.runs.iter().map(|(unit, name, open)| ("run", format!("{unit} {} {name}", bit(*open)))));
        rows.iter().map(|(k, v)| format!("{k}\t{}\n", printable(v))).collect()
    }
}

pub fn parse(text: &str) -> Facts {
    let mut f = Facts::default();
    for (k, v) in text.lines().filter_map(|l| l.split_once('\t')) {
        let (on, v) = (v == "1", v.to_string());
        match k {
            "time" => f.time = v.parse().unwrap_or(0),
            "iface" => f.iface = v,
            "wifi" => f.wifi = on,
            "ssid" => f.ssid = v,
            "known" => f.known = on,
            "gateway" => f.gateway = v,
            "real_mac" => f.real_mac = on,
            "warp" => f.warp = Warp::parse(&v),
            "said" => f.said = v,
            "proto" => f.proto = v,
            "up" => f.up = v.parse().unwrap_or(0),
            "aside" => f.aside = v,
            "vpn" => f.vpn = on,
            "trying" => f.trying = v,
            "loaded" => f.loaded = on,
            "dns" => f.dns = (!v.is_empty()).then_some(on),
            "held" => {
                let n: Vec<u64> = v.split(' ').filter_map(|n| n.parse().ok()).collect();
                if let [ks, lan, dns] = n[..] {
                    f.held = Totals { ks, lan, dns };
                }
            }
            "panic" => f.panic = on,
            "entry" => f.entries.push(v),
            "run" => {
                let mut w = v.splitn(3, ' ');
                if let (Some(unit), Some(open), Some(name)) = (w.next(), w.next(), w.next()) {
                    f.runs.push((unit.into(), name.into(), open == "1"));
                }
            }
            _ => {}
        }
    }
    f
}

pub fn load() -> Facts {
    parse(&std::fs::read_to_string(p(&format!("{}/live", state::DIR))).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_is_read_again() {
        let f = Facts {
            time: 1000, iface: "wlo1".into(), wifi: true, ssid: "My Cafe".into(), known: true, gateway: "192.168.1.1".into(), real_mac: false,
            warp: Some(Warp::Connected), said: "Status update: Connected".into(), proto: "MASQUE".into(), up: 900, aside: "proton0".into(), vpn: true, trying: "GONE".into(), loaded: true,
            dns: Some(false), held: Totals { ks: 1, lan: 2, dns: 3 }, panic: true, entries: vec!["CONNECTED".into(), "NEEDS SEVER LAN".into()],
            runs: vec![("skin-run-7.service".into(), "my program".into(), true)],
        };
        assert_eq!(parse(&f.text()), f);
        assert_eq!(parse(&Facts::default().text()), Facts::default());
        assert!(!f.fresh());
        let tricky = Facts { ssid: "a\nloaded\t1\x1b[2J".into(), ..Facts::default() };
        assert!(!parse(&tricky.text()).loaded, "a name cannot write a line of its own");
    }
}
