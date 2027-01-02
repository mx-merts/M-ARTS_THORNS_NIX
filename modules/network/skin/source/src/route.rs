//! Who carries the internet now, and a way of WARP's own.
//!
//! A tunnel is judged by its routes and not by its name or by being "up": Tailscale, an
//! office VPN or a dead WireGuard are up all day and carry nothing for the others.
//!
//! WARP's packets used to look for their way like all others. A VPN that had taken the
//! default route (or had died and left it behind) took WARP with it, for ever (27 Dec 2026,
//! in the lab). So in SEAL two groups of rules stand before the others:
//!    733  root, to the servers of WARP: through the card (table 7733)
//!    734  a copy of WARP's own rule: everything else into WARP
//! In SEVER and ROT the way belongs to whoever wants it, and SKIN touches no rule and no route.
//! What may leave is still decided by the firewall alone.

use crate::conf::{Cidr, Conf};
use crate::net::Net;
use crate::sys;

const TABLE: &str = "7733";
const OWN: &str = "733";
const COPY: &str = "734";
/// The copy of 0.3.2 in SEVER: only taken away.
const OLD: &str = "7734";
/// An address that is nobody's special case (a.root-servers.net). Nothing is sent to it.
const FAR: [(&str, &str); 2] = [("-4", "198.41.0.4"), ("-6", "2001:503:ba3e::2:30")];

#[derive(Clone, Debug, PartialEq)]
pub struct Route {
    pub to: String,
    pub dev: String,
    pub via: Option<String>,
    /// None: the main table.
    pub table: Option<String>,
}

fn after<'a>(words: &[&'a str], key: &str) -> Option<&'a str> {
    words.iter().position(|w| *w == key).and_then(|i| words.get(i + 1)).copied()
}

pub fn parse(out: &str) -> Vec<Route> {
    // "unreachable default ...", "local 127.0.0.1 ...": not a way to anywhere.
    const OTHER: [&str; 9] = ["unreachable", "blackhole", "prohibit", "throw", "local", "broadcast", "multicast", "anycast", "nexthop"];
    out.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let to = w.first().filter(|t| !OTHER.contains(t))?;
            Some(Route { to: to.to_string(), dev: after(&w, "dev")?.into(), via: after(&w, "via").map(Into::into), table: after(&w, "table").map(Into::into) })
        })
        .collect()
}

/// Every route of every table. The kernel shows the one that counts first.
pub fn all(family: &str) -> Vec<Route> {
    parse(&sys::run("ip", &[family, "route", "show", "table", "all"], 5).unwrap_or_default())
}

impl Route {
    /// The default route of the main table.
    pub fn is_default(&self) -> bool {
        self.table.is_none() && self.to == "default"
    }

    /// Which part of the internet it leads to: of all IPv4, or of 2000::/3, the IPv6 in use.
    fn share(&self) -> f64 {
        if self.to == "default" {
            return 1.0;
        }
        let Some((net, all)) = Cidr::parse(&self.to).zip(Cidr::parse("2000::/3")) else { return 0.0 };
        match net.v6 {
            false => 0.5f64.powi(net.len as i32),
            true if net.holds(&all) => 1.0,
            true if all.holds(&net) => 0.5f64.powi(net.len as i32 - 3),
            true => 0.0,
        }
    }
}

/// The interfaces of the default routes of the main table.
pub fn defaults(routes: &[Route]) -> Vec<String> {
    routes.iter().filter(|r| r.is_default()).map(|r| r.dev.clone()).collect()
}

/// Interfaces besides cards and WARP that want to carry the internet: at least half of it.
/// OpenVPN writes two halves, WireGuard many pieces around the private networks.
pub fn claims(routes: &[Route], tunnel: &str, cards: &[String]) -> Vec<String> {
    let theirs: Vec<&Route> = routes.iter().filter(|r| r.table.as_deref() != Some(TABLE) && r.dev != tunnel && r.dev != "lo" && !cards.contains(&r.dev)).collect();
    let mut out: Vec<String> = Vec::new();
    for r in &theirs {
        // IPv4 and IPv6, and every table, for itself; the same network counts once.
        let mut nets: Vec<&Route> = Vec::new();
        for o in theirs.iter().filter(|o| o.dev == r.dev && o.table == r.table && (o.to == "default" || o.to.contains(':') == r.to.contains(':'))) {
            if !nets.iter().any(|n| n.to == o.to) {
                nets.push(o);
            }
        }
        if !out.contains(&r.dev) && nets.iter().map(|n| n.share()).sum::<f64>() >= 0.5 {
            out.push(r.dev.clone());
        }
    }
    out.sort();
    out
}

/// The interface that really carries it, all rules taken into account.
pub fn way() -> Option<String> {
    FAR.iter().find_map(|(family, ip)| {
        let out = sys::run("ip", &[family, "route", "get", ip], 3).ok()?;
        after(&out.split_whitespace().collect::<Vec<_>>(), "dev").map(Into::into)
    })
}

/// How a packet to `ip` leaves now: with which address, and through which interface (its
/// number: a tunnel that is made anew has the same name and often the same address).
pub fn leaves(ip: &str) -> Option<(String, String)> {
    let out = sys::run("ip", &[if ip.contains(':') { "-6" } else { "-4" }, "route", "get", ip], 3).ok()?;
    let (src, dev) = src_dev(&out)?;
    Some((src, sys::read(&sys::p(&format!("/sys/class/net/{dev}/ifindex"))).unwrap_or(dev)))
}

/// "1.1.1.2 dev wg0 table 2 src 10.2.0.2 uid 0"
fn src_dev(out: &str) -> Option<(String, String)> {
    let w: Vec<&str> = out.split_whitespace().collect();
    Some((after(&w, "src")?.into(), after(&w, "dev")?.into()))
}

/// The tables that WARP has filled.
pub fn tables(routes: &[Route], tunnel: &str) -> Vec<String> {
    let mut out: Vec<String> = routes.iter().filter(|r| r.dev == tunnel).filter_map(|r| r.table.clone()).collect();
    out.sort();
    out.dedup();
    out
}

/// "32765:\tnot from all fwmark 0x100cf lookup 65743" in single words.
fn rule(line: &str) -> Option<(&str, String, &str)> {
    let (pref, rest) = line.trim().split_once(':')?;
    let (which, table) = rest.split_once(" lookup ")?;
    let words = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    let plain = |t: &str| t.bytes().all(|b| b.is_ascii_alphanumeric() || b" \t.:/-".contains(&b));
    let table = table.split_whitespace().next()?;
    (plain(rest)).then(|| (pref, words(which), table))
}

/// What has to be told to `ip`: from the rules and the route that are there to those that
/// should be. Empty: nothing to do.
fn script(on: bool, rules: &str, route: Option<&Route>, dev: Option<&str>, gw: Option<&str>, tables: &[String], servers: &[String]) -> String {
    let have: Vec<(&str, String, &str)> = rules.lines().filter_map(rule).collect();
    let ours = |p: &str| [OWN, COPY, OLD].contains(&p);
    let way = dev.zip(gw).filter(|_| on);
    let mut want: Vec<(&str, String, &str)> = Vec::new();
    if way.is_some() {
        want.extend(servers.iter().map(|s| (OWN, format!("from all to {s} uidrange 0-0"), TABLE)));
    }
    if on {
        let theirs: Vec<_> = have.iter().filter(|(p, _, t)| !ours(p) && tables.iter().any(|x| x == t)).map(|(_, w, t)| (COPY, w.clone(), *t)).collect();
        // While WARP connects its rule is not there: the copy waits for it.
        want.extend(if theirs.is_empty() { have.iter().filter(|(p, ..)| *p == COPY).cloned().collect() } else { theirs });
    }
    let mut out = String::new();
    let right = route.is_some_and(|r| Some(r.dev.as_str()) == dev && r.via.as_deref() == gw);
    match way {
        Some((dev, gw)) if !right => out += &format!("route replace default via {gw} dev {dev} table {TABLE}\n"),
        None if route.is_some() => out += &format!("route flush table {TABLE}\n"),
        _ => {}
    }
    for r in have.iter().filter(|r| ours(r.0) && !want.contains(r)) {
        out += &format!("rule del pref {} {} lookup {}\n", r.0, r.1, r.2);
    }
    for (_, r) in want.iter().enumerate().filter(|(i, r)| !have.contains(r) && !want[..*i].contains(r)) {
        out += &format!("rule add pref {} {} lookup {}\n", r.0, r.1, r.2);
    }
    out
}

/// Gives WARP its own way (SEAL), or takes it back.
pub fn pin(on: bool, net: &Net, conf: &Conf) {
    let servers = |v6: bool| conf.warp.iter().chain(&conf.warpcheck).filter(|c| c.v6 == v6).map(|c| c.to_string()).collect::<Vec<_>>();
    for (family, gw, tables, v6) in [("-4", &net.gw4, &net.tables4, false), ("-6", &net.gw6, &net.tables6, true)] {
        let Ok(rules) = sys::run("ip", &[family, "rule", "show"], 3) else { continue };
        let there = parse(&sys::run("ip", &[family, "route", "show", "table", TABLE], 3).unwrap_or_default());
        let text = script(on, &rules, there.first(), net.iface.as_deref(), gw.as_deref(), tables, &servers(v6));
        if !text.is_empty() {
            let _ = sys::run_input("ip", &[family, "-force", "-batch", "-"], Some(&text), 5);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str = "default dev CloudflareWARP table 65743 scope link \nthrow 10.0.0.0/8 table 65743 \ndefault via 10.8.0.1 dev tun0 table 200 \nunreachable default table 51820 metric 100 \ndefault via 100.85.0.1 dev pvpnksintrf0 proto static metric 98 \ndefault via 192.168.0.1 dev enp4s0 proto dhcp metric 100 \n100.64.0.0/10 dev tailscale0 table 52 \n0.0.0.0/1 via 10.9.0.1 dev tun1 \nlocal 127.0.0.1 dev lo table local \ndefault via 192.168.0.1 dev enp4s0 table 7733 \n";

    #[test]
    fn reads_how_a_packet_leaves() {
        let way = |s: &str, d: &str| Some((s.to_string(), d.to_string()));
        assert_eq!(src_dev("1.1.1.2 via 10.0.0.1 dev wlan0 src 10.0.0.5 uid 0 \n    cache \n"), way("10.0.0.5", "wlan0"));
        assert_eq!(src_dev("1.1.1.2 dev CloudflareWARP table 65743 src 172.16.0.2 uid 0 \n    cache \n"), way("172.16.0.2", "CloudflareWARP"));
        assert_eq!(src_dev("RTNETLINK answers: Network is unreachable"), None);
    }

    #[test]
    fn a_tunnel_is_known_by_what_it_carries() {
        let r = parse(ROUTES);
        assert_eq!(claims(&r, "CloudflareWARP", &["enp4s0".into()]), ["pvpnksintrf0", "tun0", "tun1"], "not Tailscale without an exit node");
        assert_eq!(defaults(&r), ["pvpnksintrf0", "enp4s0"]);
        assert_eq!(tables(&r, "CloudflareWARP"), ["65743"]);
        // "Exclude private networks" of WireGuard, one office, and only IPv6.
        let pieces: String = ["0.0.0.0/5", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/3"].iter().map(|n| format!("{n} dev wg0 scope link\n")).collect();
        let r = parse(&format!("{pieces}10.0.0.0/8 dev office\n10.0.0.0/8 dev office\n172.16.0.0/12 dev office\n8000::/1 dev six\nfd00::/8 dev six\n2000::/3 dev seven\n"));
        assert_eq!(claims(&r, "CloudflareWARP", &[]), ["seven", "wg0"]);
    }

    const RULES: &str = "0:\tfrom all lookup local\n32764:\tfrom all lookup main suppress_prefixlength 0\n32765:\tnot from all fwmark 0x100cf lookup 65743\n32765:\tnot from all fwmark 0xca6c lookup 51820\n32766:\tfrom all lookup main\n";

    fn step(on: bool, rules: &str, route: Option<&Route>, gw: Option<&str>) -> String {
        script(on, rules, route, Some("enp4s0"), gw, &["65743".into()], &["162.159.198.0/24".into()])
    }

    #[test]
    fn warp_gets_a_way_of_its_own_and_gives_it_back() {
        let first = step(true, RULES, None, Some("192.168.0.1"));
        assert_eq!(first, "route replace default via 192.168.0.1 dev enp4s0 table 7733\nrule add pref 733 from all to 162.159.198.0/24 uidrange 0-0 lookup 7733\nrule add pref 734 not from all fwmark 0x100cf lookup 65743\n");
        let route = |gw: &str| Route { to: "default".into(), dev: "enp4s0".into(), via: Some(gw.into()), table: None };
        let ours = "733:\tfrom all to 162.159.198.0/24 uidrange 0-0 lookup 7733\n734:\tnot from all fwmark 0x100cf lookup 65743\n";
        let now = format!("{ours}{RULES}");
        assert_eq!(step(true, &now, Some(&route("192.168.0.1")), Some("192.168.0.1")), "", "nothing twice");
        assert_eq!(step(true, &now, Some(&route("192.168.0.1")), Some("10.0.0.1")), "route replace default via 10.0.0.1 dev enp4s0 table 7733\n", "another network");
        assert_eq!(step(true, ours, Some(&route("192.168.0.1")), Some("192.168.0.1")), "", "WARP connects again: its rule is gone, the copy waits");
        let off = step(false, &now, Some(&route("192.168.0.1")), Some("192.168.0.1"));
        assert_eq!(off, "route flush table 7733\nrule del pref 733 from all to 162.159.198.0/24 uidrange 0-0 lookup 7733\nrule del pref 734 not from all fwmark 0x100cf lookup 65743\n");
        assert_eq!(step(false, RULES, None, None), "");
        assert_eq!(step(false, "7734:\tnot from all fwmark 0x100cf lookup 65743\n", None, None), "rule del pref 7734 not from all fwmark 0x100cf lookup 65743\n", "left behind by 0.3.2");
        assert!(!step(true, RULES, None, None).contains("pref 733"), "no gateway, no way");
        assert!(rule("5:\tfrom all iif a;b lookup 7").is_none());
    }
}
