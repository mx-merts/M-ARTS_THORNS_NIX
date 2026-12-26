//! DNS, KILLSWITCH and LAN live in one nftables table, "inet skin", rebuilt as a
//! whole every time (atomic: one nft transaction). Incoming traffic is not
//! touched here: the NixOS firewall already closes it, in every mode. No other
//! table is ever touched either.
//!
//! FAIL-CLOSED: only loopback, THE tunnel (skin.conf), the tunnels of the
//! exception list and libvirt's bridges (`virbr*`) are let through untouched;
//! EVERY other interface is filtered as an uplink. Until 0.1.0 it was the other way round
//! (only the uplinks SKIN had found were filtered), which left out what it
//! did not recognise -- a USB modem (wwan), a PPP link, a macvlan -- and a
//! freshly plugged USB Ethernet / phone tethering until the next look.
//! Now a new interface is held from its first packet; the uplink list is only
//! used for DNS and the status line. Until 0.2.5 any interface of the kind
//! `tun` or `wireguard` passed, in every mode; now it has to be on the list.
//!
//! PLAIN DNS (ports 53 and 853) leaves only through a tunnel or to the encrypted
//! servers. The rule stands before the one that opens the gateway: most home
//! routers are the DNS server too, and until 0.2.5 names could reach them in
//! the clear although everything was sealed.
//!
//! Two chains: "out" for this machine's own traffic and "routed" for traffic
//! it routes for others -- virtual machines (libvirt NAT, virbr0). Without
//! "routed" a VM's packets would leave through the uplink untouched by the
//! kill switch and the LAN layer. "routed" also refuses to route NEW
//! connections that arrive from an uplink: THORNS is not a router for the LAN.
//!
//! What is refused is noted in two sets (address, protocol, port, user), for SKIN HELD.

use crate::conf::{Cidr, Conf};
use crate::except::{Group, LAN};
use crate::model::{Layer, Mode};
use crate::net::Net;
use crate::state::State;
use crate::sys;
use std::fmt::Write;

pub const TABLE: &str = "inet skin";

/// What the exceptions let through now (already checked against the layers: watch.rs).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pass {
    pub interfaces: Vec<String>,
    /// Where those tunnels connect to.
    pub endpoints: Vec<String>,
    pub addresses: Vec<(Cidr, Option<(&'static str, u16)>)>,
    pub groups: Vec<Group>,
    /// Services, and NetworkManager with its VPNs: a server of theirs may stand in the own
    /// network, so with LAN in SEVER they may go there too. Not to the ports of plain DNS:
    /// some of them pass on the names of the whole computer.
    pub services: Vec<Group>,
    /// The browser of a login page: everything, DNS of the network and the own network too.
    pub logins: Vec<Group>,
}

pub struct Plan<'a> {
    pub st: &'a State,
    pub net: &'a Net,
    pub conf: &'a Conf,
    pub pass: &'a Pass,
}

impl Plan<'_> {
    /// LAN open: ROT always, otherwise only on a known network.
    pub fn lan_open(&self) -> bool {
        self.st.mode(Layer::Lan) == Mode::Rot || self.net.known
    }
    pub fn ks_armed(&self) -> bool {
        self.st.mode(Layer::Ks) != Mode::Rot
    }
    pub fn dns_closed(&self) -> bool {
        self.st.mode(Layer::Dns) != Mode::Rot
    }

    /// Interfaces that are never an uplink: loopback, libvirt's NAT bridges (their traffic
    /// to the outside is checked in "routed") and tunnels. With the kill switch off a
    /// tunnel needs no permission: then only LAN and DNS are still looked at.
    fn free(&self) -> String {
        let mut r = String::from("\t\toifname \"lo\" accept\n\t\toifname \"virbr*\" accept\n");
        if self.ks_armed() {
            let names: Vec<String> = Some(&self.conf.tunnel).filter(|t| !t.is_empty()).into_iter().chain(&self.pass.interfaces).map(|n| format!("\"{n}\"")).collect();
            if !names.is_empty() {
                let _ = writeln!(r, "\t\toifname {{ {} }} accept comment \"skin: tunnel\"", names.join(", "));
            }
        } else {
            r += "\t\tmeta oifkind { \"tun\", \"wireguard\" } accept\n";
        }
        r
    }
}

/// One set. Its line is read by SPINE PANIC too (spine/skin.rs): keep the form.
fn set(name: &str, v6: bool, nets: &[Cidr]) -> String {
    let list: Vec<String> = nets.iter().filter(|n| n.v6 == v6).map(Cidr::to_string).collect();
    let kind = if v6 { "ipv6_addr" } else { "ipv4_addr" };
    let elements = if list.is_empty() { String::new() } else { format!(" elements = {{ {} }}", list.join(", ")) };
    format!("\tset {name} {{ type {kind}; flags interval;{elements} }}\n")
}

fn refuse(why: &str) -> String {
    format!("\t\tjump note\n\t\tcounter reject with icmpx admin-prohibited comment \"skin: {why}\"\n")
}

fn address((ip, port): &(Cidr, Option<(&'static str, u16)>)) -> String {
    let port = port.map(|(proto, n)| format!(" {proto} dport {n}")).unwrap_or_default();
    format!("\t\t{} daddr {ip}{port} accept comment \"skin: exception\"\n", if ip.v6 { "ip6" } else { "ip" })
}

/// The number of the group stands in the comment: a service that starts again has a new
/// group of the same name, and the rules have to be loaded again for it.
fn program((path, inode): &Group, why: &str) -> String {
    if !crate::except::is_path(path) {
        return String::new();
    }
    format!("\t\tsocket cgroupv2 level {} \"{path}\" counter accept comment \"skin: {why} {inode}\"\n", path.split('/').count())
}

/// A daemon may talk all day: its packets are no sign that a VPN is being made (held.rs).
/// Those of NetworkManager are.
fn service(g: &Group) -> String {
    program(g, if g.0.ends_with("/NetworkManager.service") { "exception" } else { "service" })
}

/// Ports of plain DNS and of DNS over TLS.
pub fn is_dns(port: Option<(&str, u16)>) -> bool {
    port.is_some_and(|(_, n)| n == 53 || n == 853)
}

/// The complete nft script.
pub fn ruleset(plan: &Plan) -> String {
    let c = plan.conf;
    let mut r = String::from("table inet skin\ndelete table inet skin\ntable inet skin {\n");
    let lan: Vec<Cidr> = LAN.iter().filter_map(|n| Cidr::parse(n)).collect();
    r += &(set("warp4", false, &c.warp) + &set("warp6", true, &c.warp) + &set("warpcheck4", false, &c.warpcheck));
    r += &(set("dns4", false, &c.dns) + &set("dns6", true, &c.dns) + &set("lan4", false, &lan) + &set("lan6", true, &lan));
    for (n, ip) in [("4", "ip"), ("6", "ip6")] {
        let _ = writeln!(r, "\tset held{n} {{ typeof {ip} daddr . meta l4proto . th dport . meta skuid; flags dynamic,timeout; timeout 15m; size 512; counter; }}");
    }
    // Not what is shouted at everybody (mDNS, SSDP): nobody would want an exception for it.
    r += "\tchain note {\n\t\tip daddr { 224.0.0.0/4, 255.255.255.255 } return\n\t\tip6 daddr ff00::/8 return\n";
    for (n, ip) in [("4", "ip"), ("6", "ip6")] {
        let _ = writeln!(r, "\t\tmeta l4proto {{ tcp, udp }} update @held{n} {{ {ip} daddr . meta l4proto . th dport . meta skuid counter }}");
    }
    r += "\t}\n\tchain out {\n\t\ttype filter hook output priority filter; policy accept;\n";

    if !plan.ks_armed() && plan.lan_open() && !plan.dns_closed() {
        r += "\t}\n";
        if plan.st.mode(Layer::Lan) != Mode::Rot {
            r += &forward(plan);
        }
        r += "}\n";
        return r;
    }
    // Loopback, tunnels, VM bridges pass; everything else is an uplink.
    r += &plan.free();
    // Getting an address must always work.
    r += "\t\tudp sport 68 udp dport 67 accept\n";
    // DHCPv6: only from the client port, to the servers' multicast group
    // (ff02::1:2) or a server's link-local address; not to port 547 anywhere.
    r += "\t\tip6 daddr { ff02::1:2, fe80::/10 } udp sport 546 udp dport 547 accept\n";
    r += "\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld2-listener-report } accept\n";
    for g in &plan.pass.logins {
        r += &program(g, "login");
    }

    // DNS layer.
    if plan.dns_closed() {
        r += "\t\tip daddr @dns4 meta l4proto { tcp, udp } th dport { 53, 443, 8443 } accept comment \"skin: encrypted dns\"\n";
        r += "\t\tip6 daddr @dns6 meta l4proto { tcp, udp } th dport { 53, 443, 8443 } accept comment \"skin: encrypted dns\"\n";
        plan.pass.addresses.iter().filter(|(_, port)| is_dns(*port)).for_each(|a| r += &address(a));
        r += "\t\tmeta l4proto { tcp, udp } th dport { 53, 853 } jump plain\n";
    }

    // LAN layer.
    let first = plan.st.mode(Layer::Lan) != Mode::Seal;
    let services: String = plan.pass.services.iter().map(service).collect();
    if first {
        r += &services;
    }
    if plan.lan_open() {
        r += "\t\tip daddr @lan4 accept\n\t\tip6 daddr @lan6 accept\n";
    } else {
        if let Some(gw) = &plan.net.gw4 {
            r += &format!("\t\tip daddr {gw} accept\n");
        }
        if let Some(gw) = &plan.net.gw6 {
            r += &format!("\t\tip6 daddr {gw} accept\n");
        }
        plan.pass.addresses.iter().filter(|(ip, port)| crate::except::local(ip) && !is_dns(*port)).for_each(|a| r += &address(a));
        r += "\t\tip daddr @lan4 jump isolated\n\t\tip6 daddr @lan6 jump isolated\n";
    }

    // KILLSWITCH layer.
    if plan.ks_armed() {
        r += "\t\tip daddr @warp4 accept\n\t\tip6 daddr @warp6 accept\n";
        r += "\t\tip daddr @warpcheck4 tcp dport 80 accept comment \"skin: warp checks\"\n";
        let (v6, v4): (Vec<&String>, Vec<&String>) = plan.pass.endpoints.iter().filter(|a| a.parse::<std::net::IpAddr>().is_ok()).partition(|a| a.contains(':'));
        for (ip, list) in [("ip", v4), ("ip6", v6)] {
            if !list.is_empty() {
                r += &format!("\t\t{ip} daddr {{ {} }} counter accept comment \"skin: vpn endpoints\"\n", join(&list));
            }
        }
        plan.pass.addresses.iter().filter(|(ip, port)| !crate::except::local(ip) && !is_dns(*port)).for_each(|a| r += &address(a));
        plan.pass.groups.iter().for_each(|g| r += &program(g, "exception"));
        if !first {
            r += &services;
        }
        // What was held, and by whom: kernel log, at most 10 lines a minute.
        // sudo journalctl -k -g skin-ks   (DST=, DPT=, UID=)
        r += "\t\tlimit rate 10/minute log prefix \"skin-ks: \" flags skuid\n";
        r += &refuse("outside the tunnel");
    }
    r += "\t}\n";
    r += &format!("\tchain plain {{\n{}\t}}\n\tchain isolated {{\n{}\t}}\n", refuse("plain DNS"), refuse("LAN isolated"));
    r += &forward(plan);
    r += "}\n";
    r
}

/// Routed traffic (VMs): the same LAN + KILLSWITCH layers, without the
/// host's own exceptions (DHCP, gateway, WARP, DNS): a VM has no business
/// talking to any of them through the uplink directly. With WARP up the
/// VM's traffic leaves through the tunnel (not an uplink) and passes.
fn forward(plan: &Plan) -> String {
    let mut r = String::from("\tchain routed {\n\t\ttype filter hook forward priority filter; policy accept;\n");
    // New connections are only routed when a VM starts them: THORNS is not
    // a router for the LAN, a tunnel or anything plugged in later.
    r += "\t\tiifname != \"virbr*\" ct state new counter drop comment \"skin: not a router\"\n";
    r += &plan.free();
    if plan.dns_closed() {
        r += "\t\tmeta l4proto { tcp, udp } th dport { 53, 853 } counter reject with icmpx admin-prohibited comment \"skin: plain DNS\"\n";
    }
    if plan.lan_open() {
        r += "\t\tip daddr @lan4 accept\n\t\tip6 daddr @lan6 accept\n";
    } else {
        r += "\t\tip daddr @lan4 jump isolated\n";
        r += "\t\tip6 daddr @lan6 jump isolated\n";
    }
    if plan.ks_armed() {
        r += "\t\tlimit rate 10/minute log prefix \"skin-ks-fwd: \"\n";
        r += "\t\tcounter reject with icmpx admin-prohibited comment \"skin: outside the tunnel\"\n";
    }
    r += "\t}\n";
    r
}

fn join(items: &[&String]) -> String {
    items.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
}

/// Loads the ruleset (one atomic transaction).
pub fn apply(script: &str) -> Result<(), String> {
    sys::run_input("nft", &["-f", "-"], Some(script), 10).map(|_| ())
}

/// Everything the kernel knows about our table, in numbers and not in names.
pub fn list() -> Result<String, String> {
    sys::run("nft", &["-n", "list", "table", "inet", "skin"], 5)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "tunnel=CloudflareWARP\nwarp=162.159.192.0/24\nwarp=2606:4700:d0::/48\nwarpcheck=104.24.0.1\ndns=9.9.9.9\ndns=2606:4700:4700::1112\n";

    fn state(modes: &[(Layer, Mode)]) -> State {
        let mut st = State::default();
        modes.iter().for_each(|(l, m)| st.modes[l.index()] = *m);
        st
    }

    fn rules(modes: &[(Layer, Mode)], known: bool, pass: &Pass) -> String {
        let net = Net { iface: Some("wlo1".into()), wifi: true, uplinks: vec!["wlo1".into()], gw4: Some("192.168.1.1".into()), gw6: Some("fe80::1".into()), known, ..Net::default() };
        ruleset(&Plan { st: &state(modes), net: &net, conf: &crate::conf::parse(CONF), pass })
    }

    fn part<'a>(r: &'a str, chain: &str) -> &'a str {
        let at = r.find(&format!("\tchain {chain} {{")).unwrap_or_else(|| panic!("no chain {chain}"));
        &r[at..at + r[at..].find("\n\t}").unwrap()]
    }

    const ROT: [(Layer, Mode); 3] = [(Layer::Ks, Mode::Rot), (Layer::Lan, Mode::Rot), (Layer::Dns, Mode::Rot)];

    #[test]
    fn sealed_on_unknown_network_isolates_and_arms() {
        let r = rules(&[], false, &Pass::default());
        let out = part(&r, "out");
        assert!(out.contains("oifname \"lo\" accept") && out.contains("oifname { \"CloudflareWARP\" } accept"));
        assert!(!r.contains("oifkind"), "another tunnel is no tunnel of ours");
        assert!(out.contains("ip daddr 192.168.1.1 accept") && out.contains("jump isolated") && out.contains("skin: outside the tunnel"));
        assert!(out.contains("ip daddr @warpcheck4 tcp dport 80 accept"));
        assert!(r.contains("\tset warp4 { type ipv4_addr; flags interval; elements = { 162.159.192.0/24 } }\n"), "SPINE reads this line");
    }

    #[test]
    fn plain_dns_is_refused_before_the_gateway_is_opened() {
        for modes in [&[][..], &[(Layer::Ks, Mode::Rot)], &[(Layer::Ks, Mode::Rot), (Layer::Lan, Mode::Rot)], &[(Layer::Dns, Mode::Sever)]] {
            for known in [false, true] {
                let r = rules(modes, known, &Pass::default());
                let out = part(&r, "out");
                let at = |t: &str| out.find(t);
                let dns = at("th dport { 53, 853 } jump plain").expect("a rule for plain DNS");
                assert!(at("ip daddr 192.168.1.1 accept").is_none_or(|g| dns < g) && at("@lan4 accept").is_none_or(|g| dns < g));
                assert!(at("@dns4").unwrap() < dns);
            }
        }
        assert!(!rules(&[(Layer::Dns, Mode::Rot)], false, &Pass::default()).contains("jump plain"));
    }

    #[test]
    fn dhcpv6_passes_only_on_the_link() {
        let r = rules(&[], false, &Pass::default());
        assert!(r.contains("ip6 daddr { ff02::1:2, fe80::/10 } udp sport 546 udp dport 547 accept"));
        // port 547 alone (any address, any source port) no longer passes
        assert!(!r.contains("\t\tudp dport 547 accept"));
        assert_eq!(r.matches("dport 547").count(), 1);
    }

    #[test]
    fn a_known_network_keeps_lan_open_in_seal_and_in_sever() {
        for m in [Mode::Seal, Mode::Sever] {
            let r = rules(&[(Layer::Lan, m)], true, &Pass::default());
            assert!(part(&r, "out").contains("ip daddr @lan4 accept") && !part(&r, "out").contains("jump isolated"));
            assert!(r.contains("skin: outside the tunnel"));
        }
    }

    #[test]
    fn rotten_is_an_empty_chain() {
        let r = rules(&ROT, false, &Pass::default());
        assert!(!part(&r, "out").contains("reject") && !part(&r, "out").contains("oifname"));
        assert!(!r.contains("chain routed"));
    }

    #[test]
    fn exceptions_open_what_they_name_and_nothing_else() {
        let ip = |t: &str| Cidr::parse(t).unwrap();
        let pass = Pass {
            interfaces: vec!["proton0".into()],
            endpoints: vec!["185.159.157.10".into(), "2a07:b944::2:2".into(), "1.2.3.4 } accept".into()],
            addresses: vec![(ip("192.168.1.40"), None), (ip("203.0.113.7"), Some(("udp", 51820))), (ip("192.168.1.2"), Some(("udp", 53)))],
            groups: vec![("system.slice/x.service".into(), 77), ("a\" accept; oifname \"b".into(), 79)],
            services: vec![("system.slice/vpn.service".into(), 80)],
            logins: vec![("user.slice/user-1000.slice/skin-run-1.service".into(), 78)],
        };
        let r = rules(&[], false, &pass);
        let out = part(&r, "out");
        let at = |t: &str| out.find(t).unwrap_or_else(|| panic!("{t}\n{out}"));
        assert!(out.contains("oifname { \"CloudflareWARP\", \"proton0\" } accept"));
        assert!(out.contains("ip daddr { 185.159.157.10 } counter accept") && out.contains("ip6 daddr { 2a07:b944::2:2 } counter accept") && !r.contains("1.2.3.4") && !r.contains("oifname \"b"));
        assert!(at("ip daddr 192.168.1.40 accept") < at("@lan4 jump isolated") && at("@lan4 jump isolated") < at("ip daddr 203.0.113.7 udp dport 51820 accept"));
        assert!(at("ip daddr 192.168.1.2 udp dport 53 accept") < at("jump plain"));
        assert!(at("socket cgroupv2 level 2 \"system.slice/x.service\" counter accept comment \"skin: exception 77\"") > at("@lan4 jump isolated"));
        assert!(at("level 3 \"user.slice/user-1000.slice/skin-run-1.service\" counter accept") < at("jump plain"));
        // A service of the list goes to the own network only when LAN has left SEAL, and
        // never to a port of plain DNS.
        let vpn = "\"system.slice/vpn.service\" counter accept";
        assert!(at(vpn) > at("@lan4 jump isolated"));
        let r = rules(&Layer::ALL.map(|l| (l, Mode::Sever)), false, &pass);
        let at = |t: &str| part(&r, "out").find(t).unwrap();
        assert!(at("jump plain") < at(vpn) && at(vpn) < at("@lan4 jump isolated") && r.matches(vpn).count() == 1);
        // A virtual machine gets the tunnels, and none of the rest.
        let f = part(&r, "routed");
        assert!(f.contains("proton0") && !f.contains("203.0.113.7") && !f.contains("cgroupv2"));
    }

    #[test]
    fn sealed_vm_traffic_is_held_too() {
        let r = rules(&[], false, &Pass::default());
        let f = part(&r, "routed");
        assert!(f.contains("hook forward"));
        assert!(f.contains("iifname != \"virbr*\" ct state new counter drop"));
        assert!(f.contains("oifname \"virbr*\" accept"));
        assert!(f.contains("jump isolated"));
        assert!(f.contains("log prefix \"skin-ks-fwd: \""));
        assert!(f.contains("skin: outside the tunnel"));
        // names in the clear neither, not even in a known network
        let f = part(&rules(&[], true, &Pass::default()), "routed").to_string();
        assert!(f.find("th dport { 53, 853 } counter reject").unwrap() < f.find("@lan4 accept").unwrap());
        let f = part(&r, "routed");
        // no host exceptions for VMs
        assert!(!f.contains("@warp4") && !f.contains("@dns4") && !f.contains("sport 68"));
    }

    #[test]
    fn rotten_ks_keeps_vm_lan_isolation_only() {
        let r = rules(&[(Layer::Ks, Mode::Rot)], false, &Pass::default());
        let f = part(&r, "routed");
        assert!(f.contains("jump isolated") && f.contains("oifkind { \"tun\", \"wireguard\" } accept"));
        assert!(!f.contains("skin: outside the tunnel"));
    }

    #[test]
    fn nothing_known_still_fails_closed() {
        // No uplink found (a USB modem, a PPP link), and no settings at all.
        let r = ruleset(&Plan { st: &State::default(), net: &Net::default(), conf: &Conf::default(), pass: &Pass::default() });
        assert!(part(&r, "out").contains("skin: outside the tunnel") && r.contains("chain routed"));
        assert!(r.contains("set warp4 { type ipv4_addr; flags interval; }") && !r.contains("oifname { "));
    }

    #[test]
    fn known_network_with_disarmed_ks_keeps_not_a_router() {
        let r = rules(&[(Layer::Ks, Mode::Rot)], true, &Pass::default());
        let f = part(&r, "routed");
        assert!(f.contains("skin: not a router"));
        assert!(!f.contains("skin: outside the tunnel") && !f.contains("jump isolated"));
    }
}
