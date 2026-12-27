//! DNS, KILLSWITCH and LAN live in one nftables table, "inet skin", rebuilt as a
//! whole every time (atomic: one nft transaction). Incoming traffic is not
//! touched here: the NixOS firewall already closes it, in every mode. No other
//! table is ever touched either.
//!
//! SEAL is FAIL-CLOSED: only loopback, THE tunnel (skin.conf) and libvirt's
//! bridges (`virbr*`) are let through untouched; EVERY other interface is
//! filtered as an uplink. Until 0.1.0 it was the other way round
//! (only the uplinks SKIN had found were filtered), which left out what it
//! did not recognise -- a USB modem (wwan), a PPP link, a macvlan -- and a
//! freshly plugged USB Ethernet / phone tethering until the next look.
//! Now a new interface is held from its first packet; the uplink list is only
//! used for DNS and the status line. Another tunnel does not count in SEAL.
//!
//! SEVER is the other way round: everybody may go out, whatever it is, and only
//! the GUARDED programs (guard.rs) are held outside a tunnel. For them it is
//! as in SEAL, but every tunnel counts, by its kind and not by its name.
//! systemd-resolved, which asks for the names of the whole computer, still
//! asks nobody in plain; a tool with a DNS of its own is left alone.
//!
//! PLAIN DNS (ports 53 and 853) leaves in SEAL only through a tunnel or to the encrypted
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
use crate::guard::{self, Group};
use crate::model::{Layer, Mode};
use crate::net::Net;
use crate::state::State;
use crate::sys;
use std::fmt::Write;

pub const TABLE: &str = "inet skin";

/// Private, link-local, CGNAT, multicast and broadcast: "the local network".
const LAN: [&str; 10] = ["10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255", "fc00::/7", "fe80::/10", "ff00::/8"];

/// Interfaces that are tunnels, as the kernel names their kind: programs with a tunnel of
/// their own (`tun`: OpenVPN, Proton, Tailscale, sing-box and most others), WireGuard, and
/// OpenVPN and AmneziaWG in the kernel. Not PPP, a bridge or a VLAN: those may be the network
/// itself.
pub const KINDS: [&str; 5] = ["tun", "wireguard", "amneziawg", "ovpn", "ovpn-dco"];

/// Whom the rules treat differently (layers.rs).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pass {
    /// The slices of the guarded programs.
    pub guards: Vec<Group>,
    /// The browser of a login page: everything, DNS of the network and the own network too.
    pub logins: Vec<Group>,
    /// The user that systemd-resolved runs as.
    pub resolved: Option<u32>,
}

pub struct Plan<'a> {
    pub st: &'a State,
    pub net: &'a Net,
    pub conf: &'a Conf,
    pub pass: &'a Pass,
}

impl Plan<'_> {
    /// LAN open for everybody who is not guarded: SEVER and ROT, and in a known network.
    fn lan_open(&self) -> bool {
        self.st.mode(Layer::Lan) != Mode::Seal || self.net.known
    }
    /// Nobody leaves outside the tunnel.
    fn sealed(&self) -> bool {
        self.st.mode(Layer::Ks) == Mode::Seal
    }
    fn guards(&self) -> bool {
        guard::counts(self.st)
    }

    /// Interfaces that are never an uplink: loopback, libvirt's NAT bridges (their traffic
    /// to the outside is checked in "routed") and tunnels: in SEAL only WARP.
    fn free(&self) -> String {
        let mut r = String::from("\t\toifname \"lo\" accept\n\t\toifname \"virbr*\" accept\n");
        if !self.sealed() {
            let _ = writeln!(r, "\t\tmeta oifkind {{ {} }} accept comment \"skin: tunnel\"", KINDS.map(|k| format!("\"{k}\"")).join(", "));
        } else if !self.conf.tunnel.is_empty() {
            let _ = writeln!(r, "\t\toifname {{ \"{}\" }} accept comment \"skin: tunnel\"", self.conf.tunnel);
        }
        r
    }

    /// The router of the own network, and in a known one everybody there.
    fn neighbours(&self, open: bool) -> String {
        if open {
            return "\t\tip daddr @lan4 accept\n\t\tip6 daddr @lan6 accept\n".into();
        }
        let mut r = String::new();
        for (ip, gw) in [("ip", &self.net.gw4), ("ip6", &self.net.gw6)] {
            if let Some(gw) = gw {
                let _ = writeln!(r, "\t\t{ip} daddr {gw} accept");
            }
        }
        r + "\t\tip daddr @lan4 jump isolated\n\t\tip6 daddr @lan6 jump isolated\n"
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

/// One group. Its number stands in the comment: a service or a slice that starts again has a
/// new group of the same name, and the rules have to be loaded again for it.
fn program((path, inode): &Group, verdict: &str, why: &str) -> String {
    if !guard::is_path(path) {
        return String::new();
    }
    format!("\t\tsocket cgroupv2 level {} \"{path}\" counter {verdict} comment \"{why} {inode}\"\n", path.split('/').count())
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
    // Not what is shouted at everybody (mDNS, SSDP): nobody would look for it.
    r += "\tchain note {\n\t\tip daddr { 224.0.0.0/4, 255.255.255.255 } return\n\t\tip6 daddr ff00::/8 return\n";
    for (n, ip) in [("4", "ip"), ("6", "ip6")] {
        let _ = writeln!(r, "\t\tmeta l4proto {{ tcp, udp }} update @held{n} {{ {ip} daddr . meta l4proto . th dport . meta skuid counter }}");
    }
    r += "\t}\n";
    let (ks, lan, names) = (plan.st.mode(Layer::Ks), plan.st.mode(Layer::Lan), plan.st.mode(Layer::Dns));
    if [ks, lan, names] == [Mode::Rot; 3] {
        r += "\tchain out {\n\t\ttype filter hook output priority filter; policy accept;\n\t}\n}\n";
        return r;
    }
    r += &format!("\tchain plain {{\n{}\t}}\n\tchain isolated {{\n{}\t}}\n", refuse("plain DNS"), refuse("LAN isolated"));
    // What was held, and by whom: kernel log, at most 10 lines a minute.
    // sudo journalctl -k -g skin-ks   (DST=, DPT=, UID=)
    let outside = format!("\t\tlimit rate 10/minute log prefix \"skin-ks: \" flags skuid\n{}", refuse("outside the tunnel"));
    if plan.guards() {
        // The rules of SEAL, without the ways that are there for WARP and dnscrypt-proxy.
        r += &format!("\tchain guarded {{\n\t\tmeta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} jump plain\n{}{outside}\t}}\n", plan.neighbours(plan.net.known));
    }
    r += "\tchain out {\n\t\ttype filter hook output priority filter; policy accept;\n";
    // Loopback, tunnels, VM bridges pass; everything else is an uplink.
    r += &plan.free();
    // Getting an address must always work.
    r += "\t\tudp sport 68 udp dport 67 accept\n";
    // DHCPv6: only from the client port, to the servers' multicast group
    // (ff02::1:2) or a server's link-local address; not to port 547 anywhere.
    r += "\t\tip6 daddr { ff02::1:2, fe80::/10 } udp sport 546 udp dport 547 accept\n";
    r += "\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld2-listener-report } accept\n";
    for g in &plan.pass.logins {
        r += &program(g, "accept", "skin: login");
    }
    if plan.guards() {
        plan.pass.guards.iter().for_each(|g| r += &program(g, "jump guarded", "skin: guarded"));
    }

    // DNS layer.
    if names != Mode::Rot {
        r += "\t\tip daddr @dns4 meta l4proto { tcp, udp } th dport { 53, 443, 8443 } accept comment \"skin: encrypted dns\"\n";
        r += "\t\tip6 daddr @dns6 meta l4proto { tcp, udp } th dport { 53, 443, 8443 } accept comment \"skin: encrypted dns\"\n";
        // In SEVER only who asks for the names of the whole computer. Nobody known: everybody.
        let who = plan.pass.resolved.filter(|_| names == Mode::Sever).map(|uid| format!("meta skuid {uid} ")).unwrap_or_default();
        r += &format!("\t\t{who}meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} jump plain\n");
    }

    // LAN layer.
    r += &plan.neighbours(plan.lan_open());

    // KILLSWITCH layer.
    if plan.sealed() {
        r += "\t\tip daddr @warp4 accept\n\t\tip6 daddr @warp6 accept\n";
        r += "\t\tip daddr @warpcheck4 tcp dport 80 accept comment \"skin: warp checks\"\n";
        r += &outside;
    }
    r += "\t}\n";
    r += &forward(plan);
    r += "}\n";
    r
}

/// Routed traffic (VMs): the same LAN + KILLSWITCH layers, without the
/// host's own exceptions (DHCP, gateway, WARP, DNS): a VM has no business
/// talking to any of them through the uplink directly. With WARP up the
/// VM's traffic leaves through the tunnel (not an uplink) and passes. In SEVER
/// a VM is as free as every program that is not guarded.
fn forward(plan: &Plan) -> String {
    let mut r = String::from("\tchain routed {\n\t\ttype filter hook forward priority filter; policy accept;\n");
    // New connections are only routed when a VM starts them: THORNS is not
    // a router for the LAN, a tunnel or anything plugged in later.
    r += "\t\tiifname != \"virbr*\" ct state new counter drop comment \"skin: not a router\"\n";
    r += &plan.free();
    if plan.st.mode(Layer::Dns) == Mode::Seal {
        r += "\t\tmeta l4proto { tcp, udp } th dport { 53, 853 } counter reject with icmpx admin-prohibited comment \"skin: plain DNS\"\n";
    }
    if plan.lan_open() {
        r += "\t\tip daddr @lan4 accept\n\t\tip6 daddr @lan6 accept\n";
    } else {
        r += "\t\tip daddr @lan4 jump isolated\n";
        r += "\t\tip6 daddr @lan6 jump isolated\n";
    }
    if plan.sealed() {
        r += "\t\tlimit rate 10/minute log prefix \"skin-ks-fwd: \"\n";
        r += "\t\tcounter reject with icmpx admin-prohibited comment \"skin: outside the tunnel\"\n";
    }
    r += "\t}\n";
    r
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

    fn slice(inode: u64) -> Pass {
        Pass { guards: vec![("user.slice/user-1000.slice/user@1000.service/app.slice/app-guard.slice".into(), inode)], resolved: Some(153), ..Pass::default() }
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
        for modes in [&[][..], &[(Layer::Ks, Mode::Rot)], &[(Layer::Ks, Mode::Rot), (Layer::Lan, Mode::Rot)], &[(Layer::Ks, Mode::Sever), (Layer::Lan, Mode::Sever)]] {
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
    fn a_known_network_keeps_lan_open() {
        let r = rules(&[], true, &Pass::default());
        assert!(part(&r, "out").contains("ip daddr @lan4 accept") && !part(&r, "out").contains("jump isolated"));
        assert!(r.contains("skin: outside the tunnel"));
    }

    #[test]
    fn sever_holds_the_guarded_and_nobody_else() {
        let r = rules(&Layer::ALL.map(|l| (l, Mode::Sever)), false, &slice(771));
        let (out, g) = (part(&r, "out"), part(&r, "guarded"));
        let at = |t: &str| out.find(t).unwrap_or_else(|| panic!("{t}\n{out}"));
        let guard = at("socket cgroupv2 level 5 \"user.slice/user-1000.slice/user@1000.service/app.slice/app-guard.slice\" counter jump guarded comment \"skin: guarded 771\"");
        assert!(at("meta oifkind { \"tun\", \"wireguard\", \"amneziawg\", \"ovpn\", \"ovpn-dco\" } accept") < guard);
        assert!(guard < at("@dns4") && guard < at("@lan4 accept"), "nothing that is open for the others comes first");
        assert!(!out.contains("jump isolated") && !out.contains("outside the tunnel") && !out.contains("reject"), "the others are free");
        assert!(out.contains("meta skuid 153 meta l4proto { tcp, udp } th dport { 53, 853 } jump plain"), "the names of the computer stay encrypted");
        let order = ["dport { 53, 853 } jump plain", "ip daddr 192.168.1.1 accept", "@lan4 jump isolated", "skin: outside the tunnel"].map(|t| g.find(t).unwrap_or_else(|| panic!("{t}\n{g}")));
        assert!(order.is_sorted() && !g.contains("@dns4") && !g.contains("@warp4"), "{g}");
        // Nobody knows who resolved is: closed for everybody.
        let r = rules(&[(Layer::Dns, Mode::Sever)], false, &Pass { resolved: None, ..slice(1) });
        assert!(part(&r, "out").contains("\t\tmeta l4proto { tcp, udp } th dport { 53, 853 } jump plain"));
        // A virtual machine is free too, but still no way through this computer.
        let f = part(&rules(&Layer::ALL.map(|l| (l, Mode::Sever)), false, &slice(1)), "routed").to_string();
        assert!(f.contains("not a router") && !f.contains("reject") && !f.contains("isolated"));
    }

    #[test]
    fn one_layer_in_sever_opens_only_that() {
        let r = rules(&[(Layer::Lan, Mode::Sever)], false, &slice(5));
        let out = part(&r, "out");
        assert!(out.contains("@lan4 accept") && out.contains("skin: outside the tunnel") && out.contains("oifname { \"CloudflareWARP\" }") && !out.contains("oifkind"));
        assert!(out.find("jump guarded").unwrap() < out.find("@lan4 accept").unwrap());
        for modes in [&[][..], &[(Layer::Ks, Mode::Rot), (Layer::Lan, Mode::Sever)]] {
            assert!(!rules(modes, false, &slice(5)).contains("guarded"), "in SEAL nobody is free, and with the kill switch off everybody");
        }
    }

    #[test]
    fn rotten_is_an_empty_chain() {
        let r = rules(&ROT, false, &Pass::default());
        assert!(!part(&r, "out").contains("reject") && !part(&r, "out").contains("oifname"));
        assert!(!r.contains("chain routed"));
    }

    #[test]
    fn a_login_page_comes_before_everything_and_a_strange_name_writes_nothing() {
        let pass = Pass { logins: vec![("user.slice/user-1000.slice/skin-run-1.service".into(), 78), ("a\" accept; oifname \"b".into(), 79)], ..slice(1) };
        let r = rules(&Layer::ALL.map(|l| (l, Mode::Sever)), false, &pass);
        let out = part(&r, "out");
        assert!(out.find("level 3 \"user.slice/user-1000.slice/skin-run-1.service\" counter accept comment \"skin: login 78\"").unwrap() < out.find("jump guarded").unwrap());
        assert!(!r.contains("oifname \"b"));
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
        assert!(f.contains("jump isolated") && f.contains("oifkind { \"tun\", \"wireguard\""));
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
