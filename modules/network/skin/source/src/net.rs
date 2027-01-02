//! What the network looks like right now: uplink, SSID, gateway, WARP,
//! MAC address. Everything is read with a time limit.

use crate::route;
use crate::state;
use crate::sys::{self, p};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Net {
    /// Connected uplink (default route first, else Ethernet before Wi-Fi): "enp4s0".
    pub iface: Option<String>,
    pub wifi: bool,
    /// NetworkManager connection of the uplink.
    pub uuid: Option<String>,
    pub ssid: Option<String>,
    /// Every physical uplink, connected or not (firewall scope).
    pub uplinks: Vec<String>,
    pub gw4: Option<String>,
    pub gw6: Option<String>,
    pub known: bool,
    /// An interface without hardware that has taken the default route from the card and is no
    /// tunnel: with one a VPN swallows everything while it connects.
    pub taker: Option<String>,
    /// Interfaces besides WARP and the cards that want to carry the internet, and the one that
    /// does, whichever it is.
    pub claims: Vec<String>,
    pub way: Option<String>,
    /// The routing tables of WARP.
    pub tables4: Vec<String>,
    pub tables6: Vec<String>,
}

/// nmcli -t escapes ':' and '\' inside values.
pub fn split_terse(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut esc = false;
    for c in line.chars() {
        if esc {
            out.last_mut().unwrap().push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == ':' {
            out.push(String::new());
        } else {
            out.last_mut().unwrap().push(c);
        }
    }
    out
}

/// Picks the active physical uplink from connected candidates `(dev, wifi, uuid)`:
/// first the one carrying a kernel default route, otherwise Ethernet before Wi-Fi.
fn pick_uplink(connected: &[(String, bool, String)], route_devs: &[String]) -> Option<(String, bool, String)> {
    for rdev in route_devs {
        if let Some(hit) = connected.iter().find(|(dev, _, _)| dev == rdev) {
            return Some(hit.clone());
        }
    }
    connected
        .iter()
        .find(|(_, wifi, _)| !*wifi)
        .or_else(|| connected.first())
        .cloned()
}

/// A dummy, by what the kernel shows of it. Not a tunnel (its routes tell what it does), and
/// not a PPP link, a VLAN or a bridge: those are ways to the network.
fn is_dummy(name: &str) -> bool {
    let at = |f: &str| p(&format!("/sys/class/net/{name}/{f}"));
    let kind = sys::read(&at("uevent")).unwrap_or_default().lines().find_map(|l| l.strip_prefix("DEVTYPE=").map(str::to_string));
    let other = ["device", "bridge", "bonding", "tun_flags"].iter().any(|f| at(f).exists());
    !other && kind.is_none() && sys::read(&at("type")).as_deref() == Some("1")
}

/// Physical uplinks straight from sysfs (a "device" link and type 1 =
/// Ethernet-like: Wi-Fi and Ethernet cards, not lo / tunnels / bridges).
/// Known before NetworkManager starts: the kill switch covers them from the
/// first packet. Nothing else is filled in.
pub fn uplinks() -> Net {
    let mut n = Net::default();
    for e in std::fs::read_dir(p("/sys/class/net")).into_iter().flatten().flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        let is_ether = sys::read(&path.join("type")).as_deref() == Some("1");
        if path.join("device").exists() && is_ether && !n.uplinks.contains(&name) {
            n.uplinks.push(name);
        }
    }
    n.uplinks.sort();
    n
}

pub fn scan() -> Net {
    let mut n = uplinks();
    let devices = sys::run("nmcli", &["-t", "-f", "DEVICE,TYPE,STATE,CON-UUID", "device"], 5).unwrap_or_default();
    let mut connected: Vec<(String, bool, String)> = Vec::new();
    for line in devices.lines() {
        let f = split_terse(line);
        if f.len() < 4 {
            continue;
        }
        let (dev, kind, st, uuid) = (&f[0], &f[1], &f[2], &f[3]);
        if kind != "wifi" && kind != "ethernet" {
            continue;
        }
        if !n.uplinks.contains(dev) {
            n.uplinks.push(dev.clone());
        }
        if st.starts_with("connected") {
            connected.push((dev.clone(), kind == "wifi", uuid.clone()));
        }
    }
    let (r4, r6) = (route::all("-4"), route::all("-6"));
    let tunnel = crate::conf::load().tunnel;
    let mut route_devs = route::defaults(&r4);
    n.taker = route_devs.first().filter(|d| !n.uplinks.contains(d) && **d != tunnel && is_dummy(d)).cloned();
    n.claims = route::claims(&[&r4[..], &r6[..]].concat(), &tunnel, &n.uplinks);
    n.claims.retain(|c| !is_dummy(c));
    n.way = route::way();
    (n.tables4, n.tables6) = (route::tables(&r4, &tunnel), route::tables(&r6, &tunnel));
    route_devs.extend(route::defaults(&r6));
    if let Some((dev, wifi, uuid)) = pick_uplink(&connected, &route_devs) {
        n.iface = Some(dev);
        n.wifi = wifi;
        n.uuid = Some(uuid);
    }
    if let Some(i) = n.iface.clone() {
        if n.wifi {
            let aps = sys::run("nmcli", &["-t", "-f", "ACTIVE,SSID", "device", "wifi", "list", "ifname", &i, "--rescan", "no"], 5)
                .unwrap_or_default();
            n.ssid = aps.lines().map(split_terse).find(|f| f.len() >= 2 && f[0] == "yes").map(|f| f[1..].join(":")).filter(|s| !s.is_empty());
        }
        let via = |r: &[route::Route]| r.iter().find(|r| r.is_default() && r.dev == i).and_then(|r| r.via.clone());
        (n.gw4, n.gw6) = (via(&r4), via(&r6));
    }
    let known = state::known_networks();
    n.known = n.ssid.as_ref().is_some_and(|s| known.contains(s));
    n
}

/// A tunnel, and no way to the network like a bridge or a PPP link: the kinds that the
/// firewall lets pass in SEVER, as sysfs shows them.
pub fn is_tunnel(name: &str) -> bool {
    let at = |f: &str| p(&format!("/sys/class/net/{name}/{f}"));
    let kind = sys::read(&at("uevent")).unwrap_or_default().lines().find_map(|l| l.strip_prefix("DEVTYPE=").map(str::to_string));
    at("tun_flags").exists() || kind.is_some_and(|k| crate::firewall::KINDS.contains(&k.as_str()))
}

/// The tunnel that carries the internet now.
pub fn tunnel(net: &Net) -> Option<String> {
    net.way.clone().filter(|w| is_tunnel(w))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Warp {
    Connected,
    Connecting,
    Disconnected,
    Missing,
}

impl Warp {
    pub fn word(self) -> &'static str {
        match self {
            Warp::Connected => "CONNECTED",
            Warp::Connecting => "CONNECTING",
            Warp::Disconnected => "DISCONNECTED",
            Warp::Missing => "NO ANSWER",
        }
    }

    pub fn parse(s: &str) -> Option<Warp> {
        [Warp::Connected, Warp::Connecting, Warp::Disconnected, Warp::Missing].into_iter().find(|w| w.word() == s)
    }
}

pub fn warp() -> Warp {
    warp_said().0
}

/// WARP's state and what warp-cli actually said: its status line, or the
/// error ("no answer in 5s"). The watcher keeps the second part so a wrong
/// "TUNNEL LOST" can be traced (SKIN TUN, "WARP SAYS").
pub fn warp_said() -> (Warp, String) {
    match sys::run("warp-cli", &["--accept-tos", "status"], 5) {
        Ok(out) => {
            let line = out.lines().find(|l| l.contains("Status update")).unwrap_or("").trim().to_string();
            let low = line.to_lowercase();
            let w = if low.contains("connected") && !low.contains("disconnected") {
                Warp::Connected
            } else if low.contains("connecting") {
                Warp::Connecting
            } else {
                Warp::Disconnected
            };
            let said = if line.is_empty() { out.lines().next().unwrap_or("no output").trim().to_string() } else { line };
            (w, said)
        }
        Err(e) => (Warp::Missing, e),
    }
}

/// What WARP speaks now: "MASQUE". Its line in the settings of warp-cli.
pub fn warp_protocol() -> String {
    let out = sys::run("warp-cli", &["--accept-tos", "settings"], 5).unwrap_or_default();
    out.lines().find_map(|l| l.split_once("WARP tunnel protocol:")).map(|(_, v)| v.trim().to_string()).unwrap_or_default()
}

pub fn dnscrypt_active() -> bool {
    crate::guard::service_group("dnscrypt-proxy.service").is_some()
}

/// The DNS servers the network itself gives (for a login page).
pub fn dns_servers(iface: &str) -> Vec<String> {
    let out = sys::run("nmcli", &["-g", "IP4.DNS,IP6.DNS", "device", "show", iface], 5).unwrap_or_default();
    ips(&out)
}

/// "192.168.1.1 | 9.9.9.9", "fe80\\:\\:1"
fn ips(text: &str) -> Vec<String> {
    let clean = text.replace('\\', "");
    clean.split(|c: char| c.is_whitespace() || c == '|' || c == ',').filter(|w| w.parse::<std::net::IpAddr>().is_ok()).map(str::to_string).collect()
}

/// Can a name be resolved right now? (bounded: never hangs)
pub fn dns_ok() -> bool {
    sys::run("resolvectl", &["query", "--cache=no", "--legend=no", "nixos.org"], 8).is_ok()
}

/// Ends what dnscrypt-proxy still has open on a way that is gone.
///
/// It keeps its connections to the servers. When a tunnel takes the internet or gives it back,
/// they go on with the old address, nobody answers them any more, and every question waits for
/// its time limit: SEAL waited for WARP, WARP for a name (36 times on 2 Jan 2027, "Tunnel trace
/// failed ... TimedOut"), and after SEVER nothing opened. Cut off, it makes new ones at once; it
/// is not started again, so it keeps the names it knows. What stands on the right way stays.
///
/// `before`: the ways of the last time, for IPv4 and IPv6. Without a change nothing is done.
pub fn renew_dns(before: &mut Ways, conf: &crate::conf::Conf) {
    for (v6, old) in [false, true].into_iter().zip(before) {
        let servers: Vec<String> = conf.dns.iter().filter(|c| c.v6 == v6).map(|c| c.to_string()).collect();
        let now = servers.first().and_then(|ip| route::leaves(ip));
        if let Some(filter) = stale(&servers, old.as_ref(), now.as_ref()) {
            let _ = sys::run("ss", &["-K", "-H", "-n", "-t", "-u", &filter], 3);
        }
        // Without any way the last one counts on: a tunnel that is made anew has such a moment.
        *old = now.or(old.take());
    }
}

/// Address and interface that the questions to the DNS servers leave with.
pub type Ways = [Option<(String, String)>; 2];

/// What ss has to cut when the way changes: everything to the servers that does not have the
/// address of now. A new tunnel with the address of the old one: all of it.
fn stale(servers: &[String], old: Option<&(String, String)>, now: Option<&(String, String)>) -> Option<String> {
    let now = now.filter(|n| old != Some(*n))?;
    let host = |ip: &str| if ip.contains(':') { format!("[{ip}]") } else { ip.to_string() };
    let to = servers.iter().map(|s| format!("dst {}", host(s))).collect::<Vec<_>>().join(" or ");
    Some(match old {
        Some(o) if o.0 == now.0 => format!("( {to} )"),
        _ => format!("( {to} ) and not src {}", host(&now.0)),
    })
}

/// Milliseconds to the first encrypted DNS server and back (a TCP handshake). It hears from
/// us anyway, so nobody new learns that this computer is on.
pub fn ping() -> Option<u32> {
    let first = crate::conf::load().dns.iter().find(|c| !c.v6)?.to_string();
    let at = std::net::SocketAddr::new(first.parse().ok()?, 443);
    let start = std::time::Instant::now();
    std::net::TcpStream::connect_timeout(&at, std::time::Duration::from_millis(1500)).ok()?;
    Some(start.elapsed().as_millis() as u32)
}

/// (current MAC, permanent MAC) of an interface.
pub fn macs(iface: &str) -> (Option<String>, Option<String>) {
    let cur = sys::read(&p(&format!("/sys/class/net/{iface}/address")));
    // "ip -d link" prints "permaddr xx:..." only when the MAC was changed.
    let perm = sys::run("ip", &["-d", "link", "show", "dev", iface], 3).ok().and_then(|out| {
        let mut w = out.split_whitespace();
        while let Some(t) = w.next() {
            if t == "permaddr" {
                return w.next().map(str::to_string);
            }
        }
        None
    });
    let perm = perm.or_else(|| cur.clone());
    (cur, perm)
}

/// Does systemd-resolved also send ordinary queries to this link's own DNS
/// servers (the network's, from DHCP)? `resolvectl default-route wlo1`
/// prints "Link 3 (wlo1): yes". None: link unknown to resolved.
pub fn dns_default_route(iface: &str) -> Option<bool> {
    let out = sys::run("resolvectl", &["default-route", iface], 3).ok()?;
    parse_default_route(&out)
}

fn parse_default_route(out: &str) -> Option<bool> {
    match out.trim().rsplit(':').next()?.trim() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

/// Asks NetworkManager to end its VPNs, and whatever else it has on these interfaces.
pub fn vpns_down(ifaces: &[String]) {
    let active = sys::run("nmcli", &["-t", "-f", "UUID,TYPE,DEVICE", "connection", "show", "--active"], 3).unwrap_or_default();
    for f in active.lines().map(split_terse).filter(|f| f.len() == 3) {
        if f[1] == "vpn" || f[1] == "wireguard" || ifaces.contains(&f[2]) {
            let _ = sys::run("nmcli", &["connection", "down", "uuid", &f[0]], 10);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_default_route() {
        assert_eq!(parse_default_route("Link 3 (wlo1): yes\n"), Some(true));
        assert_eq!(parse_default_route("Link 2 (enp4s0): no"), Some(false));
        assert_eq!(parse_default_route(""), None);
    }

    #[test]
    fn only_connections_on_the_old_way_are_cut() {
        let all = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let way = |src: &str, index: &str| (src.to_string(), index.to_string());
        let (two, card, warp) = (all(&["1.1.1.2", "9.9.9.9"]), way("10.0.0.5", "2"), way("172.16.0.2", "7"));
        let cut = Some("( dst 1.1.1.2 or dst 9.9.9.9 ) and not src 172.16.0.2".to_string());
        assert_eq!(stale(&two, Some(&card), Some(&warp)), cut);
        assert_eq!(stale(&two, None, Some(&warp)), cut, "the first look");
        assert_eq!(stale(&two, Some(&warp), Some(&warp)), None, "nothing has changed");
        assert_eq!(stale(&two, Some(&warp), None), None, "no way at all: nothing to hurry");
        // Proton from one server to the next: the same address in a new interface.
        assert_eq!(stale(&two, Some(&warp), Some(&way("172.16.0.2", "8"))).as_deref(), Some("( dst 1.1.1.2 or dst 9.9.9.9 )"));
        assert_eq!(stale(&all(&["2606:4700:4700::1112"]), None, Some(&way("fd00::2", "7"))).as_deref(), Some("( dst [2606:4700:4700::1112] ) and not src [fd00::2]"));
    }

    #[test]
    fn finds_the_servers_of_the_network() {
        assert_eq!(ips("192.168.1.1 | 9.9.9.9\nfe80\\:\\:1\n--\n"), ["192.168.1.1", "9.9.9.9", "fe80::1"]);
        assert_eq!(Warp::parse(Warp::Missing.word()), Some(Warp::Missing));
        assert_eq!(Warp::parse(""), None);
    }

    #[test]
    fn splits_terse_output() {
        assert_eq!(split_terse("wlo1:wifi:connected:abc"), vec!["wlo1", "wifi", "connected", "abc"]);
        assert_eq!(split_terse("yes:My\\:Cafe"), vec!["yes", "My:Cafe"]);
    }

    #[test]
    fn prefers_default_route_then_ethernet_over_wifi() {
        let both = vec![
            ("wlo1".to_string(), true, "u-wifi".to_string()),
            ("enp4s0".to_string(), false, "u-eth".to_string()),
        ];
        // Kernel default route is Ethernet.
        let routes = route::defaults(&route::parse("default via 192.168.0.1 dev enp4s0 metric 100\ndefault via 192.168.0.1 dev wlo1 metric 600\n"));
        assert_eq!(routes, vec!["enp4s0", "wlo1"]);
        assert_eq!(pick_uplink(&both, &routes).map(|x| x.0).as_deref(), Some("enp4s0"));
        // Tunnel owns default route: fall back to Ethernet over Wi-Fi.
        let tunnel = route::defaults(&route::parse("default dev CloudflareWARP scope link\n"));
        assert_eq!(pick_uplink(&both, &tunnel).map(|x| (x.0, x.1)), Some(("enp4s0".into(), false)));
        // Explicit Wi-Fi default route wins over Ethernet.
        let wifi_first = route::defaults(&route::parse("default via 10.0.0.1 dev wlo1 metric 50\n"));
        assert_eq!(pick_uplink(&both, &wifi_first).map(|x| (x.0, x.1)), Some(("wlo1".into(), true)));
        // Only Wi-Fi connected.
        let wifi_only = vec![("wlo1".to_string(), true, "u-wifi".to_string())];
        assert_eq!(pick_uplink(&wifi_only, &[]).map(|x| (x.0, x.1)), Some(("wlo1".into(), true)));
    }
}
