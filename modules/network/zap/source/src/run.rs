//! zap.service: the firewall gives the first packets of every connection to a site (TCP 443)
//! to nfqws2, and nfqws2 changes them the way the book says.
//!
//! The table is ZAP's own ("ip zap"); no other is touched. It works BEHIND the rules of SKIN:
//! what SKIN refuses never gets here, and what nfqws2 sends itself has to pass SKIN and SPINE
//! PANIC as well ("output" comes before "postrouting"). Tunnels are left alone.
//!
//! IPv4 only: many strategies send a decoy that has to die on the way, and they count its steps
//! in the header of IPv4. In IPv6 the same decoy would reach the site. So while it is on for the
//! sites, a second table ("ip6 zap") refuses the same ports in IPv6: programs then take IPv4.
//! Without that a blocked site with an IPv6 address would stay shut, because browsers try IPv6
//! first and the blocker cuts only after the connection stands.

use crate::book;
use crate::learn;
use crate::skin;
use crate::sys::{self, p};
use crate::warp;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

pub const UNIT: &str = "zap.service";
/// The number of the queue between the firewall and nfqws2. The module of nixpkgs uses 200.
const QUEUE: u32 = 7740;
/// The mark on everything that nfqws2 sends: it is not looked at again.
const MARK: &str = "0x40000000";
/// So many packets of a connection are looked at, in each direction.
const PACKETS: u32 = 16;
/// Where sites and programs speak TLS: 443, and the other ports that Cloudflare has for it
/// (developers.cloudflare.com/fundamentals/reference/network-ports). WARP needs 443 alone.
const PORTS: &str = "443, 2053, 2083, 2087, 2096, 8443";

/// The rule that counts what nfqws2 has sent and what really leaves through the card.
const SENT: &str = "zap: sent";

/// What ZAP is on for.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum For {
    /// The connection of WARP alone.
    Warp,
    /// Sites and programs. `v4`: this network has a way out with IPv4, so IPv6 may be refused.
    Sites { v4: bool },
}

/// While WARP is held open the settings of WARP are borrowed (warp.rs), and only then.
fn what(borrowed: bool, only_ipv6: bool) -> For {
    if borrowed { For::Warp } else { For::Sites { v4: !only_ipv6 } }
}

const TUNNELS: &str = r#"{ "tun", "wireguard", "amneziawg", "ovpn", "ovpn-dco" }"#;

/// "bypass": if nfqws2 is not there, the packets pass unchanged. Nobody loses the internet.
fn ruleset(what: For) -> String {
    let (ports, quic) = match what {
        For::Warp => ("443".to_string(), String::new()),
        // The first packets of QUIC: the name stands in the first one, and what nfqws2 drops is
        // for this rule a first packet every time.
        For::Sites { .. } => (format!("{{ {PORTS} }}"), format!("    meta mark & {MARK} == 0 udp dport 443 ct original packets 1-{PACKETS} queue num {QUEUE} bypass\n")),
    };
    ruleset4(&ports, &quic) + &if what == (For::Sites { v4: true }) { ruleset6() } else { EMPTY6.to_string() }
}

/// Takes the table away, if there is one.
const EMPTY6: &str = "table ip6 zap\ndelete table ip6 zap\n";

/// Takes both away. The first line of each makes the table, so there is always one to delete.
fn empty() -> String {
    format!("table ip zap\ndelete table ip zap\n{EMPTY6}")
}

/// Only real addresses of the internet: the own network has others. "output" and behind SKIN,
/// like everything here. "refused" and not silence, so that nobody waits.
fn ruleset6() -> String {
    format!(
        r#"{EMPTY6}table ip6 zap {{
  chain out {{
    type filter hook output priority 10; policy accept;
    meta oifkind {TUNNELS} accept
    ip6 daddr != 2000::/3 accept
    tcp dport {{ {PORTS} }} reject with tcp reset
    udp dport 443 reject with icmpv6 port-unreachable
  }}
}}
"#
    )
}

/// Is IPv6 the only way out? There nothing may be refused. Without any way out (the network is
/// just coming back) it is no: nearly every network has IPv4. Destination 0 is the way out:
///   "eth0  00000000  0101A8C0  0003 ..."
///   "00000000000000000000000000000000 00 ... eth0", on "lo" for what leads nowhere.
fn only_ipv6(v4: &str, v6: &str) -> bool {
    let four = v4.lines().skip(1).any(|l| l.split_whitespace().nth(1) == Some("00000000"));
    let six = v6.lines().any(|l| l.starts_with("00000000000000000000000000000000 00 ") && !l.ends_with(" lo"));
    six && !four
}

fn ruleset4(ports: &str, quic: &str) -> String {
    let queue = format!("queue num {QUEUE} bypass");
    format!(
        r#"table ip zap
delete table ip zap
table ip zap {{
  set local {{ type ipv4_addr; flags interval; elements = {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} }}
  chain out {{
    type filter hook postrouting priority 101; policy accept;
    meta oifkind {TUNNELS} accept
    ip daddr @local accept
    meta mark & {MARK} != 0 tcp dport 443 counter accept comment "{SENT}"
    meta mark & {MARK} == 0 tcp dport {ports} ct original packets 1-{PACKETS} {queue}
{quic}  }}
  chain in {{
    type filter hook prerouting priority -101; policy accept;
    meta iifkind {TUNNELS} accept
    ip saddr @local accept
    meta mark & {MARK} == 0 tcp sport {ports} ct reply packets 1-{PACKETS} {queue}
  }}
  chain own {{
    type filter hook output priority -401; policy accept;
    meta mark & {MARK} != 0 notrack
  }}
}}
"#
    )
}

/// Where the Lua files of zapret2 are (package.nix).
fn share() -> String {
    std::env::var("ZAP_ZAPRET2").unwrap_or_else(|_| "/run/current-system/sw/share/zapret2".into())
}

/// "stun2", the decoy that opened WARP at a provider (warp.txt): a question of STUN, byte for
/// byte that of Flowseal/zapret-discord-youtube (MIT), stun2.bin. "stun" is another one.
const STUN2: &str = "000100642112a442d38a71c52e94b60f43e91da80006000c724d39586151326b5037566380220010437573746f6d5354554e2f312e303031002400046abc91e3802a000817c49b62d835aef1000800144e9327dab1650cf87942de16ac578339e60b74cd002500008055000431f78c4a80280004962de173";

/// What nfqws2 is told before the first profile.
///
/// "--bind-fix4": what it sends itself leaves through the card that the connection uses. In SEAL
/// only root has a way to the servers of WARP beside the tunnel (rule 733 of SKIN); nfqws2 is
/// not root, and without this its packets go by the next rule, into the tunnel that does not
/// stand yet (27 Dec 2026, in the lab: none of them reached the card, and nothing said why).
fn beginning() -> Vec<String> {
    let mut a = vec![format!("--qnum={QUEUE}"), format!("--fwmark={MARK}"), "--bind-fix4".into()];
    a.extend([format!("--blob=stun:@{}/files/fake/stun.bin", share()), format!("--blob=stun2:0x{STUN2}")]);
    a.extend(["zapret-lib", "zapret-antidpi", "zapret-auto"].map(|f| format!("--lua-init=@{}/lua/{f}.lua", share())));
    a
}

/// Where WARP connects to: the list of SKIN, so that both mean the same.
fn servers() -> Vec<String> {
    let nets = skin::load().servers;
    if nets.is_empty() { vec!["162.159.198.0/24".into()] } else { nets }
}

/// `learn`: the sites that stand in no book too (learn.rs).
fn arguments(book: &[book::Entry], learn: bool) -> Vec<String> {
    let mut a = beginning();
    let own = book::arguments(book, &servers());
    if learn {
        a.push(format!("--lua-init={}", learn::LUA));
    }
    let more = learn && !own.is_empty();
    a.extend(own);
    if more {
        a.push("--new".into());
    }
    if learn {
        a.extend(learn::arguments(book, &PORTS.replace(' ', "")));
    }
    a
}

/// nfqws2 with one strategy for WARP, while ZAP FIND WARP tries it. The firewall has to be
/// loaded (`load`). Gone when it is dropped.
pub struct Trial(Child);

impl Trial {
    pub fn new(s: &book::Strategy) -> Result<Trial, String> {
        let mut a = beginning();
        // Without root, like the service.
        a.push("--uid=65534:65534".into());
        a.extend(book::warp_profile(&servers(), s));
        let child = Command::new("nfqws2").args(a).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).process_group(0).spawn().map_err(|e| format!("nfqws2: {e}"))?;
        let mut t = Trial(child);
        for _ in 0..100 {
            if !matches!(t.0.try_wait(), Ok(None)) {
                return Err(format!("nfqws2 DOES NOT TAKE IT: {}", s.short()));
            }
            if listens(&sys::read(std::path::Path::new("/proc/net/netfilter/nfnetlink_queue")).unwrap_or_default()) {
                return Ok(t);
            }
            sys::sleep_ms(50);
        }
        Err("nfqws2 DOES NOT GET READY".into())
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Is this the command line of an nfqws2 of ZAP? Its words end with a zero each.
fn is_ours(cmdline: &str) -> bool {
    let words: Vec<&str> = cmdline.split('\0').collect();
    words.first().is_some_and(|w| w.ends_with("nfqws2")) && words.contains(&format!("--qnum={QUEUE}").as_str())
}

/// Takes away what a ZAP left behind that was killed in the middle of FIND WARP: an nfqws2 on
/// the queue, and the table. Not while the service runs, then both belong to it.
pub fn tidy() {
    if active().is_some() {
        return;
    }
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
        if std::fs::read_to_string(e.path().join("cmdline")).is_ok_and(|c| is_ours(&c)) {
            // SAFETY: a signal to a process that was just looked at.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    clear();
}

/// Has somebody taken the queue? " 7740  12345     0 2 65531     0     0        0  1"
fn listens(queues: &str) -> bool {
    queues.lines().any(|l| l.split_whitespace().next() == Some(&QUEUE.to_string()))
}

/// Puts the tables into the firewall.
pub fn load(what: For) -> Result<(), String> {
    sys::run_input("nft", &["-f", "-"], Some(&ruleset(what)), 10).map(|_| ()).map_err(|e| format!("nft: {e}"))
}

/// How many packets of nfqws2 have left through the card since the table was loaded. None: no
/// table, or it looks different one day.
pub fn sent() -> Option<u64> {
    read_sent(&sys::run("nft", &["list", "chain", "ip", "zap", "out"], 5).ok()?)
}

/// "... tcp dport 443 counter packets 12 bytes 3400 accept comment "zap: sent""
fn read_sent(chain: &str) -> Option<u64> {
    let line = chain.lines().find(|l| l.contains(SENT))?;
    line.split_once("counter packets ")?.1.split_whitespace().next()?.parse().ok()
}

/// ZAP RUN: becomes nfqws2 (the service starts it, not root).
pub fn run() -> i32 {
    let book = book::load();
    let of = |f: &str| sys::read(&p(f)).unwrap_or_default();
    let what = what(warp::borrowed(), only_ipv6(&of("/proc/net/route"), &of("/proc/net/ipv6_route")));
    let sites = what != For::Warp;
    let learn = sites && learn::can() && learn::clean().inspect_err(|e| eprintln!("ZAP: {e}")).is_ok();
    if book.is_empty() && !learn {
        eprintln!("ZAP: the book is empty");
        return 1;
    }
    if sites && !learn {
        eprintln!("ZAP: nothing is learned, the file cannot be written");
    }
    if let Err(e) = load(what) {
        eprintln!("ZAP: {e}");
        return 1;
    }
    let e = Command::new("nfqws2").args(arguments(&book, learn)).exec();
    eprintln!("ZAP: nfqws2: {e}");
    1
}

/// ZAP CLEAR: after the service, however it ended.
pub fn clear() -> i32 {
    match sys::run_input("nft", &["-f", "-"], Some(&empty()), 10) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("ZAP: nft: {e}");
            1
        }
    }
}

/// Does it run, and since when?
pub fn active() -> Option<u64> {
    let text = sys::run("systemctl", &["show", UNIT, "--timestamp=unix", "-p", "ActiveState", "-p", "ActiveEnterTimestamp"], 5).ok()?;
    since(&text)
}

fn since(text: &str) -> Option<u64> {
    let of = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('='));
    (of("ActiveState") == Some("active")).then(|| of("ActiveEnterTimestamp").and_then(|t| t.strip_prefix('@')?.parse().ok()).unwrap_or(0))
}

/// "start", "stop", "restart".
pub fn service(what: &str) -> Result<(), String> {
    // A service that failed five times has to be allowed to try again.
    let _ = sys::run("systemctl", &["reset-failed", UNIT], 5);
    sys::run("systemctl", &[what, UNIT], 30).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_waits_for_a_program_that_is_not_there() {
        for (what, queues, tables) in [(For::Warp, 2, 5), (For::Sites { v4: false }, 3, 5), (For::Sites { v4: true }, 3, 6)] {
            let r = ruleset(what);
            assert_eq!((r.matches("queue num").count(), r.matches("queue num 7740 bypass").count()), (queues, queues));
            // Replaced as a whole, and only its own tables.
            assert!(r.starts_with("table ip zap\ndelete table ip zap\ntable ip zap {\n"));
            assert_eq!((r.matches("table ").count(), r.matches("table ip zap").count() + r.matches("table ip6 zap").count(), r.matches('{').count()), (tables, tables, r.matches('}').count()));
            // The tunnel is let through before anything is looked at, or counted.
            assert!(r.find("oifkind").unwrap() < r.find("queue").unwrap() && r.find("oifkind").unwrap() < r.find(SENT).unwrap());
        }
    }

    #[test]
    fn for_warp_it_touches_nothing_but_tcp_443() {
        assert_eq!((what(true, false), what(false, false), what(false, true)), (For::Warp, For::Sites { v4: true }, For::Sites { v4: false }));
        assert_eq!(empty(), "table ip zap\ndelete table ip zap\ntable ip6 zap\ndelete table ip6 zap\n");
        let r = ruleset(For::Warp);
        assert!(r.contains("tcp dport 443 ct original packets 1-16 queue") && r.contains("tcp sport 443 ct reply packets 1-16 queue") && !r.contains("8443") && !r.contains("udp") && !r.contains("reject"));
        assert!(!arguments(&[], false).iter().any(|a| a.contains("learned") || a.contains("zap_first")));
    }

    #[test]
    fn ipv6_is_refused_only_where_ipv4_goes_out() {
        let r = ruleset(For::Sites { v4: true });
        let six = &r[r.find("table ip6 zap {").unwrap()..];
        let at = |t: &str| six.find(t).unwrap_or_else(|| panic!("{t}"));
        assert!(at("oifkind") < at("reject") && at("!= 2000::/3 accept") < at("reject"), "tunnels and the own network first");
        assert!(!ruleset(For::Sites { v4: false }).contains("reject"));
        assert!(six.contains("reject with tcp reset") && six.contains("reject with icmpv6 port-unreachable") && !six.contains("drop"));
        let (four, none) = ("Iface\tDestination\nwlo1\t0001A8C0\t00000000\nwlo1\t00000000\t0101A8C0\n", "Iface\tDestination\nvirbr0\t007AA8C0\t00000000\n");
        let zero = "0".repeat(32);
        let (six, lo) = (format!("{zero} 00 {zero} 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003     wlo1"), format!("{zero} 00 {zero} 00 {zero} ffffffff 00000001 00000000 00200200       lo"));
        assert_eq!((only_ipv6(four, &six), only_ipv6(none, &six), only_ipv6(none, &lo), only_ipv6("", "")), (false, true, false, false));
    }

    #[test]
    fn the_learning_profile_is_the_last_one() {
        let s = book::Strategy::parse("--lua-desync=multisplit:pos=1").unwrap();
        let e = book::Entry { name: "a.test".into(), host: "a.test".into(), found: 1, checked: 0, opens: None, strategies: vec![s] };
        let a = arguments(&[e], true);
        let names: Vec<&str> = a.iter().filter_map(|w| w.strip_prefix("--name=")).collect();
        assert_eq!((names, a.iter().filter(|w| *w == "--new").count()), (vec!["a.test", "quic", "learned"], 2));
        // Without a book nothing stands before it.
        let a = arguments(&[], true);
        let first = a.iter().position(|w| w == "--name=quic").unwrap();
        assert!(a[first - 1].starts_with("--lua-init=") && a.iter().filter(|w| *w == "--new").count() == 1);
    }

    #[test]
    fn what_it_sends_takes_the_card_and_is_counted() {
        assert!(beginning().iter().any(|a| a == "--bind-fix4"));
        // A question of STUN: type 1, its length, the magic number; 120 bytes.
        assert_eq!((STUN2.len(), &STUN2[..16]), (240, "000100642112a442"));
        let chain = "table ip zap {\n\tchain out {\n\t\tmeta mark & 0x40000000 != 0x00000000 tcp dport 443 counter packets 12 bytes 3400 accept comment \"zap: sent\"\n\t}\n}\n";
        assert_eq!((read_sent(chain), read_sent("table ip zap {\n}\n")), (Some(12), None));
    }

    #[test]
    fn it_sees_when_nfqws2_is_ready() {
        assert!(listens("  200   1111     0 2 65531     0     0        0  1\n 7740  12345     0 2 65531     0     0        0  1\n"));
        assert!(!listens(" 200 7740 0 2 65531 0 0 0 1\n") && !listens(""));
    }

    #[test]
    fn it_ends_only_its_own_nfqws2() {
        assert!(is_ours("/nix/store/x-zapret2/bin/nfqws2\0--qnum=7740\0--fwmark=0x40000000\0"));
        assert!(!is_ours("/bin/nfqws2\0--qnum=200\0") && !is_ours("micro\0--qnum=7740\0") && !is_ours("") && !is_ours("nfqws2\0--qnum=77401\0"));
    }

    #[test]
    fn systemd_says_whether_it_runs() {
        assert_eq!(since("ActiveState=active\nActiveEnterTimestamp=@1798380000\n"), Some(1798380000));
        assert_eq!(since("ActiveState=inactive\nActiveEnterTimestamp=@5\n"), None);
        assert_eq!(since("ActiveState=active\nActiveEnterTimestamp=\n"), Some(0));
        assert_eq!(since(""), None);
    }
}
