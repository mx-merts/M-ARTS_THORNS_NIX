//! zap.service: the firewall gives the first packets of every connection to a site (TCP 443)
//! to nfqws2, and nfqws2 changes them the way the book says.
//!
//! The table is ZAP's own ("ip zap"); no other is touched. It works BEHIND the rules of SKIN:
//! what SKIN refuses never gets here, and what nfqws2 sends itself has to pass SKIN and SPINE
//! PANIC as well ("output" comes before "postrouting"). Tunnels are left alone.
//!
//! IPv4 only: many strategies send a decoy that has to die on the way, and they count its steps
//! in the header of IPv4. In IPv6 the same decoy would reach the site.

use crate::book;
use crate::sys;
use std::os::unix::process::CommandExt;
use std::process::Command;

pub const UNIT: &str = "zap.service";
/// The number of the queue between the firewall and nfqws2. The module of nixpkgs uses 200.
const QUEUE: u32 = 7740;
/// The mark on everything that nfqws2 sends: it is not looked at again.
const MARK: &str = "0x40000000";
/// So many packets of a connection are looked at, in each direction.
const PACKETS: u32 = 16;

/// "bypass": if nfqws2 is not there, the packets pass unchanged. Nobody loses the internet.
fn ruleset() -> String {
    let queue = format!("queue num {QUEUE} bypass");
    let tunnels = r#"{ "tun", "wireguard", "amneziawg", "ovpn", "ovpn-dco" }"#;
    format!(
        r#"table ip zap
delete table ip zap
table ip zap {{
  set local {{ type ipv4_addr; flags interval; elements = {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }} }}
  chain out {{
    type filter hook postrouting priority 101; policy accept;
    meta oifkind {tunnels} accept
    ip daddr @local accept
    meta mark & {MARK} == 0 tcp dport 443 ct original packets 1-{PACKETS} {queue}
  }}
  chain in {{
    type filter hook prerouting priority -101; policy accept;
    meta iifkind {tunnels} accept
    ip saddr @local accept
    meta mark & {MARK} == 0 tcp sport 443 ct reply packets 1-{PACKETS} {queue}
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

fn arguments(book: &[book::Entry]) -> Vec<String> {
    let mut a = vec![format!("--qnum={QUEUE}"), format!("--fwmark={MARK}")];
    a.extend(["zapret-lib", "zapret-antidpi", "zapret-auto"].map(|f| format!("--lua-init=@{}/lua/{f}.lua", share())));
    a.extend(book::arguments(book));
    a
}

/// ZAP RUN: becomes nfqws2 (the service starts it, not root).
pub fn run() -> i32 {
    let book = book::load();
    if book.is_empty() {
        eprintln!("ZAP: the book is empty");
        return 1;
    }
    if let Err(e) = sys::run_input("nft", &["-f", "-"], Some(&ruleset()), 10) {
        eprintln!("ZAP: nft: {e}");
        return 1;
    }
    let e = Command::new("nfqws2").args(arguments(&book)).exec();
    eprintln!("ZAP: nfqws2: {e}");
    1
}

/// ZAP CLEAR: after the service, however it ended.
pub fn clear() -> i32 {
    // The first line makes the table if it is not there, so there is always one to delete.
    match sys::run_input("nft", &["-f", "-"], Some("table ip zap\ndelete table ip zap\n"), 10) {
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
        let r = ruleset();
        assert_eq!((r.matches("queue num").count(), r.matches("queue num 7740 bypass").count()), (2, 2));
        // Replaced as a whole, and only its own table.
        assert!(r.starts_with("table ip zap\ndelete table ip zap\ntable ip zap {\n"));
        assert_eq!((r.matches("table ").count(), r.matches("table ip zap").count(), r.matches('{').count()), (3, 3, r.matches('}').count()));
        // The tunnel is let through before anything is looked at.
        assert!(r.find("oifkind").unwrap() < r.find("queue").unwrap());
    }

    #[test]
    fn systemd_says_whether_it_runs() {
        assert_eq!(since("ActiveState=active\nActiveEnterTimestamp=@1798380000\n"), Some(1798380000));
        assert_eq!(since("ActiveState=inactive\nActiveEnterTimestamp=@5\n"), None);
        assert_eq!(since("ActiveState=active\nActiveEnterTimestamp=\n"), Some(0));
        assert_eq!(since(""), None);
    }
}
