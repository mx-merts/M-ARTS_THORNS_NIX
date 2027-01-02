//! Moving layers between SEAL, SEVER and ROT. Every step has a time limit
//! and a failing step never stops the ones after it: the membrane always
//! ends in a known state. Closing closes first: until 0.3.1 the firewall waited for WARP, up
//! to 20 seconds with everything open, and Ctrl+C in between left it open for good.

use crate::conf;
use crate::firewall::{self, Pass, Plan};
use crate::guard;
use crate::launch::{self, Run};
use crate::model::{Layer, Mode};
use crate::net::{self, Net, Warp};
use crate::route;
use crate::state::{self, State};
use crate::sys;
use std::time::Instant;

pub type Outcome = (Layer, Result<String, String>);

/// The order layers change in. Closing: identity first, because it reconnects the network.
/// Until 0.4.0 it came last and cut the tunnel that had just come up (SEAL after ROT, 2 Jan
/// 2027). Then DNS (WARP needs it), the tunnel, the firewall: that one was closed before all of
/// them (`transition`). Opening: the firewall first, so nothing is held meanwhile.
pub fn order(mode: Mode) -> [Layer; 5] {
    match mode {
        Mode::Seal | Mode::Sever => [Layer::Id, Layer::Dns, Layer::Tun, Layer::Ks, Layer::Lan],
        Mode::Rot => [Layer::Ks, Layer::Lan, Layer::Id, Layer::Tun, Layer::Dns],
    }
}

/// So long SEAL waits for WARP. Its first try may fail after 13 seconds, and then it begins anew
/// by itself: 20 seconds are nothing unusual (2 Jan 2027).
const WAIT_S: u64 = 30;
/// Ends the error of a tunnel that is only late.
const TRYING: &str = "SKIN goes on trying, just wait";

fn need_iface(net: &Net) -> Result<String, String> {
    net.iface.clone().ok_or_else(|| "no connected network".to_string())
}

fn dns(mode: Mode, net: &Net) -> Result<String, String> {
    match mode {
        Mode::Seal | Mode::Sever => {
            sys::run("systemctl", &["start", "dnscrypt-proxy"], 20)?;
            if let Some(i) = &net.iface {
                // Gives the link back its normal DNS settings.
                let _ = sys::run("nmcli", &["device", "reapply", i], 15);
            }
            // NetworkManager marks every uplink as a DNS "default route", so
            // resolved sent queries to the network's (ISP's) plain DNS too,
            // next to dnscrypt: a leak whenever the kill switch is off. Only
            // the global 127.0.0.1 (dnscrypt) may answer; the watcher keeps
            // it so when NetworkManager pushes the link settings again.
            for i in &net.uplinks {
                let _ = sys::run("resolvectl", &["default-route", i, "false"], 5);
            }
            Ok(String::new())
        }
        Mode::Rot => {
            let i = need_iface(net)?;
            sys::run("systemctl", &["stop", "dnscrypt-proxy"], 15)?;
            sys::run("resolvectl", &["domain", &i, "~."], 5)?;
            sys::run("resolvectl", &["default-route", &i, "true"], 5)?;
            Ok(String::new())
        }
    }
}

/// Tunnels besides WARP that carry the internet or want to, and a dummy that has taken the
/// default route. Not a bridge or a PPP link: that may be the network itself.
fn rivals(net: &Net) -> Vec<String> {
    net.claims.iter().filter(|c| net::is_tunnel(c)).chain(&net.taker).cloned().collect()
}

/// SEVER: WARP is ended once, and after that SKIN touches no tunnel, no route and no rule of
/// anybody. WARP's own firewall holds every other tool until it is really gone.
fn warp_off(mode: Mode) -> Result<String, String> {
    sys::run("warp-cli", &["--accept-tos", "disconnect"], 10)?;
    let (conf, mut ways) = (conf::load(), net::Ways::default());
    for _ in 0..20 {
        let gone = mode == Mode::Rot || net::warp() == Warp::Disconnected;
        net::renew_dns(&mut ways, &conf);
        if gone {
            return Ok(String::new());
        }
        sys::sleep_ms(250);
    }
    Err("WARP still there after 5s".into())
}

fn tun(mode: Mode) -> Result<String, String> {
    if mode != Mode::Seal {
        route::pin(false, &net::scan(), &conf::load());
        return if net::warp() == Warp::Missing { Err("warp-cli does not answer".into()) } else { warp_off(mode) };
    }
    // SEAL knows only WARP. What does not end by itself carries nothing any more either:
    // WARP has a way of its own, and the kill switch holds the rest.
    let mut net = net::scan();
    if !rivals(&net).is_empty() {
        net::vpns_down(&rivals(&net));
        for _ in 0..20 {
            net = net::scan();
            if rivals(&net).is_empty() {
                break;
            }
            sys::sleep_ms(250);
        }
    }
    route::pin(true, &net, &conf::load());
    if net::warp() == Warp::Missing {
        return Err("warp-cli does not answer".into());
    }
    let start = Instant::now();
    if net::warp() != Warp::Connected {
        sys::run("warp-cli", &["--accept-tos", "connect"], 10)?;
    }
    let (conf, mut ways) = (conf::load(), net::Ways::default());
    while start.elapsed().as_secs() < WAIT_S {
        // WARP asks for a name before it says that it stands.
        net::renew_dns(&mut ways, &conf);
        if net::warp() == Warp::Connected {
            return Ok(format!("connected in {}s", start.elapsed().as_secs()));
        }
        sys::sleep_ms(500);
    }
    let now = match net::warp() {
        Warp::Connecting => "still connecting",
        _ => "not connected",
    };
    Err(format!("WARP {now} after {WAIT_S}s · {TRYING}"))
}

/// "TUNNEL FAILED", or what it is called while the watcher goes on.
fn trouble(l: Layer, why: &str) -> String {
    format!("{} {}", l.name(), if why.ends_with(TRYING) { "NOT UP YET" } else { "FAILED" })
}

/// Whom the rules treat differently now. `runs`: browsers of SKIN LOGIN.
pub fn pass(st: &State, runs: &[Run]) -> Pass {
    Pass {
        guards: if guard::counts(st) { guard::slices() } else { Vec::new() },
        logins: if launch::blocked(st).is_none() { runs.iter().filter_map(|r| r.group.clone()).collect() } else { Vec::new() },
        resolved: sys::user_id("systemd-resolve"),
    }
}

/// DNS, KS and LAN: rebuild the whole nftables table from the state.
pub fn apply_firewall(st: &State, net: &Net) -> Result<String, String> {
    let conf = conf::load();
    let pass = pass(st, &launch::runs());
    let script = firewall::ruleset(&Plan { st, net, conf: &conf, pass: &pass });
    firewall::apply(&script)?;
    let _ = sys::write_atomic(&sys::p(&format!("{}/rules", state::DIR)), &script);
    Ok(String::new())
}

/// IDENTITY: the MAC is set per connection in memory only (nmcli
/// --temporary: nothing is written to disk) and needs a reconnect.
fn id(mode: Mode, net: &Net) -> Result<String, String> {
    let (Some(i), Some(uuid)) = (&net.iface, &net.uuid) else {
        return Ok("no network".into());
    };
    let prop = if net.wifi { "802-11-wireless.cloned-mac-address" } else { "802-3-ethernet.cloned-mac-address" };
    let (cur, perm) = net::macs(i);
    let real = cur.is_some() && cur == perm;
    let (mac, hostname) = match mode {
        // "" = the global default (random, privacy.nix)
        Mode::Seal | Mode::Sever if !real => return Ok("already masked".into()),
        Mode::Seal | Mode::Sever => ("", "no"),
        Mode::Rot if real => return Ok("already real".into()),
        Mode::Rot => ("permanent", "yes"),
    };
    sys::run(
        "nmcli",
        &[
            "connection", "modify", "--temporary", uuid,
            prop, mac,
            "ipv4.dhcp-send-hostname", hostname,
            "ipv6.dhcp-send-hostname", hostname,
        ],
        10,
    )?;
    sys::run("nmcli", &["connection", "up", uuid], 45)?;
    Ok(format!("{i} reconnected"))
}

/// Moves the given layers to `mode`. Returns every outcome.
pub fn transition(layers: &[Layer], mode: Mode, st: &mut State) -> Vec<Outcome> {
    let mut net = net::scan();
    let mut out = Vec::new();
    let before = st.clone();
    if mode != Mode::Rot {
        layers.iter().for_each(|l| st.set(*l, mode));
        let _ = state::save(st);
        // Its error, if any, is told by the last pass below.
        let _ = apply_firewall(st, &net);
    }
    for l in order(mode).into_iter().filter(|l| layers.contains(l)) {
        let from = before.mode(l);
        if mode == Mode::Rot {
            st.set(l, mode);
            let _ = state::save(st);
        }
        // DNS is the same in SEAL and SEVER: nothing has to be started again. (Asking for the
        // SAME mode does it all once more, as a repair.)
        let same = from != Mode::Rot && mode == Mode::Sever && from != mode;
        let r = match l {
            Layer::Dns if same && net::dnscrypt_active() => Ok(String::new()),
            Layer::Dns => dns(mode, &net).and_then(|_| apply_firewall(st, &net)),
            Layer::Tun => tun(mode),
            Layer::Ks | Layer::Lan => apply_firewall(st, &net),
            Layer::Id => {
                let r = id(mode, &net);
                net = net::scan(); // new MAC, maybe new address
                r
            }
        };
        out.push((l, r));
    }
    // Final pass: the firewall always matches the state at the end.
    if let Err(e) = apply_firewall(st, &net::scan()) {
        if out.iter().all(|(_, r)| r.is_ok()) {
            out.push((Layer::Ks, Err(e)));
        }
    }
    out
}

/// "DNS ✓  TUNNEL ✓  KILLSWITCH ✓  LAN ✓  IDENTITY ✗"
pub fn summary(outcomes: &[Outcome]) -> String {
    Layer::ALL
        .iter()
        .filter_map(|l| outcomes.iter().find(|(x, _)| x == l))
        .map(|(l, r)| format!("{} {}", l.name(), if r.is_ok() { "✓" } else { "✗" }))
        .collect::<Vec<_>>()
        .join("  ")
}

/// The notification for a finished change, and its line in the log.
pub fn event_for(layers: &[Layer], mode: Mode, outcomes: &[Outcome], whole: bool, net: &Net) {
    let failed: Vec<&Outcome> = outcomes.iter().filter(|(_, r)| r.is_err()).collect();
    let place = net.ssid.clone().or(net.iface.clone()).unwrap_or_else(|| "no network".into());
    let names = layers.iter().map(|l| l.name()).collect::<Vec<_>>().join(" ");
    if whole {
        state::log(&format!("SKIN {}", mode.name()));
        let title = if mode == Mode::Seal {
            format!("SEALED ── {} of {} layers", Layer::ALL.len() - failed.len(), Layer::ALL.len())
        } else {
            format!("{} ── {place}", mode.state_word())
        };
        let mut body = summary(outcomes);
        let guarded = conf::load().guarded;
        if mode == Mode::Sever && !guarded.is_empty() {
            body += &format!(" · {} only through a tunnel, everything else is free", guarded.join(", ").to_uppercase());
        }
        if let Some(min) = mode.whole_timer_min() {
            body += &format!(" · seals itself in {min} min");
        }
        state::event(&title, &body, mode == Mode::Rot || !failed.is_empty());
    } else {
        state::log(&format!("SKIN {} {names}", mode.name()));
        state::event(&format!("{names} {}", mode.done_word()), &summary(outcomes), mode == Mode::Rot);
    }
    for (l, r) in failed {
        let why = r.as_ref().err().map(String::as_str).unwrap_or("");
        state::log(&format!("{}: {why}", trouble(*l, why)));
        state::event(&trouble(*l, why), why, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_cuts_the_tunnel_after_it_has_come_up() {
        for mode in [Mode::Seal, Mode::Sever] {
            let at = |l: Layer| order(mode).iter().position(|x| *x == l).unwrap();
            assert!(at(Layer::Id) < at(Layer::Dns) && at(Layer::Dns) < at(Layer::Tun), "a new MAC address reconnects the network");
        }
        for mode in Mode::ALL {
            assert!(Layer::ALL.iter().all(|l| order(mode).contains(l)));
        }
    }

    #[test]
    fn a_tunnel_that_is_late_has_not_failed() {
        assert_eq!(trouble(Layer::Tun, &format!("WARP still connecting after {WAIT_S}s · {TRYING}")), "TUNNEL NOT UP YET");
        assert_eq!(trouble(Layer::Tun, "warp-cli does not answer"), "TUNNEL FAILED");
    }
}
