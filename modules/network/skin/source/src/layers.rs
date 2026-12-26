//! Moving layers between SEAL, SEVER and ROT. Every step has a time limit
//! and a failing step never stops the ones after it: the membrane always
//! ends in a known state. Closing closes first: until 0.3.1 the firewall waited for WARP, up
//! to 20 seconds with everything open, and Ctrl+C in between left it open for good.

use crate::conf;
use crate::except::{self, Entry, What};
use crate::firewall::{self, Pass, Plan};
use crate::launch::{self, Run};
use crate::model::{Layer, Mode};
use crate::net::{self, Net, Warp};
use crate::route;
use crate::state::{self, State};
use crate::sys;
use std::time::Instant;

pub type Outcome = (Layer, Result<String, String>);

/// The order layers change in. Closing: DNS first (WARP may need it), the
/// firewall after the tunnel is asked to come up, identity last (it
/// reconnects). Opening: the firewall first, so nothing is held meanwhile.
pub fn order(mode: Mode) -> [Layer; 5] {
    match mode {
        Mode::Seal | Mode::Sever => [Layer::Dns, Layer::Tun, Layer::Ks, Layer::Lan, Layer::Id],
        Mode::Rot => [Layer::Ks, Layer::Lan, Layer::Id, Layer::Tun, Layer::Dns],
    }
}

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

/// Is a VPN of the list at work? Then WARP is not called back: the watcher does that.
fn vpn_at_work(net: &Net) -> bool {
    let listed = except::load(&conf::load()).0.into_iter().any(|e| matches!(e.what, What::Interface(n) if net.claims.contains(&n)));
    listed || net.taker.is_some()
}

fn tun(mode: Mode) -> Result<String, String> {
    // SEAL knows only WARP. What does not end by itself carries nothing any more either:
    // WARP has a way of its own, and the kill switch holds the rest.
    let mut net = net::scan();
    if mode == Mode::Seal && !rivals(&net).is_empty() {
        net::vpns_down(&rivals(&net));
        for _ in 0..20 {
            net = net::scan();
            if rivals(&net).is_empty() {
                break;
            }
            sys::sleep_ms(250);
        }
    }
    route::pin(route::wanted(mode), &net, &conf::load());
    if net::warp() == Warp::Missing {
        return Err("warp-cli does not answer".into());
    }
    match mode {
        Mode::Seal | Mode::Sever => {
            let start = Instant::now();
            if net::warp() != Warp::Connected {
                sys::run("warp-cli", &["--accept-tos", "connect"], 10)?;
            }
            for _ in 0..30 {
                if net::warp() == Warp::Connected {
                    return Ok(format!("connected in {}s", start.elapsed().as_secs()));
                }
                sys::sleep_ms(500);
            }
            let now = match net::warp() {
                Warp::Connecting => "still connecting",
                _ => "not connected",
            };
            Err(format!("WARP {now} after 15s"))
        }
        Mode::Rot => sys::run("warp-cli", &["--accept-tos", "disconnect"], 10).map(|_| String::new()),
    }
}

/// What the exceptions open now: all that is on the list, allowed by the layers and in use.
/// `runs`: programs started with SKIN RUN.
pub fn pass(st: &State, net: &Net, entries: &[Entry], runs: &[Run]) -> Pass {
    let mut out = Pass::default();
    for e in entries.iter().filter(|e| except::blocked(Some(&e.what), st).is_none()) {
        match &e.what {
            What::Interface(n) if !except::is_card(n, net) => out.interfaces.push(n.clone()),
            What::Interface(_) => {}
            What::Address(ip, port) => out.addresses.push((*ip, *port)),
            What::Service(n) => out.services.extend(except::service_group(n)),
            What::App(n) => out.groups.extend(except::app_groups(n)),
        }
    }
    if !out.interfaces.is_empty() {
        out.endpoints = net::vpn_endpoints(&out.interfaces);
        // The VPNs of NetworkManager run below it. They try another server, port or protocol
        // when one does not answer, so the way is open for them and not for an address.
        out.services.extend(except::service_group("NetworkManager.service"));
    }
    if except::allowed(st) {
        for r in runs {
            if r.login { &mut out.logins } else { &mut out.groups }.extend(r.group.clone());
        }
    }
    out
}

/// DNS, KS and LAN: rebuild the whole nftables table from the state.
pub fn apply_firewall(st: &State, net: &Net) -> Result<String, String> {
    let conf = conf::load();
    let pass = pass(st, net, &except::load(&conf).0, &launch::runs());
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
        // SEVER is as closed as SEAL: from there nothing has to be started again. (Asking
        // for the SAME mode does it all once more, as a repair.)
        let same = from != Mode::Rot && mode == Mode::Sever && from != mode;
        let r = match l {
            Layer::Dns if same && net::dnscrypt_active() => Ok(String::new()),
            // The watcher moves WARP for the exceptions, and only it.
            Layer::Tun if mode == Mode::Sever && vpn_at_work(&net::scan()) => Ok(String::new()),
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
        state::log(&format!("{} FAILED: {why}", l.name()));
        state::event(&format!("{} FAILED", l.name()), why, true);
    }
}
