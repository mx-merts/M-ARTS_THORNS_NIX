//! SKIN WATCH: the root daemon (skin-watch.service).
//!   - keeps the nftables table in line with the state (also re-creates it
//!     if a firewall reload removed it, and follows Proton's endpoints)
//!   - seals the membrane when a SEVER / ROT timer runs out
//!   - watches the tunnel and DNS, reports a new network
//!   - reminds while the kill switch is off by hand (it has no timer)
//!
//! Every finding becomes an event for the user's notifier.

use crate::firewall;
use crate::layers;
use crate::model::{Layer, Mode};
use crate::net::{self, Warp};
use crate::state::{self, State};
use crate::sys::{self, p};

const TICK_MS: u64 = 3000;
/// KILLSWITCH off by hand: first reminder after 30 min, then every hour.
const KS_FIRST_S: u64 = 30 * 60;
const KS_EVERY_S: u64 = 60 * 60;

#[derive(Default)]
struct Watch {
    last_rules: String,
    fw_error: bool,
    last_ssid: Option<String>,
    first: bool,
    tun_down_since: Option<u64>,
    tun_severed: bool,
    tun_rotting: bool,
    tun_kicked: bool,
    dns_fails: u32,
    dns_severed: bool,
    last_dns_check: u64,
    ks_off_seen: Option<u64>,
    ks_reminded: Option<u64>,
}

pub fn run() -> i32 {
    if !sys::is_root() {
        eprintln!("SKIN WATCH must run as root (skin-watch.service)");
        return 1;
    }
    // A fresh boot (/run is empty): everything sealed.
    if !p(&format!("{}/state", state::DIR)).exists() {
        let _ = state::save(&State::default());
    }
    // First rules from sysfs alone, before NetworkManager (it waits for
    // READY: Before=network-pre.target). No nmcli here: asking
    // NetworkManager now would start it early and wait on ourselves.
    let st = state::load();
    let first = firewall::ruleset(&firewall::Plan { ks: st.mode(Layer::Ks), lan: st.mode(Layer::Lan), net: &net::uplinks(), wg: &[] });
    if let Err(e) = firewall::apply(&first) {
        state::event("KILLSWITCH SEVERED", &format!("firewall rules failed: {e}"), true);
    }
    sys::notify_ready();
    let mut w = Watch { first: true, ..Watch::default() };
    loop {
        tick(&mut w);
        sys::sleep_ms(TICK_MS);
    }
}

fn tick(w: &mut Watch) {
    let now = sys::now();
    let mut st = state::load();

    // 1. Timer of a whole-membrane SEVER / ROT.
    if let Some((mode, deadline)) = st.timer {
        if now >= deadline {
            st.timer = None;
            let outcomes = layers::transition(&Layer::ALL, Mode::Seal, &mut st, None);
            let _ = state::save(&st);
            state::event(&format!("{} EXPIRED ── SEALED", mode.name()), &format!("sealed by itself · {}", layers::summary(&outcomes)), false);
            w.last_rules.clear();
            return;
        }
    }

    let n = net::scan();

    // 2. Firewall follows the state, the network and the VPN endpoints.
    let wg = net::vpn_endpoints();
    let script = firewall::ruleset(&firewall::Plan { ks: st.mode(Layer::Ks), lan: st.mode(Layer::Lan), net: &n, wg: &wg });
    if script != w.last_rules || !firewall::present() {
        match firewall::apply(&script) {
            Ok(()) => {
                if w.fw_error {
                    state::event("KILLSWITCH SEALED", "firewall rules loaded again", false);
                }
                w.fw_error = false;
                w.last_rules = script.clone();
                let _ = sys::write_atomic(&p(&format!("{}/rules", state::DIR)), &script);
            }
            Err(e) => {
                if !w.fw_error {
                    state::event("KILLSWITCH SEVERED", &format!("firewall rules failed: {e}"), true);
                }
                w.fw_error = true;
            }
        }
    }

    // 2b. DNS SEAL: no uplink may be a DNS default route (NetworkManager
    //     turns it back on with every reconnect / DHCP renewal).
    if st.mode(Layer::Dns) == Mode::Seal {
        for i in &n.uplinks {
            if net::dns_default_route(i) == Some(true) {
                let _ = sys::run("resolvectl", &["default-route", i, "false"], 5);
            }
        }
    }

    // 3. A new network.
    if n.iface.is_some() && n.ssid != w.last_ssid {
        if !w.first || n.ssid.is_some() {
            if let Some(ssid) = &n.ssid {
                if !n.known {
                    let lan = if st.mode(Layer::Lan) == Mode::Seal { "LAN isolated" } else { "LAN not isolated" };
                    state::event(&format!("UNKNOWN NETWORK ── {ssid}"), &format!("{lan} · login page? sudo SKIN SEVER"), false);
                }
            }
        }
        w.last_ssid = n.ssid.clone();
        w.tun_down_since = None;
    }
    w.first = false;

    // 4. Tunnel. What warp-cli said is kept in /run/skin/watch (SKIN TUN).
    if st.mode(Layer::Tun) == Mode::Seal && n.iface.is_some() {
        let (warp, said) = net::warp_said();
        let _ = sys::write_atomic(&p(&format!("{}/watch", state::DIR)), &format!("{now}\t{warp:?}\t{said}\n"));
        if warp == Warp::Connected {
            if w.tun_severed {
                state::event("TUNNEL SEALED", "WARP back · traffic released", false);
            }
            w.tun_down_since = None;
            w.tun_severed = false;
            w.tun_rotting = false;
            w.tun_kicked = false;
        } else {
            let since = *w.tun_down_since.get_or_insert(now);
            // Self-heal, once per outage: warp-svc that came up before the
            // network ("Connection failed to start error=NoNetwork") could
            // stay stuck and stop answering warp-cli; a disconnect + connect
            // got it going in 3 s (22 Nov 2026, by hand: SKIN ROT, SKIN SEAL).
            if now - since >= 30 && !w.tun_kicked {
                w.tun_kicked = true;
                let _ = sys::run("warp-cli", &["--accept-tos", "disconnect"], 10);
                let _ = sys::run("warp-cli", &["--accept-tos", "connect"], 10);
                state::event("TUNNEL KICKED", "WARP down for 30 s · disconnected and reconnected it once", false);
            }
            let held = st.mode(Layer::Ks) == Mode::Seal;
            if now - since >= 15 && !w.tun_severed {
                let body = if held {
                    format!("WARP lost · traffic held by KILLSWITCH · warp-cli: {said} · without WARP: sudo SKIN SEVER TUN KS")
                } else {
                    format!("WARP lost · traffic goes out directly (KILLSWITCH is off) · warp-cli: {said}")
                };
                state::event("TUNNEL SEVERED", &body, true);
                w.tun_severed = true;
            }
            if now - since >= 300 && !w.tun_rotting {
                state::event("TUNNEL ROTTING", "WARP down for 5 min · this network may block WARP · sudo SKIN SEVER TUN KS", true);
                w.tun_rotting = true;
            }
        }
    } else {
        w.tun_down_since = None;
        w.tun_severed = false;
        w.tun_rotting = false;
        w.tun_kicked = false;
    }

    // 5. DNS, every 30 s while connected.
    if st.mode(Layer::Dns) == Mode::Seal && n.iface.is_some() && now - w.last_dns_check >= 30 {
        w.last_dns_check = now;
        if net::dnscrypt_active() && net::dns_ok() {
            if w.dns_severed {
                state::event("DNS SEALED", "encrypted DNS answers again", false);
            }
            w.dns_fails = 0;
            w.dns_severed = false;
        } else {
            w.dns_fails += 1;
            if w.dns_fails >= 2 && !w.dns_severed {
                state::event("DNS SEVERED", "dnscrypt does not answer · retrying", true);
                w.dns_severed = true;
            }
        }
    }

    // 6. KILLSWITCH off by hand. SKIN SEVER KS / ROT KS has no timer and
    //    stays until SKIN SEAL KS, so it is not forgotten: a reminder after
    //    30 min, then every hour. Nothing is changed, it only reminds.
    if let Some(since) = ks_off_by_hand(&st) {
        // 0 = the state file has no time: count from when the watcher saw it.
        let off = if since > 0 { since } else { *w.ks_off_seen.get_or_insert(now) };
        if ks_reminder_due(off, now, w.ks_reminded) {
            w.ks_reminded = Some(now);
            state::event(
                &format!("KILLSWITCH STILL OFF ── {}", sys::duration(now.saturating_sub(off))),
                &format!("{} by hand, no timer · traffic can leave outside the tunnel · sudo SKIN SEAL KS", st.mode(Layer::Ks).done_word()),
                false,
            );
        }
    } else {
        w.ks_off_seen = None;
        w.ks_reminded = None;
    }
}

/// When the kill switch went off by hand (0 = unknown). None while it is
/// sealed, and while a whole SEVER / ROT runs: its timer seals it anyway.
fn ks_off_by_hand(st: &State) -> Option<u64> {
    (st.mode(Layer::Ks) != Mode::Seal && st.timer.is_none()).then(|| st.since[Layer::Ks.index()])
}

/// First reminder KS_FIRST_S after the kill switch went off, then one every
/// KS_EVERY_S after the last.
fn ks_reminder_due(off_since: u64, now: u64, last: Option<u64>) -> bool {
    match last {
        None => now.saturating_sub(off_since) >= KS_FIRST_S,
        Some(t) => now.saturating_sub(t) >= KS_EVERY_S,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ks(mode: Mode, since: u64, timer: Option<(Mode, u64)>) -> State {
        let mut st = State::default();
        st.modes[Layer::Ks.index()] = mode;
        st.since[Layer::Ks.index()] = since;
        st.timer = timer;
        st
    }

    #[test]
    fn only_a_kill_switch_off_by_hand_is_reminded() {
        assert_eq!(ks_off_by_hand(&State::default()), None);
        assert_eq!(ks_off_by_hand(&ks(Mode::Sever, 1000, None)), Some(1000));
        assert_eq!(ks_off_by_hand(&ks(Mode::Rot, 1000, None)), Some(1000));
        // a whole SEVER / ROT seals itself when its timer runs out
        assert_eq!(ks_off_by_hand(&ks(Mode::Sever, 1000, Some((Mode::Sever, 1600)))), None);
        assert_eq!(ks_off_by_hand(&ks(Mode::Rot, 1000, Some((Mode::Rot, 2800)))), None);
    }

    #[test]
    fn reminder_after_30_min_then_every_hour() {
        let off = 10_000;
        // silent for the first 30 minutes
        assert!(!ks_reminder_due(off, off, None));
        assert!(!ks_reminder_due(off, off + KS_FIRST_S - 1, None));
        // the first one at 30 minutes
        assert!(ks_reminder_due(off, off + KS_FIRST_S, None));
        let first = off + KS_FIRST_S;
        // then silent for an hour (one tick later, 59:59 later)
        assert!(!ks_reminder_due(off, first + 3, Some(first)));
        assert!(!ks_reminder_due(off, first + KS_EVERY_S - 1, Some(first)));
        // and again after an hour
        assert!(ks_reminder_due(off, first + KS_EVERY_S, Some(first)));
        // a clock that went back does not fire it
        assert!(!ks_reminder_due(off, off - 60, None));
        assert!(!ks_reminder_due(off, first - 60, Some(first)));
    }
}
