//! SKIN WATCH: the root daemon (skin-watch.service).
//!   - keeps the nftables table in line with the state (also re-creates it
//!     if a firewall reload removed it, and follows Proton's endpoints)
//!   - seals the membrane when a SEVER / ROT timer runs out
//!   - watches the tunnel and DNS, reports a new network
//!   - reminds while the kill switch is off by hand (it has no timer)
//!   - waits while SPINE PANIC has cut the internet on purpose, and tells it whether the
//!     tunnel stands (/run/skin/tunnel): before that PANIC lets no program talk
//!
//! Every finding becomes an event for the user's notifier.

use crate::firewall;
use crate::layers;
use crate::model::{Layer, Mode};
use crate::net::{self, Warp};
use crate::state::{self, State};
use crate::sys::{self, p};
use std::time::{Duration, Instant};

const TICK_MS: u64 = 3000;
/// KILLSWITCH off by hand: first reminder after 30 min, then every hour.
const KS_FIRST_S: u64 = 30 * 60;
const KS_EVERY_S: u64 = 60 * 60;
/// WARP is down for so long: disconnect and connect, and again after that. Once was not
/// always enough (26 Dec 2026: it did not find its way back during SPINE PANIC).
const KICKS_S: [u64; 3] = [30, 90, 210];
const KICK_EVERY_S: u64 = 300;
/// Exists while SPINE PANIC holds the computer (modules/security/spine/panic.rs).
const PANIC: &str = "/run/spine/panic";
/// Exists as soon as PANIC lets the first program talk again.
const PANIC_NET: &str = "/run/spine/panic/net";

#[derive(Default)]
struct Watch {
    last_rules: String,
    fw_error: bool,
    last_ssid: Option<String>,
    first: bool,
    tun_down_since: Option<Instant>,
    tun_severed: bool,
    tun_rotting: bool,
    tun_kicks: u32,
    dns_fails: u32,
    dns_severed: bool,
    last_dns_check: Option<Instant>,
    ks_off_seen: Option<Instant>,
    ks_reminded: Option<Instant>,
    panic: bool,
    /// The internet has just come back after PANIC. PANIC leaves WARP its line, but if it
    /// has lost its way nevertheless, nobody waits 30 seconds.
    wake: bool,
}

impl Watch {
    /// No tunnel and no DNS is what PANIC wants: that is no outage. Reporting it
    /// would even advise to turn the kill switch off, and the one reconnect per
    /// outage would be wasted while nothing can get out. So all of that waits, and
    /// afterwards it counts from zero. The firewall rules stay all the time.
    /// Gives what to tell when it begins or ends.
    fn hold(&mut self, panic: bool) -> Option<(&'static str, &'static str)> {
        if panic {
            self.tun_down_since = None;
            self.tun_severed = false;
            self.tun_rotting = false;
            self.tun_kicks = 0;
            self.dns_fails = 0;
            self.dns_severed = false;
            self.last_dns_check = None;
        }
        let told = match (self.panic, panic) {
            (false, true) => Some(("HELD BY SPINE PANIC", "internet cut on purpose · kill switch stays · ends with: sudo SPINE HOLD")),
            (true, false) => Some(("SPINE LETS THE INTERNET BACK", "only through the tunnel · kill switch holds everything else")),
            _ => None,
        };
        self.wake |= self.panic && !panic;
        self.panic = panic;
        told
    }
}

/// How often should it have been kicked by now?
fn kicks_due(down_s: u64) -> u32 {
    let last = KICKS_S[KICKS_S.len() - 1];
    KICKS_S.iter().filter(|s| down_s >= **s).count() as u32 + (down_s.saturating_sub(last) / KICK_EVERY_S) as u32
}

/// What SPINE PANIC wants to know: may a program talk? "ready" or "waits", and why. A
/// tunnel that the user has taken down himself is nothing to wait for.
fn tunnel_line(now: u64, tun: Mode, warp: &Warp, network: bool) -> String {
    let (word, why) = match (tun, warp) {
        (Mode::Seal, _) if !network => ("waits", "no network"),
        (Mode::Seal, Warp::Connected) => ("ready", "WARP connected"),
        (Mode::Seal, Warp::Connecting) => ("waits", "WARP connecting"),
        (Mode::Seal, Warp::Disconnected) => ("waits", "WARP disconnected"),
        (Mode::Seal, Warp::Missing) => ("waits", "WARP does not answer"),
        _ => ("ready", "tunnel taken down by you"),
    };
    format!("{now}\t{word}\t{why}\n")
}

fn tell_spine(now: u64, tun: Mode, warp: &Warp, network: bool) {
    let _ = sys::write_atomic(&p(&format!("{}/tunnel", state::DIR)), &tunnel_line(now, tun, warp, network));
}

fn kick() {
    let _ = sys::run("warp-cli", &["--accept-tos", "disconnect"], 10);
    let _ = sys::run("warp-cli", &["--accept-tos", "connect"], 10);
}

pub fn run() -> i32 {
    if !sys::is_root() {
        eprintln!("SKIN WATCH must run as root (skin-watch.service)");
        return 1;
    }
    {
        let _lock = sys::lock_exclusive(&p(&format!("{}/lock", state::DIR)));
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
    }
    sys::notify_ready();
    let mut w = Watch { first: true, ..Watch::default() };
    loop {
        tick(&mut w);
        sys::sleep_ms(TICK_MS);
    }
}

fn tick(w: &mut Watch) {
    let _lock = match sys::try_lock_exclusive(&p(&format!("{}/lock", state::DIR))) {
        Ok(Some(l)) => l,
        Ok(None) | Err(_) => return,
    };

    let now = sys::now();
    let mono = Instant::now();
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

    // 3b. SPINE PANIC.
    if let Some((title, body)) = w.hold(p(PANIC).exists() && !p(PANIC_NET).exists()) {
        state::event(title, body, false);
    }
    let tun = st.mode(Layer::Tun);
    let (warp, said) = if tun == Mode::Seal && n.iface.is_some() { net::warp_said() } else { (Warp::Disconnected, String::new()) };
    tell_spine(now, tun, &warp, n.iface.is_some());
    if w.panic {
        return;
    }

    // 4. Tunnel. What warp-cli said is kept in /run/skin/watch (SKIN TUN).
    if tun == Mode::Seal && n.iface.is_some() {
        // After 30 seconds is late (25 Dec 2026: about 40 s without internet). A tunnel that
        // stands is left alone.
        if std::mem::take(&mut w.wake) && warp != Warp::Connected {
            w.tun_kicks = 1;
            kick();
            state::event("TUNNEL KICKED", "internet is back after SPINE PANIC · disconnected and reconnected WARP", false);
        }
        let _ = sys::write_atomic(&p(&format!("{}/watch", state::DIR)), &format!("{now}\t{warp:?}\t{said}\n"));
        if warp == Warp::Connected {
            if w.tun_severed {
                state::event("TUNNEL SEALED", "WARP back · traffic released", false);
            }
            w.tun_down_since = None;
            w.tun_severed = false;
            w.tun_rotting = false;
            w.tun_kicks = 0;
        } else {
            let since = *w.tun_down_since.get_or_insert(mono);
            let down = mono.saturating_duration_since(since).as_secs();
            // Self-heal, less and less often: warp-svc that came up before the
            // network ("Connection failed to start error=NoNetwork") could
            // stay stuck and stop answering warp-cli; a disconnect + connect
            // got it going in 3 s (22 Nov 2026, by hand: SKIN ROT, SKIN SEAL).
            if kicks_due(down) > w.tun_kicks {
                let first = w.tun_kicks == 0;
                w.tun_kicks = kicks_due(down);
                kick();
                if first {
                    state::event("TUNNEL KICKED", "WARP down for 30 s · disconnected and reconnected it, and again if that is not enough", false);
                }
            }
            let held = st.mode(Layer::Ks) == Mode::Seal;
            if down >= 15 && !w.tun_severed {
                let body = if held {
                    format!("WARP lost · traffic held by KILLSWITCH · warp-cli: {said} · without WARP: sudo SKIN SEVER TUN KS")
                } else {
                    format!("WARP lost · traffic goes out directly (KILLSWITCH is off) · warp-cli: {said}")
                };
                state::event("TUNNEL SEVERED", &body, true);
                w.tun_severed = true;
            }
            if down >= 300 && !w.tun_rotting {
                state::event("TUNNEL ROTTING", "WARP down for 5 min · this network may block WARP · sudo SKIN SEVER TUN KS", true);
                w.tun_rotting = true;
            }
        }
    } else {
        w.tun_down_since = None;
        w.tun_severed = false;
        w.tun_rotting = false;
        w.tun_kicks = 0;
        w.wake = false;
    }

    // 5. DNS, every 30 s while connected.
    let dns_due = w.last_dns_check.is_none_or(|t| mono.saturating_duration_since(t) >= Duration::from_secs(30));
    if st.mode(Layer::Dns) == Mode::Seal && n.iface.is_some() && dns_due {
        w.last_dns_check = Some(mono);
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
    if ks_off_by_hand(&st).is_some() {
        let seen = *w.ks_off_seen.get_or_insert(mono);
        let elapsed = mono.saturating_duration_since(seen);
        if ks_reminder_due(elapsed, w.ks_reminded, mono) {
            w.ks_reminded = Some(mono);
            state::event(
                &format!("KILLSWITCH STILL OFF ── {}", sys::duration(elapsed.as_secs())),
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
fn ks_reminder_due(off_elapsed: Duration, last: Option<Instant>, mono: Instant) -> bool {
    match last {
        None => off_elapsed >= Duration::from_secs(KS_FIRST_S),
        Some(t) => mono.saturating_duration_since(t) >= Duration::from_secs(KS_EVERY_S),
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
    fn warp_is_kicked_less_and_less_often() {
        assert_eq!([0, 29, 30, 89, 90, 210, 509, 510, 1110].map(kicks_due), [0, 0, 1, 1, 2, 3, 3, 4, 6]);
    }

    #[test]
    fn spine_hears_ready_only_for_a_tunnel_that_stands() {
        let line = |tun, warp, network| tunnel_line(7, tun, &warp, network);
        assert_eq!(line(Mode::Seal, Warp::Connected, true), "7\tready\tWARP connected\n");
        for w in [Warp::Connecting, Warp::Disconnected, Warp::Missing] {
            assert!(line(Mode::Seal, w, true).starts_with("7\twaits\tWARP "));
        }
        assert_eq!(line(Mode::Seal, Warp::Connected, false), "7\twaits\tno network\n");
        assert!(line(Mode::Sever, Warp::Disconnected, true).contains("\tready\t") && line(Mode::Rot, Warp::Missing, true).contains("\tready\t"));
    }

    #[test]
    fn panic_is_no_outage_and_afterwards_it_counts_from_zero() {
        let mut w = Watch { tun_kicks: 2, tun_severed: true, tun_down_since: Some(Instant::now()), dns_fails: 3, ..Watch::default() };
        assert_eq!(w.hold(true).unwrap().0, "HELD BY SPINE PANIC");
        assert!(w.tun_kicks == 0 && !w.tun_severed && w.tun_down_since.is_none() && w.dns_fails == 0);
        assert!(w.hold(true).is_none(), "said once");
        assert!(!w.wake);
        assert_eq!(w.hold(false).unwrap().0, "SPINE LETS THE INTERNET BACK");
        assert!(w.wake, "WARP is reconnected at once");
        w.wake = false;
        assert!(w.hold(false).is_none() && !w.wake);
        // Without PANIC nothing is touched.
        w.tun_kicks = 1;
        assert!(w.hold(false).is_none() && w.tun_kicks == 1);
    }

    #[test]
    fn reminder_after_30_min_then_every_hour() {
        let base = Instant::now();
        // silent for the first 30 minutes
        assert!(!ks_reminder_due(Duration::ZERO, None, base));
        assert!(!ks_reminder_due(Duration::from_secs(KS_FIRST_S - 1), None, base));
        // the first one at 30 minutes
        assert!(ks_reminder_due(Duration::from_secs(KS_FIRST_S), None, base));
        let first = base;
        // then silent for an hour (one tick later, 59:59 later)
        assert!(!ks_reminder_due(Duration::from_secs(KS_FIRST_S + 3), Some(first), first + Duration::from_secs(3)));
        assert!(!ks_reminder_due(Duration::from_secs(KS_FIRST_S + KS_EVERY_S - 1), Some(first), first + Duration::from_secs(KS_EVERY_S - 1)));
        // and again after an hour
        assert!(ks_reminder_due(Duration::from_secs(KS_FIRST_S + KS_EVERY_S), Some(first), first + Duration::from_secs(KS_EVERY_S)));
        // a non-advancing instant does not underflow or fire
        assert!(!ks_reminder_due(Duration::from_secs(KS_FIRST_S), Some(first + Duration::from_secs(60)), first));
    }
}
