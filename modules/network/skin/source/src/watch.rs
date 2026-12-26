//! SKIN WATCH: the root daemon (skin-watch.service).
//!   - keeps the nftables table in line with the state (also re-creates it
//!     if a firewall reload removed it, and follows the endpoints of a VPN)
//!   - lets WARP step aside while an exception needs the way, and calls it back; otherwise
//!     WARP has a way of its own that no VPN can take (route.rs)
//!   - seals the membrane when the ROT timer runs out
//!   - watches the tunnel and DNS, reports a new network
//!   - reminds while the kill switch is off by hand (it has no timer)
//!   - waits while SPINE PANIC has cut the internet on purpose, and tells it whether the
//!     tunnel stands (/run/skin/tunnel): before that PANIC lets no program talk
//!   - writes down what it saw (/run/skin/live), for every screen
//!
//! It sleeps until something happens (events.rs), at most 15 seconds. Every finding becomes
//! an event for the user's notifier and a line in the log.

use crate::conf::{self, Conf};
use crate::events::{Events, Why};
use crate::except::{self, Entry, What};
use crate::facts::{self, Facts};
use crate::firewall::{self, Pass, Plan};
use crate::held::{self, Book};
use crate::launch::{self, Run};
use crate::layers;
use crate::model::{Layer, Mode};
use crate::net::{self, Net, Warp};
use crate::route;
use crate::state::{self, State};
use crate::sys::{self, p};
use std::time::{Duration, Instant};

/// A look at least so often. SPINE takes /run/skin/tunnel for dead after 60 s.
const CALM_MS: u64 = 15_000;
/// While somebody waits for the tunnel.
const BUSY_MS: u64 = 3_000;
/// The network is asked for in full at least so often.
const SCAN_S: u64 = 60;
/// A VPN with a weak line, or one that changes its server, is gone for a moment and tries
/// again: WARP waits so long before it comes back. When the VPN tries later (Proton: after
/// up to 17 s) WARP makes room again at once.
const BACK_S: u64 = 8;
/// A VPN that is being made and gives no sign for so long has died, or waits for a password.
const TRY_S: u64 = 60;
/// Packets of an app put that off, but no longer than this after the last real change.
const CHAT_S: u64 = 180;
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
    net: Net,
    real_mac: bool,
    scanned: Option<Instant>,
    pass: Pass,
    last_rules: String,
    book: Book,
    fw_error: bool,
    last_net: Option<(Option<String>, Option<String>)>,
    warp: Option<Warp>,
    proto: String,
    up: u64,
    aside: Option<Aside>,
    /// When WARP comes back, after the last one that it stepped aside for has gone, and who
    /// that was, if it was another tunnel.
    recall: Option<(Instant, String)>,
    tun_down_since: Option<Instant>,
    tun_lost: bool,
    tun_rotting: bool,
    tun_kicks: u32,
    dns: Option<bool>,
    dns_fails: u32,
    dns_lost: bool,
    last_dns_check: Option<Instant>,
    ks_off_seen: Option<Instant>,
    ks_reminded: Option<Instant>,
    panic: bool,
    /// The internet has just come back after PANIC. PANIC leaves WARP its line, but if it
    /// has lost its way nevertheless, nobody waits 30 seconds.
    wake: bool,
    bad: Vec<String>,
    /// Where services and apps of the list show up, while the list counts.
    nests: Vec<(String, Vec<String>)>,
    /// What there is to see of VPNs, and when it changed or one of them sent something.
    sign: Sign,
    changed: Option<Instant>,
    moved: Option<Instant>,
    /// Bytes that came in through tunnels that want to carry the internet, and since when
    /// there are no new ones.
    received: u64,
    silent: Option<Instant>,
    /// Packets of the exceptions since the rules were loaded.
    passed: u64,
    /// The VPN that is being made has given no sign for TRY_S, or the one that stands no
    /// answer.
    tired: bool,
}

/// Who has taken the default route, is a VPN starting, who wants to carry the internet (with
/// the number of the interface: one that was made anew is another one).
type Sign = (Option<String>, bool, Vec<String>);

/// What WARP makes room for.
#[derive(Clone, Debug, PartialEq)]
struct Aside {
    name: String,
    /// Another tunnel. Otherwise a service or a program that goes out without one.
    vpn: bool,
    /// It does not stand yet, it is being made.
    trying: bool,
}

impl Aside {
    fn new(name: &str, vpn: bool, trying: bool) -> Aside {
        Aside { name: name.to_string(), vpn, trying }
    }

    /// A tunnel that carries everything.
    fn stands(&self) -> bool {
        self.vpn && !self.trying
    }
}

/// `old` has given the way free, and nobody took it over. A tunnel that is made anew, or one
/// that stands now, is the same one.
fn gone<'a>(old: Option<&'a Aside>, new: Option<&Aside>) -> Option<&'a Aside> {
    old.filter(|o| new.is_none_or(|a| a.name != o.name && !(a.vpn && o.vpn && (a.trying || o.trying))))
}

/// Who needs the way now? A tunnel first: with one, everything has a way out again. Then one
/// that is being made: until 0.3.0 WARP waited for the finished tunnel, and beside WARP it
/// often never got that far (26 Dec 2026). A tunnel that is up and carries nothing for the
/// others (Tailscale, an office) needs no room, and a service or an app that only runs
/// neither. `tired`: it gives no sign or no answer any more.
fn aside(st: &State, net: &Net, entries: &[Entry], runs: &[Run], tired: bool) -> Option<Aside> {
    if !except::allowed(st) || st.mode(Layer::Tun) == Mode::Rot {
        return None;
    }
    let names: Vec<&String> = entries.iter().filter_map(|e| if let What::Interface(n) = &e.what { Some(n) } else { None }).filter(|n| !except::is_card(n, net)).collect();
    let tunnel = names.iter().find(|n| net.claims.contains(n)).map(|n| Aside::new(n, true, net.way.as_ref() != Some(n)));
    let begins = || (!names.is_empty() && (net.taker.is_some() || net.starting)).then(|| Aside::new(if let [one] = names[..] { one } else { "VPN" }, true, true));
    let vpn = tunnel.or_else(begins).filter(|_| !tired);
    vpn.or_else(|| runs.iter().find(|r| r.group.is_some()).map(|r| Aside::new(&r.name, false, false)))
}

/// The word behind an exception on the screen.
fn word(e: &Entry, st: &State, net: &Net, warp: Option<Warp>) -> &'static str {
    if let Some(why) = except::blocked(Some(&e.what), st) {
        return why;
    }
    match &e.what {
        What::Interface(n) if except::is_card(n, net) => "A CARD, NOT A TUNNEL",
        What::Interface(n) if net.way.as_ref() == Some(n) => "CONNECTED",
        What::Interface(n) => if except::is_up(n) { "LOCAL ONLY" } else { "OFF" },
        What::Service(n) => if except::service_group(n).is_some() { "OPEN" } else { "OFF" },
        What::App(n) => if except::app_groups(n).is_empty() { "OFF" } else { "OPEN" },
        What::Address(..) if !e.what.local() && warp == Some(Warp::Connected) => "THROUGH WARP",
        What::Address(..) => "OPEN",
    }
}

impl Watch {
    /// No tunnel and no DNS is what PANIC wants: that is no outage. Reporting it
    /// would even advise to turn the kill switch off, and the one reconnect per
    /// outage would be wasted while nothing can get out. So all of that waits, and
    /// afterwards it counts from zero. The firewall rules stay all the time.
    /// Gives what to tell when it begins or ends.
    fn hold(&mut self, panic: bool) -> Option<(&'static str, &'static str)> {
        if panic {
            self.calm();
            self.dns_fails = 0;
            self.dns_lost = false;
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

    /// The tunnel is up, or nobody wants it: forget the outage.
    fn calm(&mut self) {
        self.tun_down_since = None;
        self.tun_lost = false;
        self.tun_rotting = false;
        self.tun_kicks = 0;
    }

    /// How long to sleep.
    fn pause(&self, st: &State, now: u64) -> Duration {
        let mut ms = CALM_MS;
        let waits = self.net.iface.is_some() && st.mode(Layer::Tun) != Mode::Rot && self.aside.is_none() && self.warp != Some(Warp::Connected);
        // Beside WARP much is refused, and SKIN HELD should know it soon. A tunnel that stands
        // says by itself when it falls.
        if waits || self.fw_error || self.aside.as_ref().is_some_and(|a| !a.stands()) {
            ms = ms.min(BUSY_MS);
        }
        if let Some((_, deadline)) = st.timer {
            ms = ms.min(deadline.saturating_sub(now).max(1) * 1000);
        }
        Duration::from_millis(ms)
    }
}

/// How often should it have been kicked by now?
fn kicks_due(down_s: u64) -> u32 {
    let last = KICKS_S[KICKS_S.len() - 1];
    KICKS_S.iter().filter(|s| down_s >= **s).count() as u32 + (down_s.saturating_sub(last) / KICK_EVERY_S) as u32
}

/// What SPINE PANIC wants to know: may a program talk? "ready" or "waits", and why. A
/// tunnel that the user has taken down himself (ROT) is nothing to wait for. An exception
/// that goes out without a tunnel opens nothing for the other programs.
fn tunnel_line(now: u64, tun: Mode, warp: Option<Warp>, aside: Option<&Aside>, network: bool) -> String {
    let (word, why) = match (tun, aside, warp) {
        (Mode::Rot, ..) => ("ready", "tunnel taken down by you".to_string()),
        _ if !network => ("waits", "no network".into()),
        (_, Some(a), _) if a.stands() => ("ready", format!("{} connected", a.name)),
        (_, Some(a), _) if a.vpn => ("waits", format!("{} connecting", a.name)),
        (_, Some(a), _) => ("waits", format!("WARP aside for {}", a.name)),
        (_, _, Some(Warp::Connected)) => ("ready", "WARP connected".into()),
        (_, _, Some(Warp::Connecting)) => ("waits", "WARP connecting".into()),
        (_, _, Some(Warp::Disconnected)) => ("waits", "WARP disconnected".into()),
        (_, _, Some(Warp::Missing) | None) => ("waits", "WARP does not answer".into()),
    };
    format!("{now}\t{word}\t{}\n", sys::printable(&why))
}

fn connect() {
    let _ = sys::run("warp-cli", &["--accept-tos", "connect"], 10);
}

fn disconnect() {
    let _ = sys::run("warp-cli", &["--accept-tos", "disconnect"], 10);
}

fn kick() {
    disconnect();
    connect();
}

pub fn run() -> i32 {
    if !sys::is_root() {
        eprintln!("SKIN WATCH must run as root (skin-watch.service)");
        return 1;
    }
    let _ = std::fs::create_dir_all(p(&format!("{}/run", state::DIR)));
    let old = facts::load();
    {
        let _lock = sys::lock_exclusive(&p(&format!("{}/lock", state::DIR)));
        // A fresh boot (/run is empty): everything sealed.
        if !p(&format!("{}/state", state::DIR)).exists() {
            let _ = state::save(&State::default());
            state::log("STARTED, SEALED");
        }
        // First rules from sysfs alone, before NetworkManager (it waits for
        // READY: Before=network-pre.target). No nmcli here: asking
        // NetworkManager now would start it early and wait on ourselves.
        let first = firewall::ruleset(&Plan { st: &state::load(), net: &net::uplinks(), conf: &conf::load(), pass: &Pass::default() });
        if let Err(e) = firewall::apply(&first) {
            state::event("KILLSWITCH FAILED", &format!("firewall rules failed: {e}"), true);
        }
    }
    sys::notify_ready();
    let mut events = Events::open();
    // A restart of the watcher (rebuild) is no new connection.
    let still = old.warp == Some(Warp::Connected);
    let mut w = Watch { book: Book::open(), warp: old.warp, up: if still { old.up } else { 0 }, proto: old.proto, ..Watch::default() };
    w.book.totals = old.held;
    let mut why = Why { net: true, nft: true, file: true };
    loop {
        let start = Instant::now();
        let next = tick(&mut w, why);
        events.again(&w.nests);
        // One change is many messages: gather them, and never run in circles.
        why = events.wait(next);
        if why.any() {
            std::thread::sleep(Duration::from_millis(150).max(Duration::from_millis(400).saturating_sub(start.elapsed())));
            let more = events.wait(Duration::ZERO);
            why = Why { net: why.net || more.net, nft: why.nft || more.nft, file: why.file || more.file };
        }
    }
}

/// Loads the rules if they are not the ones in the kernel.
fn rules(w: &mut Watch, st: &State, conf: &Conf, now: u64) {
    let script = firewall::ruleset(&Plan { st, net: &w.net, conf, pass: &w.pass });
    let there = firewall::list();
    if let Ok(text) = &there {
        w.passed = held::passed(text);
        if w.book.take(text, now) {
            w.book.save();
        }
    }
    if script == w.last_rules && there.is_ok() {
        return;
    }
    match firewall::apply(&script) {
        Ok(()) => {
            w.book.fresh();
            if w.fw_error {
                state::event("KILLSWITCH BACK", "firewall rules loaded again", false);
                state::log("KILLSWITCH BACK");
            }
            w.fw_error = false;
            let _ = sys::write_atomic(&p(&format!("{}/rules", state::DIR)), &script);
            w.last_rules = script;
        }
        Err(e) => {
            if !w.fw_error {
                state::event("KILLSWITCH FAILED", &format!("firewall rules failed: {e}"), true);
                state::log("KILLSWITCH FAILED");
            }
            w.fw_error = true;
        }
    }
}

/// Looks at everything once. Gives how long nothing has to be done.
fn tick(w: &mut Watch, why: Why) -> Duration {
    let _lock = match sys::try_lock_exclusive(&p(&format!("{}/lock", state::DIR))) {
        Ok(Some(l)) => l,
        // A command of SKIN is at work: look again right after it.
        Ok(None) | Err(_) => {
            w.scanned = None;
            return Duration::from_millis(300);
        }
    };

    let now = sys::now();
    let mono = Instant::now();
    let since = |t: Option<Instant>| t.map(|t| mono.saturating_duration_since(t).as_secs());
    let mut st = state::load();

    // 1. Timer of a whole-membrane ROT.
    if let Some((mode, deadline)) = st.timer {
        if now >= deadline {
            // The timer goes last: whatever interrupts this, the next watcher does it again.
            let outcomes = layers::transition(&Layer::ALL, Mode::Seal, &mut st);
            st.timer = None;
            let _ = state::save(&st);
            state::log(&format!("{} EXPIRED, SEALED", mode.name()));
            state::event(&format!("{} EXPIRED ── SEALED", mode.name()), &format!("sealed by itself · {}", layers::summary(&outcomes)), false);
            w.last_rules.clear();
            w.scanned = None;
            return Duration::from_millis(300);
        }
    }

    // SKIN SEAL was interrupted: nothing is open any more that the timer could close.
    if st.timer.is_some() && Layer::ALL.iter().all(|l| st.mode(*l) != Mode::Rot) {
        st.timer = None;
        let _ = state::save(&st);
    }

    // 2. The network, if something has happened there.
    if why.net || why.file || since(w.scanned).is_none_or(|s| s >= SCAN_S) {
        w.net = net::scan();
        let mac = w.net.iface.as_deref().map(net::macs).unwrap_or((None, None));
        w.real_mac = mac.0.is_some() && mac.0 == mac.1;
        w.scanned = Some(mono);
    }
    let n = w.net.clone();
    let conf = conf::load();
    let (entries, mut bad) = except::load(&conf);
    bad.extend(conf.bad.clone());
    let runs = launch::runs();
    w.nests = if except::allowed(&st) { except::nests(&entries) } else { Vec::new() };

    // 3. Firewall follows the state, the network and the exceptions. It comes before WARP
    //    moves: a VPN has its way out before WARP leaves, and nothing else ever gets one.
    w.pass = layers::pass(&st, &n, &entries, &runs);
    let passed = w.passed;
    rules(w, &st, &conf, now);
    let sign: Sign = (n.taker.clone(), n.starting, n.claims.iter().map(|c| format!("{c} {}", net::number(c))).collect());
    let listed: Vec<String> = n.claims.iter().filter(|c| entries.iter().any(|e| matches!(&e.what, What::Interface(n) if n == *c))).cloned().collect();
    let received = net::received(&listed);
    if received != w.received || w.sign != sign || w.changed.is_none() {
        (w.sign, w.changed, w.moved, w.received, w.silent, w.tired) = (sign, Some(mono), Some(mono), received, Some(mono), false);
    } else if w.passed > passed && since(w.changed).is_some_and(|s| s < CHAT_S) {
        w.moved = Some(mono);
    }
    if bad != w.bad {
        if !bad.is_empty() {
            state::event("SETTINGS NOT UNDERSTOOD", &bad.join(" · "), true);
        }
        w.bad = bad;
    }

    // 3b. DNS: no uplink may be a DNS default route (NetworkManager turns it back on with
    //     every reconnect / DHCP renewal). The firewall already holds such queries; this
    //     keeps resolved from asking there and waiting for nothing.
    if st.mode(Layer::Dns) != Mode::Rot && (why.net || why.file || w.scanned == Some(mono)) {
        for i in &n.uplinks {
            if net::dns_default_route(i) == Some(true) {
                let _ = sys::run("resolvectl", &["default-route", i, "false"], 5);
            }
        }
    }

    // 4. A new network.
    let here = (n.iface.clone(), n.ssid.clone());
    if n.iface.is_some() && w.last_net.as_ref() != Some(&here) {
        if w.last_net.is_some() || n.ssid.is_some() {
            if let Some(ssid) = n.ssid.as_ref().filter(|_| !n.known) {
                let lan = if st.mode(Layer::Lan) != Mode::Rot { "LAN isolated" } else { "LAN not isolated" };
                state::event(&format!("UNKNOWN NETWORK ── {}", sys::printable(ssid)), &format!("{lan} · login page? sudo SKIN SEVER, sudo SKIN LOGIN"), false);
            }
        }
        if w.last_net.is_some() {
            state::log(&format!("NETWORK {}", here.0.as_deref().unwrap_or("?")));
        }
        w.last_net = Some(here);
        w.tun_down_since = None;
    }

    // 5. SPINE PANIC.
    if let Some((title, body)) = w.hold(p(PANIC).exists() && !p(PANIC_NET).exists()) {
        state::event(title, body, false);
        state::log(if w.panic { "SPINE PANIC" } else { "SPINE LETS THE INTERNET BACK" });
    }

    // 6. WARP, and who it makes room for.
    let tun = st.mode(Layer::Tun);
    let network = n.iface.is_some();
    let (warp, said) = if tun != Mode::Rot && network { net::warp_said() } else { (Warp::Disconnected, String::new()) };
    let before = w.warp.replace(warp);
    let mut wanted = aside(&st, &n, &entries, &runs, w.tired);
    if let Some(a) = wanted.as_ref().filter(|a| a.trying && since(w.moved).is_some_and(|s| s >= TRY_S)) {
        state::event(&format!("{} DOES NOT CONNECT", a.name.to_uppercase()), &format!("no sign for {TRY_S} s · WARP comes back, and makes room when it tries again"), false);
        w.tired = true;
        wanted = aside(&st, &n, &entries, &runs, true);
    }
    // It stands and has the way, but for a minute nothing came in and no name was answered:
    // nobody is there (WireGuard to a dead server stays up for ever). The first byte that
    // comes in gives it the way back.
    if let Some(a) = wanted.as_ref().filter(|a| a.stands() && w.dns == Some(false) && since(w.silent).is_some_and(|s| s >= TRY_S)) {
        state::event(&format!("{} DOES NOT ANSWER", a.name.to_uppercase()), &format!("nothing came in for {TRY_S} s · WARP comes back, and makes room when it answers"), false);
        w.tired = true;
        wanted = aside(&st, &n, &entries, &runs, true);
    }
    let moves = wanted != w.aside;
    if moves {
        if let Some(old) = gone(w.aside.as_ref(), wanted.as_ref()) {
            let word = if old.trying { "NOT CONNECTED" } else if old.vpn { "DISCONNECTED" } else { "ENDED" };
            state::log(&format!("{} {word}", old.name.to_uppercase()));
            // Another tunnel may come back at once, a program not.
            w.recall = Some(if old.vpn && !w.tired { (mono + Duration::from_secs(BACK_S), old.name.clone()) } else { (mono, String::new()) });
        }
        if let Some(new) = wanted.as_ref().filter(|a| a.vpn) {
            state::log(&format!("{} {}", new.name.to_uppercase(), if new.trying { "CONNECTING" } else { "CONNECTED" }));
        }
        w.aside = wanted;
    }
    let mut next = Duration::MAX;
    // SKIN SEVER by hand has called it back already.
    if w.aside.is_some() || tun != Mode::Sever || !network || warp == Warp::Connected {
        w.recall = None;
    }
    if w.aside.is_some() {
        w.calm();
        if matches!(warp, Warp::Connected | Warp::Connecting) {
            disconnect();
            w.warp = Some(Warp::Disconnected);
        }
    }
    // Before WARP is called, and not while a VPN is at work: that one is to have the way.
    if moves || w.scanned == Some(mono) {
        route::pin(if w.aside.is_none() { route::wanted(tun) } else { route::Pin::Off }, &n, &conf);
    }
    if let Some((at, _)) = w.recall {
        next = at.saturating_duration_since(mono).max(Duration::from_millis(200));
        if mono >= at {
            w.recall = None;
            next = Duration::from_secs(1);
            connect();
        }
    }
    let up = w.warp == Some(Warp::Connected);
    if up && (w.up == 0 || before != Some(Warp::Connected)) {
        w.up = now;
        w.proto = net::warp_protocol();
        // A short outage is no "WARP LOST", but it is not kept secret either.
        match since(w.tun_down_since).filter(|_| !w.tun_lost) {
            Some(s) => state::log(&format!("WARP CONNECTED, WAS GONE {} s", s.max(1))),
            None => state::log("WARP CONNECTED"),
        }
    }
    if !up {
        w.up = 0;
    }
    let _ = sys::write_atomic(&p(&format!("{}/tunnel", state::DIR)), &tunnel_line(now, tun, w.warp, w.aside.as_ref(), network));

    // 7. An outage of the tunnel.
    if !w.panic && tun != Mode::Rot && network && w.aside.is_none() && w.recall.is_none() {
        // After 30 seconds is late (25 Dec 2026: about 40 s without internet). A tunnel that
        // stands is left alone.
        if std::mem::take(&mut w.wake) && !up {
            w.tun_kicks = 1;
            kick();
            state::event("TUNNEL KICKED", "internet is back after SPINE PANIC · disconnected and reconnected WARP", false);
        }
        if up {
            if w.tun_lost {
                state::event("TUNNEL BACK", "WARP back · traffic released", false);
            }
            w.calm();
        } else {
            outage(w, &st, mono, &said);
        }
    } else if !w.panic {
        w.calm();
        w.wake = false;
    }

    // 8. DNS, every 30 s while connected. Not beside a program that has the way for itself.
    let alone = w.aside.as_ref().is_some_and(|a| !a.stands());
    if st.mode(Layer::Dns) == Mode::Rot || !network || alone {
        w.dns = None;
    } else if !w.panic && since(w.last_dns_check).is_none_or(|s| s >= 30) {
        w.last_dns_check = Some(mono);
        let good = net::dnscrypt_active() && net::dns_ok();
        w.dns = Some(good);
        if good {
            if w.dns_lost {
                state::event("DNS BACK", "encrypted DNS answers again", false);
                state::log("DNS BACK");
            }
            w.dns_fails = 0;
            w.dns_lost = false;
        } else {
            w.dns_fails += 1;
            if w.dns_fails >= 2 && !w.dns_lost {
                state::event("DNS LOST", "encrypted DNS does not answer · trying again", true);
                state::log("DNS LOST");
                w.dns_lost = true;
            }
        }
    }

    // 9. KILLSWITCH off by hand. SKIN ROT KS has no timer and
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

    // 10. For the screens, and for the programs that wait in front of the gate.
    Facts {
        time: now,
        iface: n.iface.unwrap_or_default(),
        wifi: n.wifi,
        ssid: n.ssid.unwrap_or_default(),
        known: n.known,
        gateway: n.gw4.or(n.gw6).unwrap_or_default(),
        real_mac: w.real_mac,
        warp: w.warp,
        said,
        proto: w.proto.clone(),
        up: w.up,
        aside: w.aside.as_ref().map(|a| a.name.clone()).or_else(|| w.recall.as_ref().map(|(_, n)| n.clone())).unwrap_or_default(),
        vpn: w.aside.as_ref().is_some_and(Aside::stands),
        trying: match (&w.aside, &w.recall) {
            (Some(a), _) if a.vpn && a.trying => "CONNECTING".into(),
            (None, Some((_, n))) if !n.is_empty() => "GONE".into(),
            _ => String::new(),
        },
        loaded: !w.fw_error,
        dns: w.dns,
        held: w.book.totals,
        panic: w.panic,
        entries: entries.iter().map(|e| word(e, &st, &w.net, w.warp).to_string()).collect(),
        runs: runs.iter().map(|r| (r.unit.clone(), r.name.clone(), !w.fw_error && w.warp != Some(Warp::Connected) && r.group.as_ref().is_some_and(|g| w.pass.groups.contains(g) || w.pass.logins.contains(g)))).collect(),
    }
    .write();
    next.min(w.pause(&st, now))
}

/// WARP is down although it should not be.
fn outage(w: &mut Watch, st: &State, mono: Instant, said: &str) {
    let since = *w.tun_down_since.get_or_insert(mono);
    let down = mono.saturating_duration_since(since).as_secs();
    // Self-heal, less and less often: warp-svc that came up before the
    // network ("Connection failed to start error=NoNetwork") could
    // stay stuck and stop answering warp-cli; a disconnect + connect
    // got it going in 3 s (22 Nov 2026, by hand: SKIN ROT, SKIN SEAL).
    if kicks_due(down) > w.tun_kicks {
        let first = w.tun_kicks == 0;
        w.tun_kicks = kicks_due(down);
        // SEAL knows only WARP. What a VPN has left behind (or an app that goes on trying)
        // keeps the way out, and WARP would never find it.
        if let Some(t) = w.net.taker.clone().filter(|_| st.mode(Layer::Tun) == Mode::Seal) {
            net::vpns_down(&[t]);
        }
        kick();
        if first {
            state::event("TUNNEL KICKED", "WARP down for 30 s · disconnected and reconnected it, and again if that is not enough", false);
        }
    }
    if down >= 15 && !w.tun_lost {
        let body = if st.mode(Layer::Ks) != Mode::Rot {
            format!("WARP lost · traffic held by KILLSWITCH · warp-cli: {said} · without WARP: sudo SKIN ROT TUN KS")
        } else {
            format!("WARP lost · traffic goes out directly (KILLSWITCH is off) · warp-cli: {said}")
        };
        state::event("TUNNEL LOST", &body, true);
        state::log("WARP LOST");
        w.tun_lost = true;
    }
    if down >= 300 && !w.tun_rotting {
        state::event("TUNNEL STILL LOST", "WARP down for 5 min · this network may block WARP · sudo SKIN ROT TUN KS", true);
        w.tun_rotting = true;
    }
}

/// When the kill switch went off by hand (0 = unknown). None while it is
/// armed, and while a whole ROT runs: its timer seals it anyway.
fn ks_off_by_hand(st: &State) -> Option<u64> {
    (st.mode(Layer::Ks) == Mode::Rot && st.timer.is_none()).then(|| st.since[Layer::Ks.index()])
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
        assert_eq!(ks_off_by_hand(&ks(Mode::Sever, 1000, None)), None);
        assert_eq!(ks_off_by_hand(&ks(Mode::Rot, 1000, None)), Some(1000));
        // a whole ROT seals itself when its timer runs out
        assert_eq!(ks_off_by_hand(&ks(Mode::Rot, 1000, Some((Mode::Rot, 2800)))), None);
    }

    #[test]
    fn warp_is_kicked_less_and_less_often() {
        assert_eq!([0, 29, 30, 89, 90, 210, 509, 510, 1110].map(kicks_due), [0, 0, 1, 1, 2, 3, 3, 4, 6]);
    }

    #[test]
    fn spine_hears_ready_only_for_a_tunnel_that_stands() {
        let line = |tun, warp, aside: Option<&Aside>, network| tunnel_line(7, tun, Some(warp), aside, network);
        let (vpn, program) = (Aside::new("proton0", true, false), Aside::new("x", false, false));
        for tun in [Mode::Seal, Mode::Sever] {
            assert_eq!(line(tun, Warp::Connected, None, true), "7\tready\tWARP connected\n");
            for w in [Warp::Connecting, Warp::Disconnected, Warp::Missing] {
                assert!(line(tun, w, None, true).starts_with("7\twaits\tWARP "));
            }
            assert_eq!(line(tun, Warp::Connected, None, false), "7\twaits\tno network\n");
        }
        assert_eq!(line(Mode::Sever, Warp::Disconnected, Some(&vpn), true), "7\tready\tproton0 connected\n");
        assert!(line(Mode::Sever, Warp::Disconnected, Some(&program), true).contains("\twaits\t"), "one program is out, the others are not");
        assert_eq!(line(Mode::Sever, Warp::Disconnected, Some(&Aside::new("proton0", true, true)), true), "7\twaits\tproton0 connecting\n");
        assert!(line(Mode::Rot, Warp::Missing, None, true).contains("\tready\t"));
    }

    #[test]
    fn a_vpn_that_tries_again_is_not_gone() {
        let (up, again, other) = (Aside::new("proton0", true, false), Aside::new("proton0", true, true), Aside::new("wg0", true, false));
        let (some, app) = (Aside::new("VPN", true, true), Aside::new("x", false, false));
        for (old, new) in [(&again, &up), (&up, &again), (&some, &other), (&other, &some)] {
            assert_eq!(gone(Some(old), Some(new)), None, "{old:?} {new:?}");
        }
        assert_eq!(gone(Some(&up), None), Some(&up));
        assert_eq!(gone(Some(&up), Some(&other)), Some(&up));
        assert_eq!(gone(Some(&again), Some(&app)), Some(&again));
        assert_eq!(gone(None, Some(&up)), None);
    }

    #[test]
    fn warp_makes_room_as_soon_as_a_vpn_begins() {
        let one = [Entry { what: What::parse(&["interface", "no-such0"]).unwrap(), nix: false }];
        let two = [one[0].clone(), Entry { what: What::parse(&["interface", "no-such1"]).unwrap(), nix: false }];
        let app = [Entry { what: What::parse(&["app", "x.y"]).unwrap(), nix: false }, Entry { what: What::parse(&["service", "x"]).unwrap(), nix: false }];
        let mut st = State::default();
        let begins = [Net { taker: Some("pvpnksintrf0".into()), ..Net::default() }, Net { starting: true, ..Net::default() }];
        assert!(begins.iter().all(|n| aside(&st, n, &one, &[], false).is_none()), "never in SEAL");
        st.modes[Layer::Tun.index()] = Mode::Sever;
        st.modes[Layer::Ks.index()] = Mode::Sever;
        for n in &begins {
            assert_eq!(aside(&st, n, &one, &[], false), Some(Aside::new("no-such0", true, true)));
            assert_eq!(aside(&st, n, &two, &[], false).unwrap().name, "VPN");
            assert!(aside(&st, n, &app, &[], false).is_none(), "no tunnel on the list");
            assert!(aside(&st, n, &one, &[], true).is_none(), "it gives no sign any more");
        }
        assert!(aside(&st, &Net::default(), &one, &[], false).is_none());
        // It wants to carry the internet, then it does; another one that is not on the list does not count.
        let carries = |claims: &[&str], way: &str| Net { claims: claims.iter().map(|c| c.to_string()).collect(), way: Some(way.into()), ..Net::default() };
        assert_eq!(aside(&st, &carries(&["no-such1"], "CloudflareWARP"), &two, &[], false), Some(Aside::new("no-such1", true, true)));
        assert_eq!(aside(&st, &carries(&["no-such1", "tun5"], "no-such1"), &two, &[], false), Some(Aside::new("no-such1", true, false)));
        assert!(aside(&st, &carries(&["no-such1"], "no-such1"), &two, &[], true).is_none(), "nobody answers through it");
        assert!(aside(&st, &carries(&["tun5"], "tun5"), &two, &[], false).is_none());
    }

    #[test]
    fn it_sleeps_long_only_when_nobody_waits() {
        let mut w = Watch { warp: Some(Warp::Connected), net: Net { iface: Some("wlo1".into()), ..Net::default() }, ..Watch::default() };
        let mut st = State::default();
        assert_eq!(w.pause(&st, 0).as_millis() as u64, CALM_MS);
        st.modes[Layer::Tun.index()] = Mode::Sever;
        st.modes[Layer::Ks.index()] = Mode::Sever;
        w.warp = Some(Warp::Disconnected);
        assert_eq!(w.pause(&st, 0).as_millis() as u64, BUSY_MS);
        w.aside = Some(Aside::new("wg0", true, true));
        assert_eq!(w.pause(&st, 0).as_millis() as u64, BUSY_MS);
        w.aside = Some(Aside::new("wg0", true, false));
        assert_eq!(w.pause(&st, 0).as_millis() as u64, CALM_MS);
        w.aside = None;
        w.warp = Some(Warp::Connected);
        st.timer = Some((Mode::Rot, 105));
        assert_eq!(w.pause(&st, 100).as_secs(), 5);
    }

    #[test]
    fn panic_is_no_outage_and_afterwards_it_counts_from_zero() {
        let mut w = Watch { tun_kicks: 2, tun_lost: true, tun_down_since: Some(Instant::now()), dns_fails: 3, ..Watch::default() };
        assert_eq!(w.hold(true).unwrap().0, "HELD BY SPINE PANIC");
        assert!(w.tun_kicks == 0 && !w.tun_lost && w.tun_down_since.is_none() && w.dns_fails == 0);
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
