//! What SKIN prints. One screen for everything that shows or changes the state: the way
//! from this computer (YOU) down to the INTERNET, one row for each layer in between. Values
//! only, no sentences; the first row that is not green is the one to look at.
//!
//! Everything comes from the state and from what the watcher saw (facts.rs), so it works
//! without root and never starts a program.

use crate::conf;
use crate::facts::{self, Facts};
use crate::guard;
use crate::held;
use crate::model::{Layer, Mode};
use crate::net::Warp;
use crate::paint::{pad, Paint, Role, VERSION};
use crate::state::{self, State};
use crate::sys;

/// From the computer to the internet.
const WAY: [Layer; 5] = [Layer::Id, Layer::Lan, Layer::Dns, Layer::Ks, Layer::Tun];

/// All that a screen is made of, read at one moment.
pub struct View {
    pub st: State,
    pub f: Facts,
    /// Programs that only go through a tunnel in SEVER.
    pub guarded: Vec<String>,
    pub now: u64,
}

pub fn view() -> View {
    View { st: state::load(), f: facts::load(), guarded: conf::load().guarded, now: sys::now() }
}

/// What only the live screen or a moment of waiting can tell.
#[derive(Clone, Debug, Default)]
pub struct Extra {
    pub ping: Option<u32>,
    /// Bytes per second.
    pub down: Option<u64>,
    pub up: Option<u64>,
}

/// One layer now.
struct Row {
    works: bool,
    now: String,
    detail: String,
    held: u64,
}

fn row(l: Layer, v: &View) -> Row {
    let (m, f) = (v.st.mode(l), &v.f);
    let make = |works: bool, now: &str, detail: &str, held: u64| Row { works, now: now.into(), detail: detail.into(), held };
    if !f.fresh() && m != Mode::Rot {
        return make(false, "NOT WATCHED", "WATCHER DOWN", 0);
    }
    let network = !f.iface.is_empty();
    match (l, m) {
        (Layer::Id, Mode::Rot) => make(true, if f.real_mac { "REAL" } else { "MASKED" }, "HOSTNAME SENT", 0),
        (Layer::Id, _) if f.real_mac => make(false, "REAL MAC", "HOSTNAME HIDDEN", 0),
        (Layer::Id, _) => make(true, "MASKED", "HOSTNAME HIDDEN", 0),
        (Layer::Lan, Mode::Rot) => make(true, "OPEN", "", f.held.lan),
        (Layer::Lan, Mode::Sever) => make(true, "OPEN", if v.guarded.is_empty() { "" } else { "GUARDED: GATEWAY" }, f.held.lan),
        (Layer::Lan, _) if f.known => make(true, "OPEN", "KNOWN NETWORK", f.held.lan),
        (Layer::Lan, _) => make(true, "GATEWAY ONLY", &f.gateway, f.held.lan),
        (Layer::Dns, Mode::Rot) => make(true, "PLAIN", "NETWORK", f.held.dns),
        (Layer::Dns, _) if f.dns == Some(false) && network && !f.panic => make(false, "NO ANSWER", "dnscrypt", f.held.dns),
        (Layer::Dns, _) => make(true, "ENCRYPTED", "dnscrypt", f.held.dns),
        (Layer::Ks, _) if !f.loaded => make(false, "NOT LOADED", "sudo SKIN SEAL KS", f.held.ks),
        (Layer::Ks, Mode::Rot) => make(true, "OFF", "", f.held.ks),
        (Layer::Ks, Mode::Seal) => make(true, "ARMED", "TUNNEL ONLY", f.held.ks),
        (Layer::Ks, Mode::Sever) if !f.unguarded.is_empty() => make(false, "NOT GUARDED", &f.unguarded.join(" ").to_uppercase(), f.held.ks),
        (Layer::Ks, Mode::Sever) if v.guarded.is_empty() => make(true, "OPEN", "NOBODY GUARDED", f.held.ks),
        (Layer::Ks, Mode::Sever) => make(true, "GUARDED ONLY", &format!("{} PROGRAMS", v.guarded.len()), f.held.ks),
        (Layer::Tun, Mode::Rot) => make(true, "OFF", "", 0),
        (Layer::Tun, Mode::Sever) if !network => make(true, "NO NETWORK", "", 0),
        (Layer::Tun, Mode::Sever) if f.tunnel.is_empty() => make(true, "NO TUNNEL", "WARP OFF", 0),
        (Layer::Tun, Mode::Sever) => make(true, &f.tunnel.to_uppercase(), if f.warp == Some(Warp::Connected) { "" } else { "WARP OFF" }, 0),
        (Layer::Tun, _) => match f.warp {
            Some(Warp::Connected) => {
                let name = if f.proto.is_empty() { "WARP".into() } else { format!("WARP · {}", f.proto) };
                make(true, &name, &format!("UP {}", sys::duration(v.now.saturating_sub(f.up))), 0)
            }
            _ if !network => make(false, "NO NETWORK", "", 0),
            w => make(false, w.map(Warp::word).unwrap_or("NO ANSWER"), if f.panic { "SPINE PANIC" } else { "" }, 0),
        },
    }
}

/// Does something reach the internet, and through what? (word, role)
fn internet(v: &View) -> (&'static str, Role) {
    let f = &v.f;
    let sealed = v.st.mode(Layer::Ks) == Mode::Seal;
    if f.panic {
        return ("CUT BY SPINE PANIC", Role::Bad);
    }
    if !f.fresh() {
        return ("UNKNOWN", Role::Bad);
    }
    if f.iface.is_empty() {
        return ("CLOSED", Role::Bad);
    }
    match v.st.mode(Layer::Tun) {
        Mode::Seal if f.warp == Some(Warp::Connected) => ("OPEN", Role::Good),
        Mode::Sever | Mode::Rot if !f.tunnel.is_empty() && (!sealed || f.tunnel == conf::load().tunnel) => {
            // It has the way, and nobody answers through it.
            if f.dns == Some(false) { ("NO ANSWER", Role::Warn) } else { ("OPEN", Role::Good) }
        }
        _ if sealed => ("CLOSED", Role::Bad),
        _ => ("OPEN, REAL ADDRESS", Role::Bad),
    }
}

/// The guarded programs while the others are free: (word, role).
fn guarded(v: &View) -> Option<(&'static str, Role)> {
    if v.guarded.is_empty() || !guard::counts(&v.st) || v.st.mode(Layer::Ks) != Mode::Sever {
        return None;
    }
    Some(match () {
        _ if v.f.panic || !v.f.fresh() => ("UNKNOWN", Role::Bad),
        _ if !v.f.unguarded.is_empty() => ("NOT GUARDED", Role::Bad),
        _ if v.f.tunnel.is_empty() => ("CLOSED, NO TUNNEL", Role::Warn),
        _ => ("OPEN", Role::Good),
    })
}

/// The word at the top. Asked for SEAL is not sealed yet: until 0.2.4 it said SEALED above
/// a tunnel that was down.
fn headline(st: &State, broken: &[Layer]) -> (String, Role) {
    let rot = Layer::ALL.iter().any(|l| st.mode(*l) == Mode::Rot);
    let (word, role) = match st.whole() {
        Some(Mode::Seal) if !broken.is_empty() => return ("NOT SEALED".into(), Role::Bad),
        Some(m) => (m.state_word(), Paint::mode_role(m)),
        None => ("CUSTOM", if rot { Role::Bad } else { Role::Warn }),
    };
    match broken.first() {
        Some(l) => (format!("{word}, {} BROKEN", l.name()), Role::Bad),
        None => (word.into(), role),
    }
}

/// " STATE    : SEALED            NETWORK : enp4s0"
fn pair(pt: &Paint, a: (&str, &str, Role), b: (&str, &str, Role)) -> String {
    let one = |(k, v, role): (&str, &str, Role), w: usize| format!("{} {}", pt.c(Role::Dim, &format!("{k:<9}:")), pt.c(role, &if w == 0 { v.to_string() } else { pad(v, w) }));
    if b.0.is_empty() { format!(" {}", one(a, 0)) } else { format!(" {} {}", one(a, 27), one(b, 0)) }
}

fn since(t: u64) -> String {
    if t == 0 { "BOOT".into() } else { format!("{} {}", sys::day(t), sys::clock(t)).trim().to_string() }
}

fn speed(n: Option<u64>) -> String {
    match n {
        None => "-".into(),
        Some(n) if n >= 1_000_000 => format!("{:.1} MB/s", n as f64 / 1e6),
        Some(n) => format!("{} KB/s", n / 1000),
    }
}

/// The way. The last line is the internet.
fn way(pt: &Paint, v: &View) -> Vec<String> {
    let rows: Vec<(Layer, Row)> = WAY.into_iter().map(|l| (l, row(l, v))).collect();
    let tunnel_down = !rows[4].1.works;
    let role = match v.st.whole() {
        _ if tunnel_down => Role::Bad,
        Some(m) => Paint::mode_role(m),
        None => Role::Warn,
    };
    let mut out = vec![format!(" {}", pt.c(Role::Strong, "YOU"))];
    out.push(format!("  {}  {}", pt.c(role, "│"), pt.c(Role::Dim, &format!("{:<12} {:<6} {:<18} {:<18} {:>5}", "LAYER", "MODE", "NOW", "DETAIL", "HELD"))));
    for (l, r) in &rows {
        let m = v.st.mode(*l);
        let role = if r.works { Paint::mode_role(m) } else { Role::Bad };
        let mark = if r.works && m == Mode::Seal { "●" } else { "✖" };
        let held = if r.held == 0 { "-".to_string() } else { r.held.to_string() };
        let now = if r.works { Role::Plain } else { Role::Bad };
        out.push(format!(
            "  {}  {} {} {} {} {}",
            pt.c(role, mark),
            pt.c(Role::Strong, &pad(l.name(), 12)),
            pt.c(role, &pad(m.name(), 6)),
            pt.c(now, &pad(&r.now, 18)),
            pt.c(Role::Plain, &pad(&r.detail, 18)),
            pt.c(if r.held == 0 { Role::Dim } else { Role::Warn }, &format!("{held:>5}"))
        ));
    }
    // Dotted: not all layers are in the same mode.
    out.push(format!("  {}", pt.c(role, if v.st.whole().is_some() { "│" } else { "┊" })));
    let (word, role) = internet(v);
    out.push(format!(" {} {} {}", pt.c(Role::Strong, "INTERNET"), pt.c(Role::Dim, ":"), pt.c(role, word)));
    if let Some((word, role)) = guarded(v) {
        out.push(format!(" {} {} {}  {}", pt.c(Role::Strong, "GUARDED "), pt.c(Role::Dim, ":"), pt.c(role, word), pt.c(Role::Plain, &v.guarded.join(", ").to_uppercase())));
    }
    out
}

fn log_rows(pt: &Paint, most: usize) -> Vec<String> {
    state::log_lines(most).iter().map(|(t, what)| {
        let at = format!("{:>6} {}", sys::day(*t), sys::clock(*t));
        format!(" {}   {}", pt.c(Role::Dim, at.trim_start()), pt.c(Role::Plain, what))
    }).collect()
}

/// The main screen without its title.
pub fn body(pt: &Paint, v: &View, extra: &Extra, live: bool, log: usize) -> Vec<String> {
    let broken: Vec<Layer> = WAY.into_iter().filter(|l| !row(*l, v).works).collect();
    let (word, role) = headline(&v.st, &broken);
    let network = match (v.f.iface.as_str(), v.f.ssid.as_str()) {
        ("", _) => "NONE".to_string(),
        (i, "") => i.to_string(),
        (i, s) => format!("{i} · {s}"),
    };
    let ping = extra.ping.map(|p| format!("{p} ms")).unwrap_or_else(|| "-".into());
    let mut out = vec![
        pair(pt, ("STATE", &word, role), ("NETWORK", &network, Role::Plain)),
        pair(pt, ("SINCE", &since(v.st.since.iter().copied().max().unwrap_or(0)), Role::Plain), ("PING", &ping, Role::Plain)),
    ];
    if live {
        out.push(pair(pt, ("DOWN", &speed(extra.down), Role::Plain), ("UP", &speed(extra.up), Role::Plain)));
    }
    if let Some((_, deadline)) = v.st.timer {
        out.push(pair(pt, ("SEALS IN", &sys::duration(deadline.saturating_sub(v.now)), Role::Bad), ("", "", Role::Plain)));
    }
    out.push(String::new());
    out.extend(way(pt, v));
    let log = log_rows(pt, log);
    if !log.is_empty() {
        out.push(String::new());
        out.extend(log);
    }
    out
}

pub fn title(pt: &Paint, page: &str) -> String {
    if page.is_empty() { format!(" {}", pt.c(Role::Title, "SKIN")) } else { format!(" {} {} {}", pt.c(Role::Title, "SKIN"), pt.c(Role::Dim, ">"), pt.c(Role::Strong, page)) }
}

/// SKIN: at least the ping is worth a moment.
pub fn status(pt: &Paint) -> String {
    let v = view();
    let extra = Extra { ping: if internet(&v).0.starts_with("OPEN") { crate::net::ping() } else { None }, ..Extra::default() };
    let mut out = vec![title(pt, ""), String::new()];
    out.extend(body(pt, &v, &extra, false, 3));
    out.join("\n")
}

/// The three modes of one layer: what each lets through.
fn table(l: Layer) -> ([&'static str; 3], [[&'static str; 3]; 3]) {
    match l {
        Layer::Dns => (["ENCRYPTED", "PLAIN: SYSTEM", "PLAIN: OWN DNS"], [["OPEN", "CLOSED", "CLOSED"], ["OPEN", "CLOSED", "OPEN"], ["OFF", "OPEN", "OPEN"]]),
        Layer::Tun => (["WARP", "OTHER TUNNELS", ""], [["ON", "CLOSED", ""], ["OFF", "FREE", ""], ["OFF", "FREE", ""]]),
        Layer::Ks => (["TUNNEL", "OUTSIDE: GUARDED", "OUTSIDE: OTHERS"], [["WARP", "CLOSED", "CLOSED"], ["ANY", "CLOSED", "OPEN"], ["ANY", "OPEN", "OPEN"]]),
        Layer::Lan => (["GATEWAY", "DEVICES: GUARDED", "DEVICES: OTHERS"], [["OPEN", "KNOWN NETWORK", "KNOWN NETWORK"], ["OPEN", "KNOWN NETWORK", "OPEN"], ["OPEN", "OPEN", "OPEN"]]),
        Layer::Id => (["MAC", "HOSTNAME", ""], [["MASKED", "HIDDEN", ""], ["MASKED", "HIDDEN", ""], ["REAL", "SENT", ""]]),
    }
}

/// SKIN KS
pub fn layer(pt: &Paint, v: &View, l: Layer) -> Vec<String> {
    let (m, r) = (v.st.mode(l), row(l, v));
    let role = if r.works { Paint::mode_role(m) } else { Role::Bad };
    let mut out = vec![
        pair(pt, ("MODE", m.name(), role), ("HELD", &r.held.to_string(), Role::Plain)),
        pair(pt, ("NOW", &r.now, if r.works { Role::Plain } else { Role::Bad }), ("SINCE", &since(v.st.since[l.index()]), Role::Plain)),
    ];
    let mut more: Vec<(&str, String)> = Vec::new();
    match l {
        Layer::Tun => {
            more.push(("WARP SAYS", if v.f.said.is_empty() { "-".into() } else { v.f.said.clone() }));
            more.push(("SEEN", format!("{} AGO", sys::duration(v.now.saturating_sub(v.f.time)))));
        }
        Layer::Ks => {
            more.push(("GUARDED", if v.guarded.is_empty() { "-".into() } else { v.guarded.join(", ") }));
            more.push(("RULES", format!("sudo nft list table {}", crate::firewall::TABLE)));
        }
        Layer::Lan => {
            more.push(("GATEWAY", if v.f.gateway.is_empty() { "-".into() } else { v.f.gateway.clone() }));
            let known: Vec<String> = state::known_networks().iter().map(|s| sys::printable(s)).collect();
            more.push(("KNOWN", if known.is_empty() { "-".into() } else { known.join(", ") }));
        }
        Layer::Id => {
            let mac = sys::read(&sys::p(&format!("/sys/class/net/{}/address", v.f.iface))).filter(|_| !v.f.iface.is_empty());
            more.push(("MAC", mac.unwrap_or_else(|| "-".into())));
        }
        Layer::Dns => {
            let list: Vec<String> = conf::load().dns.iter().filter(|c| !c.v6).map(ToString::to_string).collect();
            more.push(("SERVERS", if list.is_empty() { "-".into() } else { list.join(", ") }));
        }
    }
    if matches!(l, Layer::Ks | Layer::Dns) {
        more.extend(conf::load().bad.into_iter().map(|b| ("BAD LINE", sys::printable(&b))));
    }
    out.extend(more.iter().map(|(k, t)| pair(pt, (k, t, Role::Plain), ("", "", Role::Plain))));
    out.push(String::new());
    let (head, rows) = table(l);
    out.push(format!(" {}", pt.c(Role::Dim, format!("{:<9}{:<19}{:<19}{}", "MODE", head[0], head[1], head[2]).trim_end())));
    for (mode, cells) in Mode::ALL.into_iter().zip(rows) {
        let line = format!("{:<19}{:<19}{}", cells[0], cells[1], cells[2]);
        out.push(format!(" {}{}", pt.c(Paint::mode_role(mode), &pad(mode.name(), 9)), pt.c(if mode == m { Role::Strong } else { Role::Dim }, line.trim_end())));
    }
    out
}

/// SKIN LOG
pub fn log(pt: &Paint, most: usize) -> Vec<String> {
    let rows = log_rows(pt, most);
    if rows.is_empty() { vec![format!(" {}", pt.c(Role::Dim, "NOTHING YET"))] } else { rows }
}

fn head(pt: &Paint, cols: &[(&str, usize)]) -> String {
    let line: String = cols.iter().map(|(t, w)| pad(t, *w)).collect();
    format!(" {}", pt.c(Role::Dim, line.trim_end()))
}

/// SKIN HELD
pub fn held(pt: &Paint, most: usize) -> Vec<String> {
    let mut list = held::load();
    list.sort_by(|a, b| b.last.cmp(&a.last).then(b.number.cmp(&a.number)));
    let mut out = vec![head(pt, &[("#", 5), ("TO", 40), ("PORT", 11), ("FROM", 12), ("COUNT", 8), ("LAST", 0)])];
    for h in list.iter().take(most) {
        out.push(format!(
            " {}{}{}{}{}{}",
            pt.c(Role::Dim, &pad(&h.number.to_string(), 5)),
            pt.c(Role::Strong, &pad(&h.ip, 40)),
            pad(&format!("{} {}", h.proto.to_uppercase(), h.port), 11),
            pad(&sys::user_name(h.uid), 12),
            pt.c(Role::Warn, &pad(&h.packets.to_string(), 8)),
            pt.c(Role::Dim, &since(h.last))
        ));
    }
    if out.len() == 1 {
        out.push(format!(" {}", pt.c(Role::Dim, "NOTHING")));
    }
    out
}

pub fn help(pt: &Paint) -> Vec<String> {
    let rows = [
        ("SKIN", "state"),
        ("SKIN <LAYER>", "one layer: ID LAN DNS KS TUN"),
        ("SKIN LIVE", "the same screen, live"),
        ("SKIN LOG", "what happened"),
        ("SKIN HELD", "what was refused"),
        ("", ""),
        ("sudo SKIN SEAL [LAYERS]", "closed"),
        ("sudo SKIN SEVER [LAYERS]", "WARP off, VPNs and tools free"),
        ("sudo SKIN ROT [LAYERS]", "open; all layers: 30:00"),
        ("", ""),
        ("sudo SKIN ROT KS", "in SEVER: guarded programs free too"),
        ("sudo SKIN LOGIN", "in SEVER: login page of a cafe, 10:00"),
        ("", ""),
        ("sudo SKIN TRUST | DISTRUST", "this Wi-Fi: LAN open"),
    ];
    let mut out = vec![format!(" {} {}", pt.c(Role::Dim, "VERSION"), VERSION), String::new()];
    out.extend(rows.iter().map(|(cmd, what)| format!(" {}  {}", pt.c(Role::Strong, &pad(cmd, 28)), pt.c(Role::Dim, what)).trim_end().to_string()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::held::Totals;

    fn at(modes: &[(Layer, Mode)]) -> View {
        let mut st = State::default();
        modes.iter().for_each(|(l, m)| st.modes[l.index()] = *m);
        let f = Facts { time: sys::now(), iface: "enp4s0".into(), gateway: "192.168.1.1".into(), warp: Some(Warp::Connected), proto: "MASQUE".into(), up: sys::now() - 308, loaded: true, dns: Some(true), held: Totals { ks: 12, lan: 3, dns: 0 }, ..Facts::default() };
        View { st, f, guarded: vec!["firefox".into(), "qbittorrent".into()], now: sys::now() }
    }

    fn text(v: &View) -> String {
        body(&Paint::plain(), v, &Extra::default(), false, 0).join("\n")
    }

    #[test]
    fn sealed_and_everything_works() {
        let t = text(&at(&[]));
        assert!(t.contains("STATE    : SEALED ") && t.contains("INTERNET : OPEN") && !t.contains('✖') && !t.contains('┊'), "{t}");
        assert!(t.contains("●  KILLSWITCH   SEAL   ARMED              TUNNEL ONLY           12"), "{t}");
        assert!(t.contains("WARP · MASQUE      UP 05:08"), "{t}");
    }

    #[test]
    fn dotted_only_when_the_layers_differ() {
        for (l, dotted) in [(&[(Layer::Tun, Mode::Sever)][..], true), (&Layer::ALL.map(|l| (l, Mode::Sever)), false), (&Layer::ALL.map(|l| (l, Mode::Rot)), false)] {
            let t = text(&at(l));
            assert_eq!(t.contains('┊'), dotted, "{t}");
            assert!(t.contains("✖  TUNNEL"), "{t}");
        }
    }

    #[test]
    fn a_broken_layer_is_never_called_sealed() {
        let mut v = at(&[]);
        v.f.warp = Some(Warp::Disconnected);
        let t = text(&v);
        assert!(t.contains("NOT SEALED") && t.contains("✖  TUNNEL       SEAL   DISCONNECTED") && t.contains("INTERNET : CLOSED"), "{t}");
        let mut v = at(&Layer::ALL.map(|l| (l, Mode::Sever)));
        v.f.loaded = false;
        assert!(text(&v).contains("SEVERED, KILLSWITCH BROKEN"));
        // The watcher is dead: nothing is claimed.
        let mut v = at(&[]);
        v.f.time -= 100;
        assert!(text(&v).contains("NOT SEALED") && !text(&v).contains('●') && text(&v).contains("INTERNET : UNKNOWN"));
    }

    #[test]
    fn the_internet_is_what_really_is() {
        let word = |v: &View| internet(v).0;
        assert_eq!(word(&at(&[(Layer::Tun, Mode::Rot)])), "CLOSED", "no tunnel, and the kill switch holds");
        assert_eq!(word(&at(&[(Layer::Tun, Mode::Rot), (Layer::Ks, Mode::Rot)])), "OPEN, REAL ADDRESS");
        let mut v = at(&Layer::ALL.map(|l| (l, Mode::Sever)));
        v.f.warp = Some(Warp::Disconnected);
        let t = text(&v);
        assert!(t.contains("NO TUNNEL          WARP OFF") && t.contains("INTERNET : OPEN, REAL ADDRESS") && t.contains("GUARDED  : CLOSED, NO TUNNEL  FIREFOX, QBITTORRENT") && !t.contains("BROKEN"), "{t}");
        v.f.tunnel = "proton0".into();
        let t = text(&v);
        assert!(t.contains("PROTON0            WARP OFF") && t.contains("INTERNET : OPEN\n") && t.contains("GUARDED  : OPEN  FIREFOX"), "{t}");
        v.f.unguarded = vec!["firefox".into()];
        assert!(text(&v).contains("SEVERED, KILLSWITCH BROKEN") && text(&v).contains("GUARDED  : NOT GUARDED"));
        v.f.panic = true;
        assert_eq!(word(&v), "CUT BY SPINE PANIC");
        assert!(guarded(&at(&[])).is_none() && !text(&at(&[])).contains("GUARDED"), "SEAL holds everybody");
        // programs.skin.guarded = { }
        let mut v = at(&Layer::ALL.map(|l| (l, Mode::Sever)));
        v.guarded.clear();
        let t = text(&v);
        assert!(t.contains("OPEN               NOBODY GUARDED") && !t.contains("GUARDED  :") && !t.contains("GATEWAY") && !t.contains("BROKEN"), "{t}");
    }

    #[test]
    fn every_page_has_all_three_modes() {
        for l in Layer::ALL {
            let t = layer(&Paint::plain(), &at(&[]), l).join("\n");
            assert!(["\n SEAL ", "\n SEVER ", "\n ROT "].iter().all(|m| t.contains(m)), "{t}");
        }
    }
}
