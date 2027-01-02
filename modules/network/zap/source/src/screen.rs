//! What ZAP prints. Made like the screen of SKIN: from this computer (YOU) down to the
//! INTERNET, one row for each site of the book. Values only; it works without root.

use crate::book::{self, Entry, FEW, WARP};
use crate::paint::{pad, Paint, Role, VERSION};
use crate::learn;
use crate::run;
use crate::skin::{self, Skin};
use crate::sys;
use crate::warp;

/// All that a screen is made of, read at one moment.
pub struct View {
    pub on: Option<u64>,
    pub book: Vec<Entry>,
    pub skin: Skin,
    /// ZAP is on to hold WARP open, not for the sites.
    pub warp: bool,
    /// It was ZAP who took SKIN out of SEAL.
    pub severed: bool,
    /// How many names it has learned. None: it cannot learn, the file is missing.
    pub learned: Option<usize>,
}

pub fn view() -> View {
    View { on: run::active(), book: book::load(), skin: skin::load(), warp: warp::borrowed(), severed: skin::severed(), learned: learn::names().map(|n| n.len()) }
}

fn when(t: u64) -> String {
    if t == 0 { "-".into() } else { format!("{} {}", sys::day(t), sys::clock(t)).trim().to_string() }
}

/// " STATE    : ON                 NETWORK : enp4s0"
fn pair(pt: &Paint, a: (&str, &str, Role), b: (&str, &str, Role)) -> String {
    let one = |(k, v, role): (&str, &str, Role), w: usize| format!("{} {}", pt.c(Role::Dim, &format!("{k:<9}:")), pt.c(role, &if w == 0 { v.to_string() } else { pad(v, w) }));
    if b.0.is_empty() { format!(" {}", one(a, 0)) } else { format!(" {} {}", one(a, 27), one(b, 0)) }
}

pub fn title(pt: &Paint, page: &str) -> String {
    if page.is_empty() { format!(" {}", pt.c(Role::Title, "ZAP")) } else { format!(" {} {} {}", pt.c(Role::Title, "ZAP"), pt.c(Role::Dim, ">"), pt.c(Role::Strong, page)) }
}

fn site(pt: &Paint, e: &Entry, v: &View) -> String {
    let on = v.on.is_some();
    let (mark, role, word) = match (on, v.warp, e.name == WARP) {
        (true, true, true) if v.skin.on_warp() => ("●", Role::Good, "CONNECTED"),
        (true, true, true) => ("✖", Role::Bad, "DOWN"),
        (true, true, false) if v.skin.on_warp() => ("●", Role::Good, "THROUGH WARP"),
        (true, true, false) => ("○", Role::Dim, "WAITS"),
        (true, false, true) | (false, ..) => ("○", Role::Dim, "OFF"),
        _ => match e.opens {
            Some(true) => ("●", Role::Good, "OPENS"),
            Some(false) => ("✖", Role::Bad, "CLOSED"),
            None => ("●", Role::Warn, "NOT CHECKED"),
        },
    };
    let n = e.strategies.len();
    let name = if e.name == WARP { "WARP" } else { &e.name };
    format!(
        "  {}  {} {} {} {}",
        pt.c(role, mark),
        pt.c(Role::Strong, &pad(name, 30)),
        pt.c(if n < FEW { Role::Warn } else { Role::Plain }, &pad(&n.to_string(), 6)),
        pt.c(if on { role } else { Role::Dim }, &pad(word, 13)),
        pt.c(Role::Dim, &when(e.checked))
    )
}

/// The names that stand in no book. While WARP carries everything there is nothing to learn.
fn others(pt: &Paint, v: &View) -> String {
    let (mark, role, word) = match (v.on, v.warp) {
        _ if v.learned.is_none() && !v.warp => ("✖", Role::Warn, "CANNOT LEARN"),
        (Some(_), false) if v.skin.in_the_way().is_none() => ("●", Role::Good, "LEARNS"),
        (Some(_), false) => ("○", Role::Dim, "WAITS"),
        (Some(_), true) if v.skin.on_warp() => ("●", Role::Good, "THROUGH WARP"),
        _ => ("○", Role::Dim, "OFF"),
    };
    format!("  {}  {} {} {}", pt.c(role, mark), pt.c(Role::Strong, &pad("ALL OTHERS", 30)), pad(&v.learned.map_or("-".into(), |n| n.to_string()), 6), pt.c(role, word))
}

/// The main screen without its title.
pub fn body(pt: &Paint, v: &View) -> Vec<String> {
    let way = v.skin.in_the_way();
    let up = v.skin.on_warp();
    let (word, role) = match (v.on, v.warp, &way) {
        // It was not switched off with ZAP OFF, so the settings of WARP are not back.
        (None, true, _) => ("ENDED, NOW: sudo ZAP OFF", Role::Bad),
        (None, ..) => ("OFF", Role::Dim),
        (Some(_), true, _) if up => ("ON, FOR WARP", Role::Good),
        (Some(_), true, _) => ("ON, WARP IS DOWN", Role::Bad),
        (Some(_), _, Some(_)) => ("ON, WITHOUT EFFECT", Role::Warn),
        (Some(_), _, None) => ("ON", Role::Good),
    };
    let works = v.on.is_some() && if v.warp { up } else { way.is_none() };
    let network = match (v.skin.iface.as_str(), v.skin.ssid.as_str()) {
        ("", _) => "-".to_string(),
        (i, "") => i.to_string(),
        (i, s) => format!("{i} · {s}"),
    };
    let mode = match v.skin.mode.as_str() {
        _ if !v.skin.there => "-",
        "SEVER" if v.severed => "SEVER, BY ZAP",
        m => m,
    };
    let mut out = vec![
        pair(pt, ("STATE", word, role), ("NETWORK", &network, Role::Plain)),
        pair(pt, ("SINCE", &v.on.map_or("-".into(), when), Role::Plain), ("SKIN", mode, Role::Plain)),
        String::new(),
        format!(" {}", pt.c(Role::Strong, "YOU")),
    ];
    let line = if works { Role::Good } else { Role::Dim };
    if v.book.is_empty() && v.on.is_none() && v.learned.unwrap_or(0) == 0 {
        out.push(format!("  {}  {}", pt.c(line, "│"), pt.c(Role::Dim, "NOTHING YET: sudo ZAP FIND WARP, OR sudo ZAP ON SITES")));
    } else {
        out.push(format!("  {}  {}", pt.c(line, "│"), pt.c(Role::Dim, &format!("{:<30} {:<6} {:<13} {}", "SITE", "BOOK", "NOW", "CHECKED"))));
        out.extend(v.book.iter().map(|e| site(pt, e, v)));
        out.push(others(pt, v));
        out.push(format!("  {}", pt.c(line, "│")));
    }
    let end = |name: &str, role: Role, text: &str, more: &str| format!(" {} {} {}{}", pt.c(Role::Strong, name), pt.c(Role::Dim, ":"), pt.c(role, text), if more.is_empty() { String::new() } else { format!("  {more}") });
    let blocked = v.skin.blocked();
    out.push(match &way {
        Some(why) if v.on.is_some() && !v.warp => end("INTERNET", Role::Warn, why, ""),
        _ if up => end("INTERNET", Role::Good, "THROUGH WARP", ""),
        Some(_) if v.skin.sealed() && blocked.is_none() => end("INTERNET", Role::Bad, "CLOSED UNTIL WARP CONNECTS", ""),
        Some(why) => end("INTERNET", Role::Warn, blocked.as_ref().unwrap_or(why), ""),
        None => end("INTERNET", Role::Warn, "OPEN, REAL ADDRESS", ""),
    });
    if !v.skin.held().is_empty() {
        out.push(end("GUARDED ", Role::Warn, "HELD BY SKIN", &v.skin.held().join(", ").to_uppercase()));
    }
    out
}

pub fn status(pt: &Paint) -> String {
    format!("{}\n\n{}", title(pt, ""), body(pt, &view()).join("\n"))
}

/// ZAP BOOK [site]: every strategy.
pub fn book(pt: &Paint, only: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    for e in book::load().iter().filter(|e| only.is_none_or(|n| n == e.name)) {
        if !out.is_empty() {
            out.push(String::new());
        }
        out.push(format!(" {}  {}", pt.c(Role::Strong, if e.name == WARP { "WARP" } else { &e.name }), pt.c(Role::Dim, &format!("FOUND {}", when(e.found)))));
        out.extend(list(pt, &e.strategies));
    }
    if out.is_empty() { vec![format!(" {}", pt.c(Role::Dim, "NOTHING IN THE BOOK"))] } else { out }
}

/// ZAP LEARNED: every name, by what is at its end, so that those of one site stand together.
pub fn learned(pt: &Paint) -> Vec<String> {
    let mut all = learn::names().unwrap_or_default();
    all.sort_by_key(|n| n.split('.').rev().map(String::from).collect::<Vec<_>>());
    if all.is_empty() { vec![format!(" {}", pt.c(Role::Dim, "NOTHING LEARNED YET"))] } else { all.iter().map(|n| format!("  {}  {n}", pt.c(Role::Good, "●"))).collect() }
}

pub fn list(pt: &Paint, all: &[book::Strategy]) -> Vec<String> {
    all.iter().enumerate().map(|(i, s)| format!("  {}  {}", pt.c(Role::Good, &(i + 1).to_string()), s.short())).collect()
}

pub fn help(pt: &Paint) -> Vec<String> {
    let rows = [
        ("ZAP", "state"),
        ("ZAP LIVE", "the same screen, live, with a line for commands"),
        ("ZAP BOOK [SITE]", "the strategies"),
        ("ZAP LEARNED", "the blocked names it has found out by itself"),
        ("sudo ZAP FIND WARP", "looks how WARP gets through this network; SKIN stays in SEAL"),
        ("sudo ZAP FIND <LINK>", "3 to 7 strategies for one site; SEVER only while it looks"),
        ("sudo ZAP FIND <LINK> DEEP", "the whole catalogue of blockcheck2, can take hours"),
        ("sudo ZAP ON", "WARP if it is in the book, otherwise the sites (SEVER)"),
        ("sudo ZAP ON SITES", "everything that is blocked, with the real address (SEVER)"),
        ("sudo ZAP OFF", "nothing is changed any more, back to SEAL"),
        ("sudo ZAP DROP <SITE>", "takes a site (or WARP) out of the book, and what was learned of it"),
        ("sudo ZAP DROP LEARNED", "forgets everything it has learned; the book stays"),
        ("sudo ZAP REPORT", "what does this network block, and how?"),
    ];
    let mut out: Vec<String> = rows.iter().map(|(c, t)| format!(" {} {}", pt.c(Role::Strong, &pad(c, 28)), pt.c(Role::Dim, t))).collect();
    out.push(String::new());
    out.push(format!(" {}", pt.c(Role::Dim, &format!("ZAP-{VERSION}   THROUGH WARP: HIDDEN LIKE ALWAYS. THE SITES ALONE: REAL ADDRESS"))));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::book::Strategy;

    fn v(on: Option<u64>, ks: &str, opens: Option<bool>) -> View {
        let skin = Skin { there: true, fresh: true, iface: "enp4s0".into(), mode: ks.into(), ks: ks.into(), guarded: vec!["firefox".into()], ..Skin::default() };
        let s = Strategy::parse("--lua-desync=multisplit:pos=1").unwrap();
        View { on, skin, warp: false, severed: false, learned: Some(0), book: vec![Entry { name: "example.org".into(), host: "example.org".into(), found: 1, checked: 0, opens, strategies: vec![s] }] }
    }

    #[test]
    fn it_says_what_is_and_not_what_was_asked_for() {
        let text = |view: View| body(&Paint::plain(), &view).join("\n");
        let on = text(v(Some(5), "SEVER", Some(true)));
        assert!(on.contains("STATE    : ON ") && on.contains("●  example.org") && on.contains("OPENS") && on.contains("HELD BY SKIN  FIREFOX"), "{on}");
        let sealed = text(v(Some(5), "SEAL", Some(true)));
        assert!(sealed.contains("ON, WITHOUT EFFECT") && sealed.contains("sudo ZAP ON") && !sealed.contains("HELD BY SKIN"), "{sealed}");
        assert!(text(v(Some(5), "ROT", Some(false))).contains("✖  example.org"));
        let off = text(v(None, "SEVER", Some(true)));
        assert!(off.contains("STATE    : OFF") && off.contains("○  example.org") && !off.contains("OPENS"), "{off}");
        assert!(text(View { book: vec![], ..v(None, "SEVER", None) }).contains("sudo ZAP ON SITES"));
        // With an empty book it is on for everything else.
        let others = text(View { book: vec![], learned: Some(12), ..v(Some(5), "SEVER", None) });
        assert!(others.contains("●  ALL OTHERS") && others.contains("12     LEARNS") && !others.contains("NOTHING YET"), "{others}");
        assert!(text(View { learned: None, ..v(Some(5), "SEVER", None) }).contains("CANNOT LEARN"));
        assert!(sealed.contains("○  ALL OTHERS") && sealed.contains("WAITS") && off.contains("○  ALL OTHERS"), "{sealed}{off}");
    }

    #[test]
    fn it_says_when_everything_goes_through_warp() {
        let text = |view: View| body(&Paint::plain(), &view).join("\n");
        let with = |on: Option<u64>, warp: bool, up: bool| {
            let mut x = v(on, "SEAL", Some(true));
            x.skin.warp = "CloudflareWARP".into();
            x.skin.tunnel = if up { "CloudflareWARP".into() } else { String::new() };
            x.warp = warp;
            x.book.push(Entry { name: WARP.into(), host: "162.159.198.2".into(), ..x.book[0].clone() });
            x
        };
        let on = text(with(Some(5), true, true));
        assert!(on.contains("STATE    : ON, FOR WARP") && on.contains("●  WARP") && on.contains("CONNECTED") && on.contains("THROUGH WARP") && on.contains("INTERNET : THROUGH WARP") && !on.contains("REAL ADDRESS"), "{on}");
        let down = text(with(Some(5), true, false));
        assert!(down.contains("ON, WARP IS DOWN") && down.contains("✖  WARP") && down.contains("CLOSED UNTIL WARP CONNECTS"), "{down}");
        let off = text(with(None, false, true));
        assert!(off.contains("STATE    : OFF") && off.contains("INTERNET : THROUGH WARP") && !off.contains("sudo ZAP ON"), "{off}");
        assert!(text(with(None, true, false)).contains("ENDED, NOW: sudo ZAP OFF"));
        assert!(text(View { severed: true, ..v(Some(5), "SEVER", Some(true)) }).contains("SEVER, BY ZAP"));
    }
}
