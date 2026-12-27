//! What ZAP prints. Made like the screen of SKIN: from this computer (YOU) down to the
//! INTERNET, one row for each site of the book. Values only; it works without root.

use crate::book::{self, Entry, FEW};
use crate::paint::{pad, Paint, Role, VERSION};
use crate::run;
use crate::skin::{self, Skin};
use crate::sys;

/// All that a screen is made of, read at one moment.
pub struct View {
    pub on: Option<u64>,
    pub book: Vec<Entry>,
    pub skin: Skin,
}

pub fn view() -> View {
    View { on: run::active(), book: book::load(), skin: skin::load() }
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

fn site(pt: &Paint, e: &Entry, on: bool) -> String {
    let (mark, role, word) = match (on, e.opens) {
        (true, Some(true)) => ("●", Role::Good, "OPENS"),
        (true, Some(false)) => ("✖", Role::Bad, "CLOSED"),
        (true, None) => ("●", Role::Warn, "NOT CHECKED"),
        (false, _) => ("○", Role::Dim, "OFF"),
    };
    let n = e.strategies.len();
    format!(
        "  {}  {} {} {} {}",
        pt.c(role, mark),
        pt.c(Role::Strong, &pad(&e.name, 30)),
        pt.c(if n < FEW { Role::Warn } else { Role::Plain }, &pad(&n.to_string(), 6)),
        pt.c(if on { role } else { Role::Dim }, &pad(word, 13)),
        pt.c(Role::Dim, &when(e.checked))
    )
}

/// The main screen without its title.
pub fn body(pt: &Paint, v: &View) -> Vec<String> {
    let way = v.skin.in_the_way();
    let (word, role) = match (v.on, &way) {
        (None, _) => ("OFF", Role::Dim),
        (Some(_), Some(_)) => ("ON, WITHOUT EFFECT", Role::Warn),
        (Some(_), None) => ("ON", Role::Good),
    };
    let network = match (v.skin.iface.as_str(), v.skin.ssid.as_str()) {
        ("", _) => "-".to_string(),
        (i, "") => i.to_string(),
        (i, s) => format!("{i} · {s}"),
    };
    let mode = if v.skin.there { v.skin.mode.as_str() } else { "-" };
    let mut out = vec![
        pair(pt, ("STATE", word, role), ("NETWORK", &network, Role::Plain)),
        pair(pt, ("SINCE", &v.on.map_or("-".into(), when), Role::Plain), ("SKIN", mode, Role::Plain)),
        String::new(),
        format!(" {}", pt.c(Role::Strong, "YOU")),
    ];
    let line = if v.on.is_some() && way.is_none() { Role::Good } else { Role::Dim };
    if v.book.is_empty() {
        out.push(format!("  {}  {}", pt.c(line, "│"), pt.c(Role::Dim, "NO SITE YET: sudo ZAP FIND <link>")));
    } else {
        out.push(format!("  {}  {}", pt.c(line, "│"), pt.c(Role::Dim, &format!("{:<30} {:<6} {:<13} {}", "SITE", "BOOK", "NOW", "CHECKED"))));
        out.extend(v.book.iter().map(|e| site(pt, e, v.on.is_some())));
        out.push(format!("  {}", pt.c(line, "│")));
    }
    let end = |name: &str, role: Role, text: &str, more: &str| format!(" {} {} {}{}", pt.c(Role::Strong, name), pt.c(Role::Dim, ":"), pt.c(role, text), if more.is_empty() { String::new() } else { format!("  {more}") });
    out.push(match &way {
        Some(why) => end("INTERNET", Role::Warn, why, ""),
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
        out.push(format!(" {}  {}", pt.c(Role::Strong, &e.name), pt.c(Role::Dim, &format!("FOUND {}", when(e.found)))));
        out.extend(list(pt, &e.strategies));
    }
    if out.is_empty() { vec![format!(" {}", pt.c(Role::Dim, "NOTHING IN THE BOOK"))] } else { out }
}

pub fn list(pt: &Paint, all: &[book::Strategy]) -> Vec<String> {
    all.iter().enumerate().map(|(i, s)| format!("  {}  {}", pt.c(Role::Good, &(i + 1).to_string()), s.short())).collect()
}

pub fn help(pt: &Paint) -> Vec<String> {
    let rows = [
        ("ZAP", "state"),
        ("ZAP LIVE", "the same screen, live, with a line for commands"),
        ("ZAP BOOK [SITE]", "the strategies"),
        ("sudo ZAP FIND <LINK>", "looks for 3 to 7 strategies and puts them into the book"),
        ("sudo ZAP FIND <LINK> DEEP", "the whole catalogue of blockcheck2, can take hours"),
        ("sudo ZAP ON", "the sites of the book open; tries each one"),
        ("sudo ZAP OFF", "nothing is changed any more"),
        ("sudo ZAP DROP <SITE>", "takes a site out of the book"),
    ];
    let mut out: Vec<String> = rows.iter().map(|(c, t)| format!(" {} {}", pt.c(Role::Strong, &pad(c, 28)), pt.c(Role::Dim, t))).collect();
    out.push(String::new());
    out.push(format!(" {}", pt.c(Role::Dim, &format!("ZAP-{VERSION}   IT HIDES NOTHING: THE SITE AND THE PROVIDER SEE THE REAL ADDRESS"))));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::book::Strategy;

    fn v(on: Option<u64>, ks: &str, opens: Option<bool>) -> View {
        let skin = Skin { there: true, fresh: true, iface: "enp4s0".into(), mode: ks.into(), ks: ks.into(), guarded: vec!["firefox".into()], ..Skin::default() };
        let s = Strategy::parse("--lua-desync=multisplit:pos=1").unwrap();
        View { on, skin, book: vec![Entry { name: "example.org".into(), host: "example.org".into(), found: 1, checked: 0, opens, strategies: vec![s] }] }
    }

    #[test]
    fn it_says_what_is_and_not_what_was_asked_for() {
        let text = |view: View| body(&Paint::plain(), &view).join("\n");
        let on = text(v(Some(5), "SEVER", Some(true)));
        assert!(on.contains("STATE    : ON ") && on.contains("●  example.org") && on.contains("OPENS") && on.contains("HELD BY SKIN  FIREFOX"), "{on}");
        let sealed = text(v(Some(5), "SEAL", Some(true)));
        assert!(sealed.contains("ON, WITHOUT EFFECT") && sealed.contains("sudo SKIN SEVER") && !sealed.contains("HELD BY SKIN"), "{sealed}");
        assert!(text(v(Some(5), "ROT", Some(false))).contains("✖  example.org"));
        let off = text(v(None, "SEVER", Some(true)));
        assert!(off.contains("STATE    : OFF") && off.contains("○  example.org") && !off.contains("OPENS"), "{off}");
        assert!(text(View { book: vec![], ..v(None, "SEVER", None) }).contains("sudo ZAP FIND <link>"));
    }
}
