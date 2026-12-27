//! ZAP REPORT: what does this network let through? For the question why nothing helps: whether
//! WARP and Proton are blocked by address, by name or by the kind of traffic.
//!
//! The first part goes only to servers of WARP and works in SEAL. The second needs SEVER for half
//! a minute and asks first. No name of the network and no address of the user gets into it.

use crate::book;
use crate::find::{self, STOP};
use crate::hunt;
use crate::paint::{pad, Paint, Role, VERSION};
use crate::skin;
use crate::switch::{agreed, close_again, free, note, wait_for_warp};
use crate::sys::{self, p};
use crate::warp::{self, NAME, USUAL};
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;

pub const FILE: &str = "/var/lib/zap/report";
/// The service that WARP asks for its settings (developers.cloudflare.com, "Cloudflare One
/// Client with firewall").
const SERVICE: (&str, Ipv4Addr) = ("api.devices.cloudflare.com", Ipv4Addr::new(162, 159, 137, 105));
/// A name that nobody blocks: if it gets through where the name of WARP does not, it is the name.
const HARMLESS: &str = "www.example.com";
/// What the app of Proton needs before Stealth can begin (python-proton-core, environments.py),
/// its site, and two to compare with.
const NAMES: [&str; 5] = ["vpn-api.proton.me", "account.proton.me", "protonvpn.com", "discord.com", GOOGLE];
const GOOGLE: &str = "www.google.com";

struct Report<'a> {
    pt: &'a Paint,
    text: String,
}

impl Report<'_> {
    fn row(&mut self, name: &str, value: &str) {
        self.text += &format!("{}: {value}\n", pad(name, 30));
        println!(" {} {value}", self.pt.c(Role::Dim, &format!("{}:", pad(name, 30))));
    }
}

/// "ANSWERS  CERTIFICATE BY Google Trust Services"
fn with_issuer(a: &warp::Answer, name: &str, ip: Option<Ipv4Addr>) -> (String, Option<String>) {
    let by = if a.tls { warp::issuer(name, ip, 5) } else { None };
    (by.as_ref().map_or(a.text(), |b| format!("{}  CERTIFICATE BY {b}", a.text())), by)
}

/// The certificate of Google comes from Google itself. Another name: somebody on the way opens
/// every connection and closes it again, and no strategy gets a tunnel past that.
fn opened_by(google: Option<&str>) -> Option<String> {
    google.filter(|g| !g.starts_with("Google")).map(|g| format!("OPENED ON THE WAY BY {g}"))
}

/// The lines of `warp-cli settings` that matter here.
fn settings(text: &str) -> String {
    ["Mode:", "WARP tunnel protocol:", "HTTP Version:", "Override WARP endpoint:"].iter().filter_map(|k| text.lines().find_map(|l| l.split_once(k)).map(|(_, v)| sys::printable(v.trim()))).collect::<Vec<_>>().join(" · ")
}

/// What it comes to.
fn verdict(quic: bool, open: usize, named: &warp::Answer, harmless: &warp::Answer) -> &'static str {
    match (quic, open, named.tls, harmless.tls) {
        (_, 0, ..) if !quic => "BLOCKED BY ADDRESS. NO STRATEGY HELPS",
        (_, 0, ..) => "TCP IS BLOCKED BY ADDRESS, QUIC IS NOT",
        (.., false, true) => "BLOCKED BY NAME. A STRATEGY CAN HELP: sudo ZAP FIND WARP",
        (.., false, false) => "EVERY TLS TO WARP IS CUT. A STRATEGY MAY HELP: sudo ZAP FIND WARP",
        _ => "THE FIRST PACKET GETS THROUGH. IF WARP STILL FAILS, IT IS KNOWN BY WHAT COMES AFTER",
    }
}

fn warp_part(r: &mut Report) -> Result<(), String> {
    r.row("WARP SETTINGS", &settings(&sys::run("warp-cli", &["--accept-tos", "settings"], 10).unwrap_or_else(|e| e)));
    r.row("WARP NOW", &warp::status_text());
    // Its firewall lets only its own server through while it is connected.
    let _quiet = warp::quiet();
    warp::disconnect()?;
    let quic = warp::quic_answers();
    r.row("WARP QUIC, UDP 443", if quic { "ANSWERS" } else { "SILENT" });
    let open = warp::open_addresses();
    r.row("WARP TCP 443, ADDRESSES", &format!("{} OF {} ANSWER", open.len(), warp::ASKED));
    let to = if open.is_empty() || open.contains(&USUAL) { USUAL } else { open[0] };
    let named = warp::ask(NAME, Some(to), 4);
    r.row(&format!("WARP TLS, {to}"), &with_issuer(&named, NAME, Some(to)).0);
    let harmless = warp::ask(HARMLESS, Some(to), 4);
    r.row("  WITH A HARMLESS NAME", &harmless.text());
    r.row("WARP SERVICE", &warp::ask(SERVICE.0, Some(SERVICE.1), 4).text());
    r.row("WARP", verdict(quic, open.len(), &named, &harmless));
    Ok(())
}

fn names_part(r: &mut Report) {
    let own = book::load();
    let all = NAMES.iter().copied().chain(own.iter().filter(|e| e.name != book::WARP).map(|e| e.host.as_str()));
    let mut done: Vec<&str> = Vec::new();
    for name in all {
        if STOP.load(Ordering::Relaxed) {
            return;
        }
        if !done.contains(&name) {
            done.push(name);
            let (text, by) = with_issuer(&warp::ask(name, None, 5), name, None);
            r.row(name, &text);
            if let Some(who) = opened_by(by.as_deref()).filter(|_| name == GOOGLE) {
                r.row("EVERY TLS CONNECTION", &who);
            }
        }
    }
}

pub fn run(pt: &Paint) -> Result<(), String> {
    let before = skin::load();
    if let Some(why) = before.blocked() {
        return Err(why);
    }
    if warp::borrowed() || crate::run::active().is_some() {
        return Err("ZAP IS ON, FIRST: sudo ZAP OFF".into());
    }
    if warp::state() == warp::State::Missing {
        return Err("warp-cli DOES NOT ANSWER".into());
    }
    find::catch();
    let mut r = Report { pt, text: format!("ZAP-{VERSION} REPORT {} {}\n", sys::day(sys::now()), sys::clock(sys::now())) };
    r.row("NETWORK", if before.ssid.is_empty() { "CABLE" } else { "WI-FI" });
    r.row("SKIN", if before.there { &before.mode } else { "-" });
    let was_up = warp::state() == warp::State::Connected;
    let first = warp_part(&mut r);
    if was_up || before.sealed() {
        let _ = warp::connect();
    }
    first?;
    let mut trouble = None;
    if !STOP.load(Ordering::Relaxed) {
        println!();
        if before.sealed() {
            if agreed(pt, "PROTON AND THE SITES TOO? SEVER FOR HALF A MINUTE, WITH THE REAL ADDRESS. y / ENTER NO:", "y") {
                match skin::sever() {
                    Ok(()) => {
                        if free().is_none() {
                            names_part(&mut r);
                        }
                        trouble = close_again(pt).err();
                    }
                    Err(e) => trouble = Some(e),
                }
            }
        } else if before.in_the_way().is_none() {
            names_part(&mut r);
        }
    }
    if let Some(last) = sys::read(&p(hunt::LOG)) {
        r.text += &format!("\n{last}\n");
    }
    sys::write_atomic(&p(FILE), &r.text)?;
    // It was up before, and it was taken down for the first part.
    if was_up {
        wait_for_warp(pt);
    }
    println!();
    note(pt, Role::Good, &format!("ALL OF IT, WITH THE LAST ZAP FIND WARP: cat {FILE}"));
    trouble.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::warp::Answer;

    #[test]
    fn it_tells_an_address_from_a_name() {
        let (yes, cut) = (Answer { tcp: true, tls: true, ..Answer::default() }, Answer { tcp: true, ..Answer::default() });
        assert!(verdict(false, 0, &Answer::default(), &Answer::default()).starts_with("BLOCKED BY ADDRESS"));
        assert!(verdict(true, 0, &Answer::default(), &Answer::default()).starts_with("TCP IS BLOCKED"));
        assert!(verdict(false, 13, &cut, &yes).starts_with("BLOCKED BY NAME"));
        assert!(verdict(false, 5, &cut, &cut).starts_with("EVERY TLS"));
        assert!(verdict(true, 13, &yes, &yes).starts_with("THE FIRST PACKET"));
    }

    #[test]
    fn it_sees_a_network_that_opens_tls() {
        assert_eq!(opened_by(Some("School Root")).as_deref(), Some("OPENED ON THE WAY BY School Root"));
        assert_eq!((opened_by(Some("Google Trust Services")), opened_by(None)), (None, None));
    }

    #[test]
    fn only_harmless_settings_are_shown() {
        let text = "(user set)\tMode: TunnelOnly\n(consumer)\tWARP tunnel protocol: MASQUE\n(default)\tMASQUE Protocol Settings:\n  HTTP Version: MASQUE (HTTP/2)\n(user set)\tOrganization: secret\n";
        assert_eq!(settings(text), "TunnelOnly · MASQUE · MASQUE (HTTP/2)");
    }
}
