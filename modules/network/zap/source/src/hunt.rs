//! ZAP FIND WARP: how does WARP itself get through this network?
//!
//! Step by step, and the cheapest first: WARP as it is; WARP over TCP; WARP over TCP with one
//! strategy after the other. A TLS connection to its server says within three seconds that a
//! strategy cannot work; whether it does work only WARP can say, with data through the tunnel.
//!
//! SKIN stays the way it is all the time. In SEAL that means: no internet while it looks, and
//! nothing gets out beside the tunnel.

use crate::book::{self, Strategy, FEW, MOST};
use crate::find::STOP;
use crate::run;
use crate::sys::{self, p};
use crate::warp::{self, Answer, NAME, USUAL};
use std::fs::File;
use std::io::Write;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Instant;

/// What came out, line by line, for ZAP REPORT. It stays until the next search.
pub const LOG: &str = "/var/lib/zap/find-warp.log";
const PROBE_S: u64 = 3;
/// With FEW of them found it does not look on longer than this.
const LONG_S: u64 = 180;

#[derive(Debug, Default)]
pub struct Hunt {
    pub tried: usize,
    pub all: usize,
    pub found: Vec<Strategy>,
    /// WARP connects without ZAP.
    pub open: bool,
    /// Why it does not, over TCP and without a strategy.
    pub why: String,
    pub address: Option<Ipv4Addr>,
    /// Nothing helps here, and why.
    pub hopeless: Option<String>,
    /// What it does now.
    pub step: &'static str,
}

fn enough(found: usize, secs: u64) -> bool {
    found >= MOST || found >= FEW && secs > LONG_S
}

fn stopped() -> bool {
    STOP.load(Ordering::Relaxed)
}

/// WARP is on TCP already, towards `to`. Leaves WARP disconnected or connected, whichever comes out.
fn strategies(h: &mut Hunt, to: Ipv4Addr, start: Instant, log: &mut File, show: &mut dyn FnMut(&Hunt, u64)) -> Result<(), String> {
    let mut list = book::warp_list();
    // The list of ZAP FIND WARP itself begins it; only these get a second chance.
    let (own, once) = (book::own_list().len(), list.len());
    h.all = once;
    h.step = "STRATEGIES";
    run::load(run::For::Warp)?;
    // Each of them sends something of its own. If never anything leaves, the strategies are not
    // to blame.
    let mut left = false;
    let mut i = 0;
    while let Some(s) = list.get(i).cloned() {
        show(h, start.elapsed().as_secs());
        if stopped() || enough(h.found.len(), start.elapsed().as_secs()) || i >= once && h.found.len() >= FEW {
            break;
        }
        i += 1;
        h.tried += 1;
        // The watcher of SKIN looks every 0.3 seconds whether it may.
        sys::sleep_ms(400);
        let _quiet = warp::quiet();
        // One that nfqws2 refuses is not the end of the others.
        let trial = match run::Trial::new(&s) {
            Ok(t) => t,
            Err(e) => {
                let _ = writeln!(log, "?  {e}");
                continue;
            }
        };
        warp::disconnect()?;
        let before = run::sent();
        let result = warp::tls(NAME, Some(to), PROBE_S).map_err(|e| format!("TLS: {e}")).and_then(|_| warp::works(warp::CONNECT_S));
        drop(trial);
        if stopped() {
            break;
        }
        let sent = run::sent().zip(before).map(|(now, then)| now.saturating_sub(then));
        // A counter that cannot be read says nothing.
        left |= sent != Some(0);
        let _ = writeln!(log, "{}  {}  SENT {}  {}", if result.is_ok() { "OK" } else { "- " }, s.short(), sent.map_or("?".into(), |n| n.to_string()), result.as_ref().err().map_or("", String::as_str));
        match result {
            Ok(()) => h.found.push(s),
            // TLS came through and WARP did not: perhaps a bad moment (the watcher of SKIN had
            // just connected it again), and these are the ones that promise most.
            Err(e) if i <= own && !e.starts_with("TLS:") => {
                list.push(s);
                h.all = list.len();
            }
            Err(_) => {}
        }
    }
    if h.tried > 0 && !left && h.found.is_empty() && !stopped() {
        h.hopeless = Some("NOTHING THAT ZAP SENDS LEAVES THIS COMPUTER: NOT THE NETWORK, SOMETHING HERE HOLDS IT".into());
    }
    Ok(())
}

/// The address to work with: the usual one, or another of the same network if only that is shut.
fn address(first: &Answer, open: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    if first.tcp || open.contains(&USUAL) { Some(USUAL) } else { open.first().copied() }
}

/// The settings of WARP are borrowed afterwards; whoever calls gives them back. The firewall of
/// ZAP is empty again.
pub fn search(mut show: impl FnMut(&Hunt, u64)) -> Result<Hunt, String> {
    let mut h = Hunt { step: "WARP AS IT IS", ..Hunt::default() };
    let start = Instant::now();
    let _ = std::fs::create_dir_all(p("/var/lib/zap"));
    let mut log = File::create(p(LOG)).map_err(|e| format!("{LOG}: {e}"))?;
    let _ = writeln!(log, "FIND WARP  {} {}", sys::day(sys::now()), sys::clock(sys::now()));
    show(&h, 0);
    // With the settings of ZAP on it, "as it is" would be a lie.
    if warp::borrowed() {
        warp::give_back()?;
    } else if warp::stands() {
        h.open = true;
        return Ok(h);
    }
    let quiet = warp::quiet();
    let plain = warp::works(warp::ITSELF_S);
    let _ = writeln!(log, "AS IT IS: {}", plain.as_ref().err().map_or("CONNECTS", String::as_str));
    if plain.is_ok() || stopped() {
        h.open = plain.is_ok();
        return Ok(h);
    }

    h.step = "WARP OVER TCP";
    show(&h, start.elapsed().as_secs());
    warp::disconnect()?;
    let first = warp::ask(NAME, Some(USUAL), PROBE_S);
    let open = if first.tcp { vec![USUAL] } else { warp::open_addresses() };
    let _ = writeln!(log, "{USUAL}:443 TCP: {}", first.text());
    if !first.tcp {
        let _ = writeln!(log, "ADDRESSES THAT ANSWER: {} OF {}", open.len(), warp::ASKED);
    }
    let Some(to) = address(&first, &open) else {
        h.why = first.text();
        h.hopeless = Some("BLOCKED BY ADDRESS: NO SERVER OF WARP ANSWERS OVER TCP. NO STRATEGY HELPS. SINGLE SITES MAY STILL OPEN: sudo ZAP FIND <link>".into());
        return Ok(h);
    };
    h.address = Some(to);
    warp::borrow(to)?;
    let direct = if to == USUAL { first } else { warp::ask(NAME, Some(to), PROBE_S) };
    let over_tcp = if direct.tls { warp::works(warp::CONNECT_S) } else { Err(direct.text()) };
    let _ = writeln!(log, "OVER TCP, {to}: {}", over_tcp.as_ref().err().map_or("CONNECTS", String::as_str));
    match over_tcp {
        Ok(()) => {
            h.found.push(Strategy::plain());
            return Ok(h);
        }
        Err(why) => h.why = why,
    }
    drop(quiet);
    if stopped() {
        return Ok(h);
    }
    let done = strategies(&mut h, to, start, &mut log, &mut show);
    run::clear();
    let _ = writeln!(log, "TRIED {} OF {}, FOUND {}, {}", h.tried, h.all, h.found.len(), sys::duration(start.elapsed().as_secs()));
    done.map(|_| h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_does_not_look_for_ever() {
        assert!(!enough(6, 100) && enough(7, 1) && !enough(3, 180) && enough(3, 181) && !enough(2, 10_000));
    }

    #[test]
    fn another_address_only_if_the_usual_one_is_shut() {
        let (shut, cut) = (Answer::default(), Answer { tcp: true, ..Answer::default() });
        let other = Ipv4Addr::new(162, 159, 198, 27);
        assert_eq!((address(&cut, &[]), address(&shut, &[other]), address(&shut, &[USUAL, other]), address(&shut, &[])), (Some(USUAL), Some(other), Some(USUAL), None));
    }
}
