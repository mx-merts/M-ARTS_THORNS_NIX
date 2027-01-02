//! ZAP ON, OFF and BACK: nfqws2, SKIN and WARP brought into line.
//!
//! There are two ways, and never both at once:
//!   WARP    the book knows how WARP gets through: SKIN is in SEAL, everything goes through WARP
//!   SITES   the sites of the book and whatever else is blocked (learn.rs), with the real
//!           address: SKIN is in SEVER
//! ON takes the first if it can. From the first to the second it goes only when the user says so.

use crate::book::{self, Entry, WARP};
use crate::find::{self, STOP};
use crate::learn;
use crate::paint::{pad, Paint, Role};
use crate::skin;
use crate::warp::{self, State};
use crate::{run, screen, sys};
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::Ordering;

pub fn note(pt: &Paint, role: Role, text: &str) {
    println!(" {}", pt.c(role, text));
}

/// Is `yes` what was typed? Without a terminal: no. What was typed before does not count, and
/// Ctrl+C is a no.
pub fn agreed(pt: &Paint, question: &str, yes: &str) -> bool {
    if !io::stdin().is_terminal() || STOP.load(Ordering::Relaxed) {
        return false;
    }
    // SAFETY: throws away unread input of the terminal, nothing else.
    unsafe { libc::tcflush(0, libc::TCIFLUSH) };
    print!(" {} ", pt.c(Role::Warn, question));
    let _ = io::stdout().flush();
    // After `find::catch` Ctrl+C only sets a flag, so nobody may sit in read() meanwhile.
    let mut f = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
    // SAFETY: one descriptor, one struct.
    while unsafe { libc::poll(&mut f, 1, 200) } <= 0 {
        if STOP.load(Ordering::Relaxed) {
            println!();
            return false;
        }
    }
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
    line.trim().eq_ignore_ascii_case(yes)
}

/// SKIN has just changed: until its watcher has seen it. Gives what is still in the way.
pub fn free() -> Option<String> {
    let mut why = skin::load().in_the_way();
    for _ in 0..30 {
        why.as_ref()?;
        sys::sleep_ms(200);
        why = skin::load().in_the_way();
    }
    why
}

/// The same for WARP: the screen should say what is.
fn seen() {
    for _ in 0..30 {
        let s = skin::load();
        if s.on_warp() || !s.there || !s.fresh {
            return;
        }
        sys::sleep_ms(200);
    }
}

/// SKIN back into SEAL. SKIN calls it a failure when WARP does not stand after 15 seconds; that is
/// none of closing: `false`, everything is closed and SKIN goes on trying.
pub fn close(pt: &Paint) -> Result<bool, String> {
    note(pt, Role::Dim, "SKIN: SEVER → SEAL");
    let done = skin::seal();
    if done.is_err() && skin::load().sealed() && warp::state() != State::Connected {
        return Ok(false);
    }
    done.map(|_| true)
}

/// WARP was asked to connect again: until it stands, so that nobody finds the internet closed.
pub fn wait_for_warp(pt: &Paint) {
    if comes(10) {
        seen();
    } else {
        note(pt, Role::Warn, "WARP DOES NOT STAND YET. SKIN GOES ON TRYING");
    }
}

/// `close` after a search or a test, where nobody asks what to do next.
pub fn close_again(pt: &Paint) -> Result<(), String> {
    if !close(pt)? {
        note(pt, Role::Warn, "SEALED. WARP DOES NOT STAND YET: NO INTERNET UNTIL IT DOES");
    }
    Ok(())
}

/// Tries every site and writes down what came out.
fn check(pt: &Paint, book: &mut [Entry]) {
    for e in book.iter_mut().filter(|e| e.name != WARP) {
        if STOP.load(Ordering::Relaxed) {
            return;
        }
        print!("  {} {}", pt.c(Role::Warn, "◐"), pad(&e.name, 30));
        let _ = io::stdout().flush();
        let answer = find::opens_with(e);
        (e.checked, e.opens) = (sys::now(), Some(answer.is_ok()));
        let (mark, role, word) = match answer {
            Ok(()) => ("●", Role::Good, "OPENS".to_string()),
            Err(why) => ("✖", Role::Bad, sys::printable(&why)),
        };
        println!("\r  {} {} {}", pt.c(role, mark), pad(&e.name, 30), pt.c(role, &word));
    }
}

fn start() -> Result<(), String> {
    run::service("restart").map_err(|e| format!("NOT ON: {e} (journalctl -u zap)"))
}

/// The way of WARP. The strategy that works goes to the top of the book; the others follow in
/// the order they had. Err: none of them, everything is as it was before.
fn through_warp(pt: &Paint, book: &mut [Entry]) -> Result<(), String> {
    let at = book.iter().position(|e| e.warp().is_some()).ok_or("WARP IS NOT IN THE BOOK")?;
    let to = book[at].warp().ok_or("WARP HAS NO ADDRESS")?;
    let n = book[at].strategies.len();
    let mut why = String::new();
    let mut go = || -> Result<bool, String> {
        let quiet = warp::quiet();
        warp::disconnect()?;
        warp::borrow(to)?;
        drop(quiet);
        for i in 0..n {
            print!("\r {} WARP, STRATEGY {} OF {n}\x1b[K", pt.c(Role::Warn, "◐"), i + 1);
            let _ = io::stdout().flush();
            start()?;
            // Closed before the tunnel is there: nothing gets out in between.
            if i == 0 && skin::load().mode == "SEVER" {
                // Its error is that WARP does not stand yet: that is what comes now.
                let _ = skin::seal();
                if skin::load().ks != "SEAL" {
                    return Err("SKIN DOES NOT SEAL".into());
                }
            }
            let quiet = warp::quiet();
            match warp::works(warp::CONNECT_S) {
                Ok(()) => return Ok(true),
                Err(e) => why = e,
            }
            drop(quiet);
            if STOP.load(Ordering::Relaxed) {
                return Err("STOPPED".into());
            }
            book[at].strategies.rotate_left(1);
            book::save(book)?;
        }
        Ok(false)
    };
    let done = go();
    println!();
    let works = matches!(done, Ok(true));
    if works || done.is_ok() {
        (book[at].checked, book[at].opens) = (sys::now(), Some(works));
        book::save(book)?;
    }
    if works {
        return Ok(());
    }
    let _ = run::service("stop");
    let back = warp::give_back();
    if skin::load().sealed() {
        // Maybe it finds its way by itself, one day.
        let _ = warp::connect();
    }
    back?;
    done?;
    Err(format!("WARP DOES NOT GET THROUGH: {why}. LOOK AGAIN: sudo ZAP FIND WARP"))
}

/// Never to the real address by surprise: with an empty book only for who says SITES.
fn enough(book: &[Entry], only_sites: bool) -> Result<(), String> {
    if book.is_empty() && !only_sites {
        return Err("THE BOOK IS EMPTY. HIDDEN: sudo ZAP FIND WARP. WITH THE REAL ADDRESS: sudo ZAP ON SITES".into());
    }
    Ok(())
}

/// Nothing is opened for something that has nothing to do.
fn of_use(book: &[Entry], learns: bool) -> Result<(), String> {
    if !learns && book.iter().all(|e| e.name == WARP) {
        return Err("NO SITE IN THE BOOK, AND NOTHING CAN BE LEARNED, THE FILE IS MISSING: sudo systemd-tmpfiles --create".into());
    }
    Ok(())
}

/// The way of the sites: with the real address.
fn sites(pt: &Paint, book: &mut [Entry]) -> Result<(), String> {
    of_use(book, learn::can())?;
    if warp::borrowed() {
        warp::give_back()?;
    }
    // The service starts only if there is a book, and an empty one will do.
    book::save(book)?;
    // First ZAP, then SKIN: nothing is opened for something that does not run.
    start()?;
    if skin::load().sealed() {
        note(pt, Role::Dim, "SKIN: SEAL → SEVER");
        if let Err(e) = skin::sever() {
            let _ = run::service("stop");
            return Err(e);
        }
    }
    if let Some(why) = free() {
        note(pt, Role::Warn, &format!("ON, WITHOUT EFFECT: {why}"));
        return Ok(());
    }
    check(pt, book);
    note(pt, Role::Dim, "WHAT ELSE IS BLOCKED IT LEARNS. A SITE OPENS BADLY OR NOT AT ALL: LOAD IT AGAIN A FEW TIMES");
    book::save(book)
}

/// `only_sites`: ZAP ON SITES.
pub fn on(pt: &Paint, only_sites: bool) -> Result<(), String> {
    let mut book = book::load();
    enough(&book, only_sites)?;
    if let Some(why) = skin::load().blocked() {
        return Err(why);
    }
    find::catch();
    run::tidy();
    if book.iter().any(|e| e.name == WARP) && !only_sites {
        if !warp::borrowed() && warp::stands() {
            note(pt, Role::Good, "WARP CONNECTS WITHOUT ZAP: EVERYTHING IS OPEN THROUGH IT, NOTHING TO DO");
            if book.len() > 1 {
                note(pt, Role::Dim, "THE SITES ALONE, WITH THE REAL ADDRESS: sudo ZAP ON SITES");
            }
            return Ok(());
        }
        match through_warp(pt, &mut book) {
            Ok(()) => {
                seen();
                println!("\n{}", screen::status(pt));
                return Ok(());
            }
            Err(e) if STOP.load(Ordering::Relaxed) => return Err(e),
            Err(e) => {
                note(pt, Role::Bad, &format!("✖ {e}"));
                if !agreed(pt, "OPEN THE SITES WITHOUT IT, WITH THE REAL ADDRESS? y / ENTER NO:", "y") {
                    return Err("NOT ON. THE SITES LATER: sudo ZAP ON SITES".into());
                }
            }
        }
    }
    sites(pt, &mut book)?;
    println!("\n{}", screen::status(pt));
    Ok(())
}

/// Waits for WARP `secs` seconds.
fn comes(secs: u64) -> bool {
    (0..secs * 2).any(|_| {
        let up = warp::state() == State::Connected;
        if !up {
            sys::sleep_ms(500);
        }
        up || STOP.load(Ordering::Relaxed)
    }) && warp::state() == State::Connected
}

pub fn off(pt: &Paint) -> Result<(), String> {
    find::catch();
    run::service("stop")?;
    run::tidy();
    let was = skin::load();
    if was.panic {
        // The notes stay: the next OFF does the rest.
        note(pt, Role::Warn, "SPINE PANIC: SKIN AND WARP STAY AS THEY ARE. LATER ONCE MORE: sudo ZAP OFF");
        return Ok(());
    }
    let mut trouble = Vec::new();
    // SKIN has waited for WARP already.
    let mut waited = false;
    let moved = warp::borrowed() || skin::severed();
    if warp::borrowed() {
        trouble.extend(warp::give_back().err());
        if was.sealed() {
            trouble.extend(warp::connect().err());
        }
    }
    if skin::severed() {
        if was.mode != "SEVER" {
            // Somebody has decided something else since then.
            skin::forget();
        } else if let Some(why) = was.blocked().filter(|_| !was.tunnel.is_empty()) {
            note(pt, Role::Warn, &format!("SKIN STAYS IN SEVER: {why}"));
        } else {
            match close(pt) {
                Ok(stands) => waited = !stands,
                Err(e) => trouble.push(e),
            }
        }
    }
    if moved && skin::load().sealed() && comes(if waited { 1 } else { 10 }) {
        seen();
    } else if moved && skin::load().sealed() {
        note(pt, Role::Bad, "SEALED, AND WARP DOES NOT CONNECT: NO INTERNET, AND NOTHING LEAKS");
        if agreed(pt, "s: SKIN SEVER, OPEN WITH THE REAL ADDRESS / ENTER: STAY SEALED:", "s") {
            trouble.extend(skin::sever().err());
            // The user wants that, not ZAP.
            skin::forget();
        } else {
            note(pt, Role::Dim, "OPEN LATER: sudo SKIN SEVER, OR sudo ZAP ON");
        }
    }
    println!("\n{}", screen::status(pt));
    if trouble.is_empty() { Ok(()) } else { Err(trouble.join(" · ")) }
}

/// At boot, before WARP connects: ZAP was on when the computer went down, and it is off now, so
/// WARP gets its own settings back. A rebuild may start this too, while ZAP is on: then not.
pub fn back() -> Result<(), String> {
    if run::active().is_some() {
        return Ok(());
    }
    run::tidy();
    let _ = (0..60).any(|_| {
        let up = warp::state() != State::Missing;
        if !up {
            sys::sleep_ms(500);
        }
        up
    });
    warp::give_back()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::book::Strategy;

    #[test]
    fn nothing_goes_to_the_real_address_by_surprise_or_for_nothing() {
        let e = |name: &str| Entry { name: name.into(), host: name.into(), found: 1, checked: 0, opens: None, strategies: vec![Strategy::plain()] };
        assert!(enough(&[], false).is_err() && enough(&[], true).is_ok() && enough(&[e(WARP)], false).is_ok());
        assert!(of_use(&[], false).is_err() && of_use(&[e(WARP)], false).is_err() && of_use(&[e("a.test")], false).is_ok() && of_use(&[], true).is_ok());
    }
}
