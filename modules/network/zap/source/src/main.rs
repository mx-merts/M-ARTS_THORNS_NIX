//! ZAP: gets WARP through a network that blocks it, or opens single sites without a tunnel,
//! where the network blocks by looking into the traffic (DPI). zapret2 does the work; ZAP finds
//! out how (FIND), keeps it in a book and switches it on and off. What is blocked beside that it
//! learns while it is on for the sites (learn.rs).
//!
//!   ZAP                       state
//!   ZAP LIVE | BOOK | LEARNED live screen, the strategies, the names it has learned
//!   ZAP FIND WARP             looks how WARP gets through (root)
//!   ZAP FIND <link> [DEEP]    looks for strategies for one site (root)
//!   ZAP ON [SITES] | OFF      (root)
//!   ZAP DROP <site> | WARP | LEARNED   (root)
//!   ZAP REPORT                what does this network block, and how? (root)
//!   ZAP RUN | CLEAR           zap.service
//!   ZAP BACK                  zap-back.service
//!
//! Every word works in small letters too.

/// Like those of Rust, but a reader that has gone (`sudo ZAP OFF | head`) is no reason to stop:
/// what was borrowed has to be given back first. They have to stand before the modules.
macro_rules! print {
    ($($t:tt)*) => {{
        use std::io::Write as _;
        let _ = write!(std::io::stdout(), $($t)*);
    }};
}
macro_rules! println {
    ($($t:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($t)*);
    }};
}

mod book;
mod find;
mod hunt;
mod learn;
mod paint;
mod report;
mod run;
mod screen;
mod site;
mod skin;
mod switch;
mod sys;
mod tui;
mod warp;

use book::{Entry, Strategy, FEW, WARP};
use paint::{Paint, Role};
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::Ordering;

fn no(pt: &Paint, text: &str) -> i32 {
    println!(" {} {}", pt.c(Role::Bad, "✖"), pt.c(Role::Bad, text));
    1
}

fn show(pt: &Paint, page: &str, lines: Vec<String>) {
    println!("{}\n\n{}", screen::title(pt, page), lines.join("\n"));
}

/// Only one ZAP changes something at a time: a search takes minutes.
fn lock() -> Result<sys::Lock, String> {
    sys::try_lock_exclusive(&sys::p("/run/zap/lock"))?.ok_or_else(|| "ANOTHER ZAP IS AT WORK".into())
}

fn need_root(command: &str) -> Result<(), String> {
    if sys::is_root() { Ok(()) } else { Err(format!("sudo ZAP {command}")) }
}

fn value(pt: &Paint, name: &str, text: &str) {
    println!(" {} {text}", pt.c(Role::Dim, &format!("{name:<9}:")));
}

/// "warp" in the place of a link means WARP itself.
fn is_warp(word: &str) -> bool {
    word.eq_ignore_ascii_case(WARP)
}

fn drop_site(pt: &Paint, link: &str) -> Result<(), String> {
    let site = if is_warp(link) { None } else { Some(site::parse(link)?) };
    let name = site.as_ref().map_or(WARP, |s| &s.name).to_string();
    need_root(&format!("DROP {name}"))?;
    let _lock = lock()?;
    let mut book = book::load();
    let before = book.len();
    book.retain(|e| e.name != name);
    // nfqws2 sees by itself that the file has changed.
    let learned = site.as_ref().map_or(Ok(0), |s| learn::forget(Some(s)))?;
    if learned > 0 {
        value(pt, "LEARNED", &format!("{learned} GONE"));
    }
    if book.len() == before {
        return if learned > 0 { Ok(()) } else { Err(format!("NOT IN THE BOOK AND NOT LEARNED: {name}")) };
    }
    if name == WARP && warp::borrowed() {
        return Err("ZAP OPENS WARP WITH IT, FIRST: sudo ZAP OFF".into());
    }
    book::save(&book)?;
    if run::active().is_some() {
        // SKIN goes back into SEAL when there is nothing left to open. What it learns is always left.
        if book.iter().all(|e| e.name == WARP) && !warp::borrowed() && learn::names().is_none() {
            return switch::off(pt);
        }
        run::service("restart")?;
    }
    println!("{}", screen::status(pt));
    Ok(())
}

/// ZAP DROP LEARNED. The book stays.
fn drop_learned(pt: &Paint) -> Result<(), String> {
    need_root("DROP LEARNED")?;
    let _lock = lock()?;
    value(pt, "LEARNED", &format!("{} GONE", learn::forget(None)?));
    Ok(())
}

/// "TRIED : 12 OF 48   FOUND 3   01:20", always on the same line.
fn progress(pt: &Paint, name: &str, done: &str, found: usize, secs: u64) {
    print!("\r {} {done}   FOUND {}   {}\x1b[K", pt.c(Role::Dim, &format!("{name:<9}:")), pt.c(Role::Good, &found.to_string()), sys::duration(secs));
    let _ = io::stdout().flush();
}

fn look(pt: &Paint, link: &str, deep: bool) -> Result<(), String> {
    let site = site::parse(link)?;
    need_root(&format!("FIND {}{}", site.host, if deep { " DEEP" } else { "" }))?;
    let before = skin::load();
    if let Some(why) = before.blocked() {
        return Err(why);
    }
    let _lock = lock()?;
    if warp::borrowed() {
        return Err("ZAP HOLDS WARP OPEN, AND WITH IT EVERY SITE. FOR ONE SITE ALONE FIRST: sudo ZAP OFF".into());
    }
    find::catch();
    run::tidy();
    // Its changes would mix with those that are tried.
    let was_on = run::active().is_some();
    if was_on {
        run::service("stop")?;
    }
    println!("{}\n", screen::title(pt, "FIND"));
    value(pt, "SITE", &site.host);
    // Beside the tunnel, and only as long as it looks.
    let went = before.sealed();
    if went {
        switch::note(pt, Role::Dim, "SKIN: SEAL → SEVER");
        if let Err(e) = skin::sever() {
            if was_on {
                let _ = run::service("start");
            }
            return Err(e);
        }
    }
    let all = if deep { "?".to_string() } else { book::short_list().len().to_string() };
    let live = io::stdout().is_terminal();
    let result = switch::free().map_or(Ok(()), Err).and_then(|_| {
        find::search(&site, deep, |s, secs| {
            if live {
                progress(pt, "TRIED", &format!("{} OF {all}", s.tried), s.found.len(), secs);
            }
        })
    });
    if live {
        println!();
    }
    // Closed again before anything is asked: an answer can take long.
    if went {
        if let Err(e) = switch::close_again(pt) {
            println!(" {}", pt.c(Role::Bad, &format!("✖ {e}")));
        }
    }
    let answer = result.and_then(|s| keep(pt, &site, s, deep));
    // As it was before, whatever came out.
    if was_on {
        let _ = run::service("start");
    }
    if answer? {
        println!(" {}", pt.c(Role::Good, if was_on { "IN THE BOOK, ZAP IS ON" } else { "IN THE BOOK. NOW: sudo ZAP ON" }));
    }
    Ok(())
}

/// ZAP FIND WARP.
fn look_warp(pt: &Paint) -> Result<(), String> {
    need_root("FIND WARP")?;
    let before = skin::load();
    if let Some(why) = before.blocked() {
        return Err(why);
    }
    let _lock = lock()?;
    if warp::state() == warp::State::Missing {
        return Err("warp-cli DOES NOT ANSWER".into());
    }
    find::catch();
    run::tidy();
    let sites_on = run::active().is_some() && !warp::borrowed();
    let was_up = warp::state() == warp::State::Connected;
    if run::active().is_some() {
        run::service("stop")?;
    }
    println!("{}\n", screen::title(pt, "FIND"));
    value(pt, "WARP", "NO INTERNET WHILE IT LOOKS (CTRL+C ENDS IT)");
    let live = io::stdout().is_terminal();
    let result = hunt::search(|h, secs| {
        if live {
            let done = if h.all == 0 { h.step.to_string() } else { format!("{} OF {}", h.tried, h.all) };
            progress(pt, "TRIED", &done, h.found.len(), secs);
        }
    });
    if live {
        println!();
    }
    // First everything back to where it was, then the question.
    let back = warp::give_back();
    if before.sealed() || was_up {
        let _ = warp::connect();
    } else {
        // In SEVER nobody asked for WARP.
        let _ = warp::disconnect();
    }
    if sites_on {
        let _ = run::service("start");
    }
    back?;
    let h = result?;
    if h.open {
        value(pt, "WITHOUT", &pt.c(Role::Good, "CONNECTS, NEEDS NO ZAP"));
        return Ok(());
    }
    if !h.why.is_empty() {
        value(pt, "WITHOUT", &format!("CLOSED  {}", pt.c(Role::Dim, &h.why)));
    }
    if let Some(why) = h.hopeless {
        return Err(why);
    }
    let to = match (h.found.is_empty(), h.address) {
        (false, Some(to)) => to,
        _ if find::STOP.load(Ordering::Relaxed) => return Err("STOPPED, NOTHING FOUND".into()),
        _ => return Err("NOTHING OPENS WARP HERE. WHAT THE NETWORK DOES: sudo ZAP REPORT".into()),
    };
    if to != warp::USUAL {
        value(pt, "ADDRESS", &format!("{to}, THE USUAL ONE IS SHUT"));
    }
    if put(pt, WARP, &to.to_string(), h.found)? {
        println!(" {}", pt.c(Role::Good, "IN THE BOOK. NOW: sudo ZAP ON"));
    }
    Ok(())
}

/// Shows what was found and asks. true: it is in the book.
fn keep(pt: &Paint, site: &site::Site, s: find::Search, deep: bool) -> Result<bool, String> {
    if s.open {
        value(pt, "WITHOUT", &pt.c(Role::Good, "OPENS, NEEDS NO ZAP"));
        return Ok(false);
    }
    if let Some(why) = s.aborted {
        return Err(why);
    }
    value(pt, "WITHOUT", &format!("CLOSED  {}", pt.c(Role::Dim, &s.why)));
    if s.found.is_empty() {
        return Err(match () {
            _ if find::STOP.load(Ordering::Relaxed) => "STOPPED, NOTHING FOUND".into(),
            _ if deep => "NOTHING WORKS HERE. BLOCKED BY ADDRESS? THEN ONLY A TUNNEL HELPS".into(),
            _ => format!("NOTHING ON THE SHORT LIST WORKS. ALL OF THEM (HOURS): sudo ZAP FIND {} DEEP", site.host),
        });
    }
    put(pt, &site.name, &site.host, s.found)
}

/// Shows them, asks, and writes them into the book. true: they are in it.
fn put(pt: &Paint, name: &str, host: &str, found: Vec<Strategy>) -> Result<bool, String> {
    println!();
    println!("{}", screen::list(pt, &found).join("\n"));
    println!();
    // Where TCP alone was enough there is nothing to fall back from.
    if found.len() < FEW && found != [Strategy::plain()] {
        println!(" {}", pt.c(Role::Warn, &format!("ONLY {}, LESS TO FALL BACK ON", found.len())));
    }
    let mut book = book::load();
    let old = book.iter().find(|e| e.name == name).map_or(0, |e| e.strategies.len());
    let question = if old == 0 { "PUT THEM INTO THE BOOK? y / ENTER NO:".to_string() } else { format!("REPLACE THE {old} IN THE BOOK? y / ENTER NO:") };
    // Ctrl+C has ended the search, not the answer.
    find::STOP.store(false, Ordering::Relaxed);
    if !switch::agreed(pt, &question, "y") {
        return Err("NOTHING CHANGED".into());
    }
    book::put(&mut book, Entry { name: name.into(), host: host.into(), found: sys::now(), checked: 0, opens: None, strategies: found });
    book::save(&book)?;
    Ok(true)
}

/// Rust ignores SIGPIPE, so `ZAP | head -n 5` would panic when `head` closes the pipe (and
/// with panic = "abort" that dumps core). One-shot commands restore the Unix default instead.
fn restore_sigpipe() {
    // SAFETY: signal(SIGPIPE, SIG_DFL) has no preconditions; runs before any thread is created.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let pt = Paint::detect();
    let up: Vec<String> = args.iter().map(|a| a.to_ascii_uppercase()).collect();
    let w: Vec<&str> = up.iter().map(String::as_str).collect();
    // These put something back at the end, whoever reads their output.
    if !matches!(w.first(), Some(&("FIND" | "ON" | "OFF" | "DROP" | "REPORT" | "BACK"))) {
        restore_sigpipe();
    }
    let done = |r: Result<(), String>| r.map_or_else(|e| no(&pt, &e), |_| 0);
    let code = match w.as_slice() {
        [] => {
            println!("{}", screen::status(&pt));
            0
        }
        ["HELP"] | ["--HELP"] | ["-H"] => {
            show(&pt, "HELP", screen::help(&pt));
            0
        }
        ["VERSION"] | ["--VERSION"] | ["-V"] => {
            println!("ZAP-{}", paint::VERSION);
            0
        }
        ["LIVE"] => tui::run(&pt),
        ["BOOK"] => {
            show(&pt, "BOOK", screen::book(&pt, None));
            0
        }
        ["BOOK", "WARP"] => {
            show(&pt, "BOOK", screen::book(&pt, Some(WARP)));
            0
        }
        ["LEARNED"] => {
            show(&pt, "LEARNED", screen::learned(&pt));
            0
        }
        ["BOOK", _] => done(site::parse(&args[1]).map(|s| show(&pt, "BOOK", screen::book(&pt, Some(&s.name))))),
        ["FIND", "WARP"] => done(look_warp(&pt)),
        ["FIND", _] => done(look(&pt, &args[1], false)),
        ["FIND", _, "DEEP"] => done(look(&pt, &args[1], true)),
        ["ON"] => done(need_root("ON").and_then(|_| lock()).and_then(|_lock| switch::on(&pt, false))),
        ["ON", "SITES"] => done(need_root("ON SITES").and_then(|_| lock()).and_then(|_lock| switch::on(&pt, true))),
        ["OFF"] => done(need_root("OFF").and_then(|_| lock()).and_then(|_lock| switch::off(&pt))),
        ["REPORT"] => done(need_root("REPORT").and_then(|_| lock()).and_then(|_lock| report::run(&pt))),
        ["DROP", "LEARNED"] => done(drop_learned(&pt)),
        ["DROP", _] => done(drop_site(&pt, &args[1])),
        ["RUN"] => run::run(),
        ["CLEAR"] => run::clear(),
        // Another ZAP at work puts the settings back itself.
        ["BACK"] => done(need_root("BACK").and_then(|_| lock().map_or(Ok(()), |_lock| switch::back()))),
        _ => no(&pt, &format!("NO COMMAND {} (ZAP HELP)", sys::printable(&args.join(" ")))) + 1,
    };
    std::process::exit(code);
}
