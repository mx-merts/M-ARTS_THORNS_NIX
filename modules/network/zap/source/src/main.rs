//! ZAP: opens sites that the network blocks by looking into the traffic (DPI), without a
//! tunnel. zapret2 does the work; ZAP finds out how (FIND), keeps it in a book and switches it
//! on and off.
//!
//!   ZAP                       state
//!   ZAP LIVE | BOOK           live screen, the strategies
//!   ZAP FIND <link> [DEEP]    looks for strategies (root)
//!   ZAP ON | OFF              (root)
//!   ZAP DROP <site>           (root)
//!   ZAP RUN | CLEAR           zap.service
//!
//! Every word works in small letters too.

mod book;
mod find;
mod paint;
mod run;
mod screen;
mod site;
mod skin;
mod sys;
mod tui;

use book::{Entry, FEW};
use paint::{pad, Paint, Role};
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

/// Tries every site and writes down what came out.
fn check(pt: &Paint, book: &mut [Entry]) {
    for e in book.iter_mut() {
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

fn on(pt: &Paint) -> Result<(), String> {
    need_root("ON")?;
    let _lock = lock()?;
    let mut book = book::load();
    if book.is_empty() {
        return Err("NO SITE YET: sudo ZAP FIND <link>".into());
    }
    run::service("restart").map_err(|e| format!("NOT ON: {e} (journalctl -u zap)"))?;
    // Nothing to try while a tunnel carries everything: the answer would be the tunnel's.
    if skin::load().in_the_way().is_none() {
        check(pt, &mut book);
        book::save(&book)?;
        println!();
    }
    println!("{}", screen::status(pt));
    Ok(())
}

fn off(pt: &Paint) -> Result<(), String> {
    need_root("OFF")?;
    let _lock = lock()?;
    run::service("stop")?;
    println!("{}", screen::status(pt));
    Ok(())
}

fn drop_site(pt: &Paint, link: &str) -> Result<(), String> {
    let s = site::parse(link)?;
    need_root(&format!("DROP {}", s.name))?;
    let _lock = lock()?;
    let mut book = book::load();
    let before = book.len();
    book.retain(|e| e.name != s.name);
    if book.len() == before {
        return Err(format!("NOT IN THE BOOK: {}", s.name));
    }
    book::save(&book)?;
    if run::active().is_some() {
        run::service(if book.is_empty() { "stop" } else { "restart" })?;
    }
    println!("{}", screen::status(pt));
    Ok(())
}

/// y, or nothing changes. What was typed during the search is no answer.
fn agreed(pt: &Paint, question: &str) -> bool {
    if !io::stdin().is_terminal() {
        return false;
    }
    // SAFETY: throws away unread input of the terminal, nothing else.
    unsafe { libc::tcflush(0, libc::TCIFLUSH) };
    print!(" {} ", pt.c(Role::Warn, question));
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
    line.trim().eq_ignore_ascii_case("y")
}

fn look(pt: &Paint, link: &str, deep: bool) -> Result<(), String> {
    let site = site::parse(link)?;
    need_root(&format!("FIND {}{}", site.host, if deep { " DEEP" } else { "" }))?;
    if let Some(why) = skin::load().in_the_way() {
        return Err(why);
    }
    let _lock = lock()?;
    // Its changes would mix with those that are tried.
    let was_on = run::active().is_some();
    if was_on {
        run::service("stop")?;
    }
    println!("{}\n", screen::title(pt, "FIND"));
    value(pt, "SITE", &site.host);
    let all = if deep { "?".to_string() } else { book::short_list().len().to_string() };
    let live = io::stdout().is_terminal();
    let result = find::search(&site, deep, |s, secs| {
        if live {
            print!("\r {} {} OF {all}   FOUND {}   {}\x1b[K", pt.c(Role::Dim, "TRIED    :"), s.tried, pt.c(Role::Good, &s.found.len().to_string()), sys::duration(secs));
            let _ = io::stdout().flush();
        }
    });
    if live {
        println!();
    }
    let answer = result.and_then(|s| keep(pt, &site, s, deep));
    // As it was before, whatever came out. ON tries the sites again.
    if was_on {
        let _ = run::service("start");
    }
    if answer? {
        println!(" {}", pt.c(Role::Good, if was_on { "IN THE BOOK, ZAP IS ON" } else { "IN THE BOOK. NOW: sudo ZAP ON" }));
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
    println!();
    println!("{}", screen::list(pt, &s.found).join("\n"));
    println!();
    if s.found.len() < FEW {
        println!(" {}", pt.c(Role::Warn, &format!("ONLY {}, LESS TO FALL BACK ON", s.found.len())));
    }
    let mut book = book::load();
    let old = book.iter().find(|e| e.name == site.name).map_or(0, |e| e.strategies.len());
    let question = if old == 0 { "PUT THEM INTO THE BOOK? y / ENTER NO:".to_string() } else { format!("REPLACE THE {old} IN THE BOOK? y / ENTER NO:") };
    if !agreed(pt, &question) {
        return Err("NOTHING CHANGED".into());
    }
    book::put(&mut book, Entry { name: site.name.clone(), host: site.host.clone(), found: sys::now(), checked: 0, opens: None, strategies: s.found });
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
    // A search has to take its rules away, whoever reads its output.
    if w.first() != Some(&"FIND") {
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
        ["BOOK", _] => done(site::parse(&args[1]).map(|s| show(&pt, "BOOK", screen::book(&pt, Some(&s.name))))),
        ["FIND", _] => done(look(&pt, &args[1], false)),
        ["FIND", _, "DEEP"] => done(look(&pt, &args[1], true)),
        ["ON"] => done(on(&pt)),
        ["OFF"] => done(off(&pt)),
        ["DROP", _] => done(drop_site(&pt, &args[1])),
        ["RUN"] => run::run(),
        ["CLEAR"] => run::clear(),
        _ => no(&pt, &format!("NO COMMAND {} (ZAP HELP)", sys::printable(&args.join(" ")))) + 1,
    };
    std::process::exit(code);
}
