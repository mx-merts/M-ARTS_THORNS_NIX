//! SKIN: the network membrane of THORNS. Five layers (DNS, TUNNEL, KILLSWITCH, LAN,
//! IDENTITY), each in one of three modes (SEAL, SEVER, ROT).
//!
//!   SKIN                               state
//!   SKIN <LAYER>                       one layer
//!   SKIN LIVE | LOG | HELD             live screen, history, what was refused
//!   SKIN SEAL | SEVER | ROT [LAYER..]  change (root)
//!   SKIN LOGIN                         login page of a cafe, in SEVER (sudo)
//!   SKIN TRUST | DISTRUST              this Wi-Fi is home (root)
//!   SKIN WATCH / NOTIFY / GATE         the services
//!   SKIN GUARDED <id> <program>        starts a guarded program (the wrapper of NixOS)
//!
//! Every word works in small letters too.

mod conf;
mod events;
mod facts;
mod firewall;
mod guard;
mod held;
mod launch;
mod layers;
mod model;
mod net;
mod notify;
mod paint;
mod route;
mod screen;
mod state;
mod sys;
mod tui;
mod watch;

use model::{Layer, Mode};
use paint::{Paint, Role};
use std::env;
use std::io::{self, Write};

fn no(pt: &Paint, text: &str) -> i32 {
    println!(" {} {}", pt.c(Role::Bad, "✖"), pt.c(Role::Bad, text));
    1
}

fn show(pt: &Paint, page: &str, lines: Vec<String>) {
    println!("{}\n\n{}", screen::title(pt, page), lines.join("\n"));
}

/// Commands of SKIN and the watcher never work at the same time.
fn lock() -> Result<sys::Lock, String> {
    sys::lock_exclusive(&sys::p(&format!("{}/lock", state::DIR)))
}

/// Until the watcher has looked at the change: the screen shows what is and not what was.
fn seen(after: std::time::Instant) {
    let old = facts::load();
    for _ in 0..50 {
        sys::sleep_ms(100);
        if after.elapsed().as_millis() > 300 && facts::load() != old {
            return;
        }
        if !old.fresh() {
            return;
        }
    }
}

fn act(pt: &Paint, mode: Mode, asked: Vec<Layer>, yes: bool) -> i32 {
    // Naming all five layers is the same as naming none.
    let whole = asked.is_empty() || asked.len() == Layer::ALL.len();
    let targets: Vec<Layer> = if whole { Layer::ALL.to_vec() } else { asked };
    if !sys::is_root() {
        let shorts: Vec<&str> = targets.iter().map(|l| l.short()).collect();
        let cmd = if whole { mode.name().to_string() } else { format!("{} {}", mode.name(), shorts.join(" ")) };
        return no(pt, &format!("sudo SKIN {cmd}"));
    }
    if whole && mode == Mode::Rot && !yes {
        println!(" {}", pt.c(Role::Bad, "ROT: EVERY LAYER OPEN FOR 30:00"));
        print!(" {} ", pt.c(Role::Warn, "TYPE rot:"));
        let _ = io::stdout().flush();
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
        if !line.trim().eq_ignore_ascii_case("ROT") {
            return no(pt, "NOTHING CHANGED");
        }
        println!();
    }
    let failed = {
        let _lock = match lock() {
            Ok(l) => l,
            Err(e) => return no(pt, &format!("LOCK: {e}")),
        };
        let mut st = state::load();
        let mut new = st.clone();
        targets.iter().for_each(|l| new.set(*l, mode));
        // It would keep the real address, and nobody would know.
        if guard::counts(&new) && !guard::counts(&st) {
            let loose = guard::unguarded(&conf::load());
            if !loose.is_empty() {
                return no(pt, &format!("CLOSE FIRST, STARTED PAST SKIN: {}", loose.join(", ").to_uppercase()));
            }
        }
        // When closing, the timer of ROT is the last thing to go: whatever interrupts this,
        // it still seals.
        if whole && mode == Mode::Rot {
            st.timer = mode.whole_timer_min().map(|m| (mode, sys::now() + m * 60));
        }
        let outcomes = layers::transition(&targets, mode, &mut st);
        // Nothing left that a timer could seal.
        if Layer::ALL.iter().all(|l| st.mode(*l) != Mode::Rot) {
            st.timer = None;
        }
        let _ = state::save(&st);
        layers::event_for(&targets, mode, &outcomes, whole, &net::scan());
        outcomes.into_iter().filter_map(|(l, r)| r.err().map(|e| (l, e))).collect::<Vec<_>>()
    };
    seen(std::time::Instant::now());
    println!("{}", screen::status(pt));
    if !failed.is_empty() {
        println!();
    }
    for (l, e) in &failed {
        no(pt, &format!("{}: {}", l.name(), sys::printable(e)));
    }
    !failed.is_empty() as i32
}

/// SKIN TRUST / DISTRUST: the current Wi-Fi becomes (or stops being) a known
/// network. Stored in /var/lib/skin/known, never in git.
fn trust(pt: &Paint, on: bool) -> i32 {
    if !sys::is_root() {
        return no(pt, if on { "sudo SKIN TRUST" } else { "sudo SKIN DISTRUST" });
    }
    let Some(ssid) = net::scan().ssid else { return no(pt, "NO WI-FI NETWORK") };
    if !on && state::known_nix().contains(&ssid) {
        return no(pt, "SET IN NIX: programs.skin.knownNetworks");
    }
    let done = lock().and_then(|_lock| {
        state::set_trusted(&ssid, on)?;
        layers::apply_firewall(&state::load(), &net::scan())
    });
    if let Err(e) = done {
        return no(pt, &e);
    }
    state::log(if on { "SKIN TRUST" } else { "SKIN DISTRUST" });
    seen(std::time::Instant::now());
    show(pt, "LAN", screen::layer(pt, &screen::view(), Layer::Lan));
    0
}

fn login(pt: &Paint) -> i32 {
    if !sys::is_root() {
        return no(pt, "sudo SKIN LOGIN");
    }
    if let Some(why) = launch::blocked(&state::load()) {
        return no(pt, why);
    }
    launch::start().unwrap_or_else(|e| no(pt, &e))
}

/// Rust ignores SIGPIPE, so `SKIN | head -n 5` would panic when `head` closes
/// the pipe (and with panic = "abort" that dumps core). One-shot commands
/// restore the Unix default instead so piping ends quietly.
fn restore_sigpipe() {
    // SAFETY: signal(SIGPIPE, SIG_DFL) has no preconditions; runs once at
    // startup before any thread is created.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let pt = Paint::detect();
    let up: Vec<String> = args.iter().map(|a| a.to_ascii_uppercase()).collect();
    let w: Vec<&str> = up.iter().map(String::as_str).collect();
    if !matches!(w.first().copied(), Some("WATCH") | Some("NOTIFY")) {
        restore_sigpipe();
    }
    let code = match w.as_slice() {
        [] => {
            println!("{}", screen::status(&pt));
            0
        }
        ["HELP"] | ["--HELP"] | ["-H"] => {
            show(&pt, "HELP", screen::help(&pt));
            0
        }
        ["--VERSION"] | ["-V"] | ["VERSION"] => {
            println!("SKIN-{}", paint::VERSION);
            0
        }
        ["LIVE"] => tui::run(&pt),
        ["LOG"] => {
            show(&pt, "LOG", screen::log(&pt, 40));
            0
        }
        ["HELD"] => {
            show(&pt, "HELD", screen::held(&pt, 30));
            0
        }
        ["LOGIN"] => login(&pt),
        ["GUARDED", _, _, ..] => guard::start(&args[1], &args[2..]),
        ["LOGIN-PAGE"] => launch::login_page(),
        ["GATE", _] => launch::gate(&args[1]),
        ["GATE-DONE", _] => {
            launch::done(&args[1]);
            0
        }
        ["TRUST"] => trust(&pt, true),
        ["DISTRUST"] => trust(&pt, false),
        ["WATCH"] => watch::run(),
        ["NOTIFY"] => notify::run(false),
        ["NOTIFY", "--DRY"] => notify::run(true),
        [one] if Layer::parse(one).is_some() => {
            let l = Layer::parse(one).unwrap();
            show(&pt, l.name(), screen::layer(&pt, &screen::view(), l));
            0
        }
        [mode, rest @ ..] if Mode::parse(mode).is_some() => {
            let mut layers = Vec::new();
            let yes = rest.contains(&"--YES");
            for r in rest.iter().filter(|r| **r != "--YES") {
                match Layer::parse(r) {
                    Some(l) if !layers.contains(&l) => layers.push(l),
                    Some(_) => {}
                    None => std::process::exit(no(&pt, &format!("NO LAYER {} (ID LAN DNS KS TUN)", sys::printable(r))) + 1),
                }
            }
            act(&pt, Mode::parse(mode).unwrap(), layers, yes)
        }
        _ => no(&pt, &format!("NO COMMAND {} (SKIN HELP)", sys::printable(&args.join(" ")))) + 1,
    };
    std::process::exit(code);
}
