// Copyright (c) 2026 M-ARTS (https://github.com/mx-merts)
// SPDX-License-Identifier: CC-BY-NC-SA-4.0

//! SPINE - local security event hub, and a gate for malware.
//!
//! It sees and reports everything. In HOLD (the default) it also refuses to
//! open a file that a scanner calls malware, in FIX it also moves it into
//! quarantine, and freezes a program that rewrites a decoy. In PANIC, which only
//! the user starts, the whole computer is held where it is. Only a command of the
//! user deletes a file or ends a program.
//!
//!   SPINE            report
//!   spine daemon     root service: audit log, ClamAV journal, LKRG, system state
//!   spine gate       root service: answers when a program opens a file in the
//!                    risky folders
//!   spine yara       started when the gate needs it: the YARA engine
//!   spine fix-worker started when the gate asks for it (FIX): moves malware into
//!                    quarantine
//!   spine panic-worker  started by `SPINE PANIC`: holds everything until it ends
//!   spine panic-catch   together with it: stops every new program before its first step
//!   spine panic-scan together with it: reads every file and says what may open
//!   spine panic-decide  together with it: asks about what stays shut, and locks it
//!                    away if nobody answers
//!   spine scan-all   once a week: reads every file in the background
//!   spine notify     user service: desktop notifications
//!   spine decoys     user service: puts the decoy files in place
//!   spine changes-check  after every start and once a day: what changed in /boot and
//!                    among the things that start by themselves?
//!   spine boot-check, boot-accept  for rebuild.sh: the same for /boot, before and after
//!   spine event      (sudo) write an event; for other tools

use spine_core::mode::Mode;
use spine_core::{changes, cli, daemon, decide, decoy, engine, fix, gate, notify, panic, paste, sweep, catch, VERSION};


const USAGE: &str = "\
usage: SPINE [command]        (upper or lower case)

  (nothing)       report: mode, what was found, what was stopped

  books
  THREATS         everything dangerous that was found
  ACTIONS         everything SPINE (or you, through SPINE) did
  FLAWS           problems of the system itself
  LOG             all of it, unfiltered            each: [-n N]
  SHOW <number>   one entry in detail
  ASK <number>    what do 70 other scanners say? (VirusTotal; also ASK <file>)
                  only the SHA-256 is sent, never the file

  CHANGES         (sudo) what is different in /boot, and among the things that start
                  by themselves?
  ACCEPT [number ...]   (sudo) that was me: takes exactly what CHANGES has shown

  modes           (sudo; a restart goes on with the same one)
  WATCH           report everything, stop nothing
  HOLD            also refuse to open malware
  FIX             also move what is surely malware into quarantine, and freeze a
                  program that rewrites a decoy

  something is wrong (sudo)
  PANIC           hold everything where it is: no internet, all programs stand
                  still, no new devices. Then read every single file; a program
                  opens when everything that belongs to it is clean. Nothing gets
                  lost. Only HOLD ends it, a restart does not
                  In a terminal it shows what is open and what is held, and asks
                  about files nobody can judge. No answer: quarantine
  PANIC LIVE      only this screen
  PANIC OPEN <program>   open it although nobody can look into some of its files
  PANIC BOOST OFF        read gently even when nobody uses the computer; ON undoes it
  PANIC TEST      what would be stopped? Changes nothing
  PANIC SHOW      the last one in detail

  decisions       (sudo)
  ALLOW <number>  false alarm: let this exact file through
  DENY <number>   take that back
  CLEAR <number>  dealt with; CLEAR ALL for everything
  LOCK <file>     no program may open it any more, in every mode. It stays where it
                  is and as it is. Without a file: what is locked
  UNLOCK <file>   take that back

  quarantine      (sudo, except for the list)
  QUARANTINE      what is in there
  QUARANTINE <number>   lock it away, with its folder if that was just unpacked
                  (QUARANTINE <number> FILE: never the folder)
  RESTORE <number>      false alarm: put it back and allow it
  DELETE <number>       delete it for good; asks first

  frozen programs (sudo)
  THAW <number>   it was no attack: let it go on, and do not freeze it again
  END <number>    end it for good; asks first

  STATUS          is every part running?
  TEST            (sudo) write a test event
  VERSION

  for other programs and services
  event <grade> <src> <title> [detail]      grade: info|low|medium|high|critical
  daemon, gate, yara, yara-build, yara-scan, fix-worker, panic-worker,
  panic-catch, panic-scan, panic-decide, scan-all, notify, decoys, paste,
  changes-check, boot-check, boot-accept";

/// Rust ignores SIGPIPE, so `spine status | head -n 5` would panic when `head`
/// closes the pipe (and with panic = "abort" that dumps core and triggers the
/// desktop crash reporter). One-shot commands restore the Unix default instead:
/// the process just ends quietly, like any other command-line tool.
fn restore_sigpipe() {
    // SAFETY: signal() with SIG_DFL has no preconditions; this runs once at
    // startup, before any thread is created.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL); }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let word = args.first().map(|a| a.to_ascii_lowercase()).unwrap_or_default();
    // The services keep Rust's default (write errors are handled, not fatal).
    if !matches!(word.as_str(), "daemon" | "gate" | "yara" | "fix-worker" | "panic-worker" | "panic-catch" | "panic-scan" | "panic-decide" | "scan-all" | "notify" | "changes-check" | "boot-check" | "boot-accept") {
        restore_sigpipe();
    }
    let rest = args.get(1..).unwrap_or_default();
    let code = match word.as_str() {
        "" | "report" => cli::report(),
        "threats" => cli::threats_book(rest),
        "actions" => cli::book(Some("actions"), rest),
        "flaws" => cli::book(Some("flaws"), rest),
        "log" => cli::book(None, rest),
        "show" => cli::show(rest),
        "ask" => cli::ask(rest),
        "watch" => cli::set_mode(Mode::Watch),
        "hold" => cli::set_mode(Mode::Hold),
        "fix" => cli::set_mode(Mode::Fix),
        "panic" => panic::command(rest),
        "allow" => cli::permit(rest, true),
        "deny" => cli::permit(rest, false),
        "clear" => cli::clear(rest),
        "lock" => cli::lock(rest),
        "unlock" => cli::unlock(rest),
        "quarantine" => cli::quarantine(rest),
        "restore" => cli::restore(rest),
        "delete" => cli::delete(rest),
        "thaw" => cli::thaw(rest),
        "end" => cli::end(rest),
        "changes" => changes::command(rest),
        "accept" => changes::accept_command(rest),
        "changes-check" => changes::check(),
        "boot-check" => changes::boot_check(),
        "boot-accept" => changes::boot_accept(),
        "status" => cli::status(),
        "test" => cli::test(),
        "event" => cli::event(rest),
        "daemon" => daemon::run(),
        "gate" => gate::run(rest),
        "yara" => engine::run(rest),
        "yara-build" => engine::build(rest),
        "yara-scan" => engine::scan_once(rest),
        "fix-worker" => fix::run(rest),
        "notify" => notify::run(),
        "panic-worker" => panic::run(),
        "panic-catch" => catch::run(),
        "panic-scan" => sweep::panic_scan(rest),
        "panic-decide" => decide::run(rest),
        "scan-all" => sweep::scan_all(rest),
        "decoys" => decoy::place(rest),
        "paste" => paste::run(),
        "version" | "--version" | "-v" => {
            println!("spine {VERSION}");
            0
        }
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            0
        }
        other => {
            eprintln!("spine: unknown command '{other}'\n\n{USAGE}");
            2
        }
    };
    std::process::exit(code);
}
