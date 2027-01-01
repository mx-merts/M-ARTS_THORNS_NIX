// Copyright (c) 2026-2027 M-ARTS (https://github.com/mx-merts)
// SPDX-License-Identifier: CC-BY-NC-SA-4.0

//! NOCER: turns the certificates of a network (school, company) on and off without a
//! rebuild. What is on is trusted by the programs of the user, what is off is in none of
//! their stores, and that is checked each time.

mod cert;
mod nss;
mod paint;
mod store;
mod ui;

use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{exit, Command, Stdio};

const HELP: &str = "\
usage: nocer                  the screen
       nocer list             what is on, what is off
       nocer add <file>       add a certificate, it is off at first
       nocer enable <name>    turn it on
       nocer disable <name>   turn it off, everywhere
       nocer remove <name>    turn it off and delete it";

/// Only root may say whom everybody trusts.
fn as_root(args: &[String]) {
    if !nss::is_root() {
        let e = Command::new("sudo").args(["--", "nocer"]).args(args).exec();
        eprintln!("nocer: sudo: {e}");
        exit(1);
    }
}

fn notify(urgency: &str, title: &str, body: &str) {
    let icon = if urgency == "critical" { "dialog-error" } else { "security-medium" };
    let _ = Command::new("notify-send").args(["-a", "NOCER", "-u", urgency, "-i", icon, title, body]).stdin(Stdio::null()).status();
}

/// At login, as the user: Firefox may have been open when something was turned off.
fn login() -> Result<(), String> {
    let list = store::list().map_err(|e| e.to_string())?;
    let on: Vec<&str> = list.iter().filter(|c| c.on).map(|c| c.name.as_str()).collect();
    match on.as_slice() {
        [] => {}
        [one] => notify("normal", &format!("NOCER: {one} is ON"), ""),
        all => notify("normal", &format!("NOCER: {} certificates are ON", all.len()), &all.join(", ")),
    }
    let wrong = store::align().map_err(|e| e.to_string())?;
    if !wrong.is_empty() {
        notify("critical", "NOCER", &wrong.join("\n"));
    }
    Ok(())
}

fn list() -> Result<(), String> {
    let all = store::list().map_err(|e| e.to_string())?;
    if all.is_empty() {
        println!("no certificates");
    }
    for c in &all {
        println!("{}{}{}{}", paint::pad(if c.on { "ON" } else { "OFF" }, 6), paint::pad(&c.name, 32), paint::pad(&c.info.owner, 32), ui::ends(c).0);
    }
    Ok(())
}

/// Says what is not as it should be; then the command has failed.
fn told(what: &str, name: &str, wrong: Vec<String>) -> Result<(), String> {
    if !wrong.is_empty() {
        return Err(wrong.join("\nnocer: "));
    }
    println!("{} {what}", cert::clean(name));
    let open = nss::to_restart(store::changed());
    if !open.is_empty() {
        println!("RESTART {}", open.join(", "));
    }
    Ok(())
}

fn add(file: &str) -> Result<(), String> {
    let new = store::New::read(Path::new(file))?;
    let i = new.info.clone();
    println!("OWNER    {}\nENDS     {}\nSHA-256  {}", i.owner, i.ends, i.finger);
    if !i.ca {
        println!("NOT A CA, TRUSTED ONLY FOR ITSELF");
    }
    let file = new.add()?;
    println!("{file} added, OFF");
    Ok(())
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let word = args.first().map(|a| a.to_lowercase()).unwrap_or_default();
    if word == "add" && args.len() == 2 {
        // sudo may start somewhere else.
        args[1] = std::path::absolute(&args[1]).map_or(args[1].clone(), |p| p.to_string_lossy().into_owned());
    }
    let done = match (word.as_str(), args.get(1).cloned()) {
        ("", _) => {
            as_root(&args);
            exit(ui::run())
        }
        ("list", None) => list(),
        ("sync", None) => store::sync().map_err(|e| e.to_string()),
        ("login", None) => login(),
        ("-v" | "--version" | "version", None) => {
            println!("NOCER-{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ("-h" | "--help" | "help", _) => {
            println!("{HELP}");
            Ok(())
        }
        (w @ ("add" | "enable" | "disable" | "remove"), Some(name)) if args.len() == 2 => {
            as_root(&args);
            match w {
                "add" => add(&name),
                "remove" => store::remove(&name).and_then(|()| told("DELETED", &name, Vec::new())),
                _ => {
                    let on = w == "enable";
                    store::set(&name, on).and_then(|wrong| told(if on { "ON" } else { "OFF" }, &name, wrong))
                }
            }
        }
        _ => Err(HELP.into()),
    };
    if let Err(e) = done {
        eprintln!("nocer: {e}");
        exit(1);
    }
}
