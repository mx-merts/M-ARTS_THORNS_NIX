// Copyright (c) 2026 M-ARTS (https://github.com/mx-merts)
// SPDX-License-Identifier: CC-BY-NC-SA-4.0

//! VEIN: goes through every file, as fast as the hardware allows, and says what it found.
//! It decides nothing: what is surely malware is locked where it lies, and the rest is up
//! to the user.

mod data;
mod paint;
mod scan;
mod tell;
mod ui;

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

const HELP: &str = "\
usage: VEIN                  the screen: choose, start, watch
       VEIN FULL|ROOT|HOME|BOOT   start at once
       VEIN SPOT <path>      one file or folder
       VEIN LOG              what was found, and what to do about it
       VEIN STOP             end the running scan";

/// Reading every file needs root.
fn as_root(args: &[String]) {
    if !ui::is_root() {
        let e = Command::new("sudo").args(["--", "VEIN"]).args(args).exec();
        eprintln!("VEIN: sudo: {e}");
        exit(1);
    }
}

fn say(r: Result<(), String>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("VEIN: {e}");
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let word = args.first().map(|a| a.trim_start_matches('-').to_uppercase()).unwrap_or_default();
    exit(match word.as_str() {
        "" => {
            as_root(&args);
            ui::run(false)
        }
        "FULL" | "ROOT" | "HOME" | "BOOT" | "SPOT" => {
            let spot = match (word.as_str(), args.get(1)) {
                ("SPOT", None) => exit(say(Err("usage: VEIN SPOT <path>".into()))),
                ("SPOT", Some(p)) => Path::new(p).canonicalize().unwrap_or_else(|e| exit(say(Err(format!("{p}: {e}"))))),
                _ => PathBuf::new(),
            };
            let mut all = vec![word.clone()];
            all.extend((word == "SPOT").then(|| spot.to_string_lossy().into_owned()));
            as_root(&all);
            match ui::start(&word, &spot) {
                Ok(()) => ui::run(false),
                e => say(e),
            }
        }
        "LOG" => ui::run(true),
        "STOP" => {
            as_root(&args);
            say(data::save(&data::run("control.json"), &serde_json::json!({"stop": true})).map_err(|e| e.to_string()))
        }
        "DECIDE" if args.len() == 4 => {
            let log = Path::new(&args[1]);
            // Only a log of VEIN: whoever may run this with sudo must not choose the list.
            let own = data::logs().iter().any(|l| l == log);
            say(if own { data::decide(log, args[2].parse().unwrap_or(usize::MAX), &args[3]) } else { Err("no log of VEIN".into()) })
        }
        "SCAN" => scan::run(&args[1..]),
        "TELL" => tell::run(&args[1..]),
        "VERSION" => {
            println!("vein {}", env!("CARGO_PKG_VERSION"));
            0
        }
        _ => {
            println!("{HELP}");
            i32::from(word != "HELP" && word != "H")
        }
    });
}
