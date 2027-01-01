// Copyright (c) 2026 M-ARTS (https://github.com/mx-merts)
// SPDX-License-Identifier: CC-BY-NC-SA-4.0

//! Everything SPINE is made of. The program itself (main.rs) only picks the part that
//! was asked for. It is a library as well because VEIN, the scanner somebody starts by
//! hand, reads files with the same witnesses and must come to the same verdict.

pub mod allow;
pub mod ask;
pub mod audit;
pub mod catch;
pub mod changes;
pub mod clam;
pub mod cli;
pub mod daemon;
pub mod decide;
pub mod decoy;
pub mod engine;
pub mod event;
pub mod fix;
pub mod flaws;
pub mod freeze;
pub mod gate;
pub mod grade;
pub mod kernel;
pub mod lkrg;
pub mod lock;
pub mod look;
pub mod memory;
pub mod mode;
pub mod notify;
pub mod pace;
pub mod panic;
pub mod paste;
pub mod paths;
pub mod quarantine;
pub mod scan;
pub mod screen;
pub mod skin;
pub mod state;
pub mod store;
pub mod sweep;
pub mod urls;
pub mod uses;
pub mod util;
pub mod who;
pub mod witness;
pub mod yara;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
