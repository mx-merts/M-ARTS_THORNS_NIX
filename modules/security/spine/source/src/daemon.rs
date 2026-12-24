//! `spine daemon`: the root-side collector (runs as the spined service).

use crate::audit::AuditTail;
use crate::event::{self, str_of, Hub};
use crate::flaws::{self, FailedUnits};
use crate::paths::Paths;
use crate::quarantine::Quarantine;
use crate::{clam, kernel, lkrg, state, util, VERSION};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_secs(5);
const SLOW: Duration = Duration::from_secs(60);

pub fn run() -> i32 {
    let paths = Paths::system();
    let hub = Arc::new(Hub::new(paths.clone()));
    if let Err(e) = event::trim_events(&paths.events) {
        eprintln!("spine: cannot shorten the log: {e}");
    }
    hub.emit("info", "spine", "SPINE daemon started", &format!("version {VERSION}"), None);
    // Its own troubles get a fresh try; what is still wrong is reported again.
    hub.solve(|e| str_of(e, "src") == "spine");
    if let Err(e) = flaws::check_last_shutdown(&paths, &hub) {
        eprintln!("spine: cannot write {}: {e}", paths.alive.display());
    }

    if let Err(e) = Quarantine::new(paths.clone()).settle() {
        hub.emit("medium", "spine", "An interrupted quarantine could not be finished", &e.to_string(), None);
    }

    {
        let hub = Arc::clone(&hub);
        thread::spawn(move || clam::run(&hub));
    }
    {
        let hub = Arc::clone(&hub);
        thread::spawn(move || lkrg::run(&hub));
    }

    let started = util::now();
    let mut tail = AuditTail::new(paths.audit_log.clone());
    let mut failed = FailedUnits::new(&paths);
    let mut k = None;
    let mut last_slow: Option<Instant> = None;
    loop {
        if let Err(e) = tail.poll(&hub) {
            hub.emit("medium", "spine", "Audit reader error", &e.to_string(), Some(("audit-error", 3600)));
        }
        if last_slow.map_or(true, |t| t.elapsed() >= SLOW) {
            last_slow = Some(Instant::now());
            k = kernel::check(&paths, &hub, k.as_ref());
            failed.poll(&hub);
            if let Err(e) = state::write(&paths, &hub, &k, started) {
                hub.emit("medium", "spine", "State update error", &e.to_string(), Some(("state-error", 3600)));
            }
            util::give_back_memory();
        }
        thread::sleep(POLL);
    }
}
