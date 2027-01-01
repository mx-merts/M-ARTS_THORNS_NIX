//! Every filesystem location SPINE touches, in one place.

use std::path::PathBuf;

#[derive(Clone)]
pub struct Paths {
    pub events: PathBuf,
    pub state: PathBuf,
    /// Boot id while the daemon runs; left behind when power is cut.
    pub alive: PathBuf,
    /// SHA-256 sums of files the user allowed (false alarms).
    pub allowed: PathBuf,
    /// Files no program may open (lock.rs).
    pub locked: PathBuf,
    /// Fingerprints of files that were found clean (memory.rs): big ones, and all
    /// the others.
    pub clean_big: PathBuf,
    pub clean: PathBuf,
    /// Big files nobody can look into, read like all others.
    pub closed_big: PathBuf,
    /// Folders that programs use (uses.rs).
    pub uses: PathBuf,
    /// Files nobody can look into, which the user opened anyway.
    pub accepted: PathBuf,
    /// SHA-256 sums of the decoys that were seen intact.
    pub decoys: PathBuf,
    /// Records of the quarantine; the files themselves are below files/.
    pub quarantine: PathBuf,
    /// On the disk: the next boot goes on with the same mode.
    pub mode: PathBuf,
    /// Exists while PANIC is wanted, also after a restart. Holds when it began.
    pub panic_on: PathBuf,
    /// Exists once this boot has said which mode it goes on with.
    pub greeted: PathBuf,
    /// Where SKIN writes what it knows (skin.rs).
    pub skin: PathBuf,
    /// Requests of the gate: move this threat into quarantine (FIX).
    pub fix: PathBuf,
    /// Exists after FIX has stopped itself.
    pub fix_stopped: PathBuf,
    /// Programs that were frozen, one file per entry.
    pub frozen: PathBuf,
    /// PANIC: what has to be undone. The folder exists while it lasts.
    pub panic: PathBuf,
    /// What each PANIC saw when it began.
    pub reports: PathBuf,
    pub gate: PathBuf,
    /// Every file that was there and what it was (changes.rs); root only.
    pub changes_known: PathBuf,
    /// How many changes wait, for the report.
    pub changes: PathBuf,
    pub audit_log: PathBuf,
    pub booted_kernel: PathBuf,
    pub latest_kernel: PathBuf,
}

impl Paths {
    /// The real locations on a NixOS system.
    pub fn system() -> Self {
        let dir = PathBuf::from("/var/lib/spine");
        let run = PathBuf::from("/run/spine");
        Paths {
            events: dir.join("events.jsonl"),
            state: dir.join("state.json"),
            alive: dir.join("alive"),
            allowed: dir.join("allowed"),
            locked: dir.join("locked.json"),
            clean_big: dir.join("clean-big"),
            clean: dir.join("clean"),
            closed_big: dir.join("closed-big"),
            uses: dir.join("uses.json"),
            accepted: dir.join("accepted"),
            decoys: dir.join("decoys.json"),
            quarantine: dir.join("quarantine"),
            mode: dir.join("mode"),
            panic_on: dir.join("panic-on"),
            greeted: run.join("greeted"),
            skin: PathBuf::from("/run/skin"),
            fix: run.join("fix"),
            fix_stopped: dir.join("fix-stopped"),
            frozen: run.join("frozen"),
            panic: run.join("panic"),
            reports: dir.join("panic"),
            gate: run.join("gate.json"),
            changes_known: dir.join("changes-known.json"),
            changes: dir.join("changes.json"),
            audit_log: PathBuf::from("/var/log/audit/audit.log"),
            booted_kernel: PathBuf::from("/run/booted-system/kernel"),
            // Newest generation: what the next boot will run. Comparing with
            // /run/current-system would miss `nixos-rebuild boot` upgrades.
            latest_kernel: PathBuf::from("/nix/var/nix/profiles/system/kernel"),
        }
    }

    /// Isolated locations under a fresh temp directory (tests only).
    #[cfg(test)]
    pub fn temp(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("spine-test-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Paths {
            events: dir.join("events.jsonl"),
            state: dir.join("state.json"),
            alive: dir.join("alive"),
            allowed: dir.join("allowed"),
            locked: dir.join("locked.json"),
            clean_big: dir.join("clean-big"),
            clean: dir.join("clean"),
            closed_big: dir.join("closed-big"),
            uses: dir.join("uses.json"),
            accepted: dir.join("accepted"),
            decoys: dir.join("decoys.json"),
            quarantine: dir.join("quarantine"),
            mode: dir.join("mode"),
            panic_on: dir.join("panic-on"),
            greeted: dir.join("greeted"),
            skin: dir.join("skin"),
            fix: dir.join("fix"),
            fix_stopped: dir.join("fix-stopped"),
            frozen: dir.join("frozen"),
            panic: dir.join("panic"),
            reports: dir.join("reports"),
            gate: dir.join("gate.json"),
            changes_known: dir.join("changes-known.json"),
            changes: dir.join("changes.json"),
            audit_log: dir.join("audit.log"),
            booted_kernel: dir.join("booted"),
            latest_kernel: dir.join("latest"),
        }
    }
}
