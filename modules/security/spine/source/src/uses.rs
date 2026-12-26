//! Which folders a program uses, remembered from one PANIC to the next.
//!
//! A program that is stopped before its first step has nothing open yet, so nobody can
//! see what it is going to need. On 26 Dec 2026 Firefox was read for 18 minutes, opened,
//! touched one more folder and had to stop again, twice. What was seen once is read
//! before it opens the next time.
//!
//! This only ever adds something to read. Nobody opens because of it, and nobody stays
//! shut because of it: what lies in such a folder counts when the program really uses it.
//! And only settings and caches are remembered (folders that begin with a dot): a film that
//! was opened once from the folder of a game must not put 200 GB in front of a browser.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use crate::sweep::STARTS;
use crate::util;

/// Not seen for so many days: forgotten.
const KEEP: u64 = 60;
/// More than any honest program has; a dishonest one must not fill the disk.
const FOLDERS: usize = 60;
const PROGRAMS: usize = 400;

/// Program -> folder -> the day it was last seen there.
type Seen = BTreeMap<String, BTreeMap<PathBuf, u64>>;

pub struct Uses {
    file: PathBuf,
    now: Mutex<(Seen, bool)>,
}

/// May this one be remembered? `rest`: the path below the home.
fn counts(rest: &Path) -> bool {
    let hidden = rest.to_str().is_some_and(|r| r.starts_with('.') && !r.split('/').any(|p| p == ".."));
    // What starts by itself is read early for everybody (sweep.rs).
    let starts = STARTS.iter().any(|s| rest.starts_with(s));
    hidden && !starts && rest.components().count() >= 2 && !rest.starts_with(".local/share/Trash") && !rest.starts_with(".var/app")
}

impl Uses {
    /// A file that is torn or was written by hand counts as empty.
    pub fn load(file: &Path) -> Uses {
        let mut seen: Seen = fs::read(file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let today = util::now() / 86_400;
        seen.values_mut().for_each(|f| f.retain(|_, day| today.saturating_sub(*day) < KEEP));
        seen.retain(|_, f| !f.is_empty());
        Uses { file: file.into(), now: Mutex::new((seen, false)) }
    }

    fn lock(&self) -> MutexGuard<'_, (Seen, bool)> {
        self.now.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn add<'a>(&self, program: &str, homes: &[PathBuf], folders: impl IntoIterator<Item = &'a PathBuf>) {
        let today = util::now() / 86_400;
        let mut n = self.lock();
        for f in folders.into_iter().filter(|f| homes.iter().any(|h| f.strip_prefix(h).is_ok_and(counts))) {
            if n.0.get(program).and_then(|p| p.get(f)) == Some(&today) || (n.0.len() >= PROGRAMS && !n.0.contains_key(program)) {
                continue;
            }
            let of = n.0.entry(program.into()).or_default();
            if of.len() < FOLDERS || of.contains_key(f) {
                of.insert(f.clone(), today);
                n.1 = true;
            }
        }
    }

    /// The folders of this program below one of these homes, if they are still there.
    pub fn of(&self, program: &str, homes: &[PathBuf]) -> Vec<PathBuf> {
        let all: Vec<PathBuf> = self.lock().0.get(program).into_iter().flat_map(|f| f.keys().cloned()).collect();
        let ours = |f: &PathBuf| homes.iter().any(|h| f.strip_prefix(h).is_ok_and(counts));
        all.into_iter().filter(|f| ours(f) && fs::symlink_metadata(f).is_ok_and(|m| m.is_dir())).collect()
    }

    pub fn save(&self) -> io::Result<()> {
        let mut n = self.lock();
        if !n.1 {
            return Ok(());
        }
        let tmp = self.file.with_extension("tmp");
        let mut f = OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(&serde_json::to_vec(&n.0)?)?;
        f.sync_all()?;
        fs::rename(&tmp, &self.file)?;
        n.1 = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;

    #[test]
    fn remembers_settings_and_caches_and_nothing_else() {
        let p = Paths::temp("uses");
        let home = p.quarantine.join("me");
        let homes = [home.clone()];
        let all: Vec<PathBuf> = [".cache/nvidia", ".config/dconf", "GAMES/RDR2", ".local/share/Trash", ".cache", ".config/../GAMES", ".config/systemd/user", ".config/autostart"].map(|f| home.join(f)).into();
        all.iter().for_each(|f| fs::create_dir_all(f).unwrap());
        let u = Uses::load(&p.uses);
        u.add("firefox", &homes, &all);
        u.add("firefox", &homes, &[PathBuf::from("/etc/ssh"), home.join(".cache/gone")]);
        let right = [home.join(".cache/nvidia"), home.join(".config/dconf")];
        assert_eq!(u.of("firefox", &homes), right);
        u.save().unwrap();
        let again = Uses::load(&p.uses);
        assert_eq!(again.of("firefox", &homes), right);
        assert!(again.of("kate", &homes).is_empty() && again.of("firefox", &["/home/other".into()]).is_empty());
        // A link in its place would lead somewhere else.
        fs::remove_dir(home.join(".cache/nvidia")).unwrap();
        std::os::unix::fs::symlink("/etc", home.join(".cache/nvidia")).unwrap();
        assert_eq!(again.of("firefox", &homes), right[1..]);
    }

    #[test]
    fn a_torn_file_is_an_empty_one_and_old_folders_go() {
        let p = Paths::temp("uses2");
        let home = p.quarantine.join("me");
        fs::create_dir_all(home.join(".cache/x")).unwrap();
        for text in ["", "{\"firefox\": {\"/a", "[1, 2]", &serde_json::json!({"firefox": {home.join(".cache/x").to_str().unwrap(): 20_000}}).to_string()] {
            fs::write(&p.uses, text).unwrap();
            assert!(Uses::load(&p.uses).of("firefox", &[home.clone()]).is_empty(), "{text}");
        }
        let u = Uses::load(&p.uses);
        (0..500).for_each(|i| u.add("x", &[home.clone()], &[home.join(format!(".cache/{i}"))]));
        assert_eq!(u.lock().0["x"].len(), FOLDERS);
    }
}
