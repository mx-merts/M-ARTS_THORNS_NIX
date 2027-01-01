//! The certificate stores of the programs (NSS): Firefox and Thunderbird profiles, and the
//! one that Discord, VS Code, Spotify, Obsidian and Chromium share.
//!
//! Firefox copies a certificate from its policy into the profile and never takes it out
//! again. So what is OFF is looked for in every store, by its content, and deleted there.

use crate::cert;
use crate::store::Cert;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub struct User {
    uid: u32,
    gid: u32,
    home: PathBuf,
}

fn me() -> u32 {
    // SAFETY: never fails.
    unsafe { libc::geteuid() }
}

pub fn is_root() -> bool {
    me() == 0
}

/// Root looks after everybody who can log in, a user after himself.
pub fn users() -> Vec<User> {
    let one = |l: &str| {
        let f: Vec<&str> = l.split(':').collect();
        Some(User { uid: f.get(2)?.parse().ok()?, gid: f.get(3)?.parse().ok()?, home: f.get(5)?.into() })
    };
    let all = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let mine = |u: &User| if is_root() { u.uid == 0 || (1000..65534).contains(&u.uid) } else { u.uid == me() };
    all.lines().filter_map(one).filter(|u| mine(u) && u.home.is_dir()).collect()
}

impl User {
    /// Where a downloaded file may be; root downloads nothing.
    pub fn home(&self) -> Option<&Path> {
        (self.uid != 0).then_some(&self.home)
    }

    /// As the owner of the store, so that its files stay his.
    fn certutil(&self, db: &Path, args: &[&str]) -> Option<String> {
        let mut c = Command::new(if is_root() { "setpriv" } else { "certutil" });
        if is_root() {
            c.args(["--reuid", &self.uid.to_string(), "--regid", &self.gid.to_string(), "--clear-groups", "--", "certutil"]);
        }
        let out = c.arg("-d").arg(format!("sql:{}", db.display())).args(args).env("HOME", &self.home).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// (store, is it the shared one where ON certificates belong?)
    fn stores(&self) -> Vec<(PathBuf, bool)> {
        let h = &self.home;
        let below = |d: PathBuf| fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path()).collect::<Vec<_>>();
        let mut homes = vec![h.clone()];
        homes.extend(below(h.join(".var/app")));
        let mut all = Vec::new();
        for home in &homes {
            for d in [".pki/nssdb", ".local/share/pki/nssdb", "data/pki/nssdb"] {
                all.push((home.join(d), home == h));
            }
            for d in [".mozilla/firefox", ".config/mozilla/firefox", "config/mozilla/firefox", ".thunderbird", ".librewolf"] {
                all.extend(below(home.join(d)).into_iter().map(|p| (p, false)));
            }
        }
        all.retain(|(p, _)| p.join("cert9.db").is_file());
        all
    }

    fn names(&self, db: &Path) -> Option<BTreeSet<String>> {
        let text = self.certutil(db, &["-L"])?;
        let (_, list) = text.split_once("JAR/XPI")?;
        // The last word is the trust ("CT,C,"), before it stands the name.
        Some(list.lines().filter_map(|l| l.trim_end().rsplit_once(char::is_whitespace)).map(|(n, _)| n.trim().to_string()).filter(|n| !n.is_empty()).collect())
    }

    fn under(&self, db: &Path, name: &str) -> Vec<String> {
        self.certutil(db, &["-L", "-a", "-n", name]).map(|t| cert::bodies(&t)).unwrap_or_default()
    }

    /// Everything in a store.
    fn all(&self, db: &Path) -> Option<Vec<(String, String)>> {
        Some(self.names(db)?.into_iter().flat_map(|n| self.under(db, &n).into_iter().map(move |b| (n.clone(), b))).collect())
    }

    /// Brings every store in line with the list, looks again, and says what is not right.
    pub fn align(&self, certs: &[Cert]) -> Vec<String> {
        let mut wrong = Vec::new();
        if certs.is_empty() {
            return wrong;
        }
        for (db, shared) in self.stores() {
            let place = format!("~/{}", db.strip_prefix(&self.home).unwrap_or(&db).display());
            let Some(was) = self.all(&db) else {
                wrong.push(format!("CANNOT READ {place}"));
                continue;
            };
            let mut touched = false;
            for c in certs.iter().filter(|c| !c.on && !c.body.is_empty()) {
                for name in was.iter().filter(|(_, b)| *b == c.body).map(|(n, _)| n) {
                    // One name can stand for several certificates, and only one goes at a
                    // time. What is ON and went with it comes back below.
                    for _ in 0..5 {
                        if !self.under(&db, name).contains(&c.body) || self.certutil(&db, &["-D", "-n", name]).is_none() {
                            break;
                        }
                        touched = true;
                    }
                }
            }
            let here = if touched { self.all(&db).unwrap_or_default() } else { was };
            let has = |list: &[(String, String)], c: &Cert| list.iter().any(|(_, b)| *b == c.body);
            for c in certs.iter().filter(|c| shared && c.on && !c.body.is_empty() && !has(&here, c)) {
                let (name, file) = (format!("NOCER - {}", c.file), c.path());
                self.certutil(&db, &["-A", "-n", &name, "-t", "C,,", "-i", &file.to_string_lossy()]);
                touched = true;
            }
            let here = if touched { self.all(&db).unwrap_or_default() } else { here };
            for c in certs.iter().filter(|c| !c.body.is_empty()) {
                match (c.on, has(&here, c)) {
                    (false, true) => wrong.push(format!("{} IS OFF BUT STILL IN {place}", c.name)),
                    (true, false) if shared => wrong.push(format!("{} IS ON BUT NOT IN {place}", c.name)),
                    _ => {}
                }
            }
        }
        wrong
    }
}

/// Seconds since 1970 at which a process was started.
fn started(pid: &Path, boot: u64) -> Option<u64> {
    let stat = fs::read_to_string(pid.join("stat")).ok()?;
    let ticks: u64 = stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()?;
    // SAFETY: only asks for a number.
    let per = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    Some(boot + ticks / per)
}

/// ".firefox-wrappe" -> "FIREFOX"
fn program(comm: &str) -> String {
    let c = comm.trim().trim_start_matches('.');
    c.split("-wrap").next().unwrap_or(c).trim_end_matches("-bin").to_uppercase()
}

/// Programs that were open when something changed: they know the old list until they are
/// started again.
pub fn to_restart(changed: u64) -> Vec<String> {
    let boot = fs::read_to_string("/proc/stat").unwrap_or_default().lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok()).unwrap_or(0);
    let mut all = BTreeSet::new();
    for p in fs::read_dir("/proc").into_iter().flatten().flatten().map(|e| e.path()) {
        let Ok(comm) = fs::read_to_string(p.join("comm")) else { continue };
        let name = program(&comm);
        let holds = || fs::read_dir(p.join("fd")).into_iter().flatten().flatten().any(|f| fs::read_link(f.path()).is_ok_and(|t| t.ends_with("cert9.db")));
        if (name == "FIREFOX" || holds()) && name != "CERTUTIL" && started(&p, boot).is_some_and(|t| t < changed) {
            all.insert(cert::clean(&name));
        }
    }
    all.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_have_their_own_names() {
        assert_eq!((program(".firefox-wrappe\n"), program("firefox-bin"), program("Discord"), program("code")), ("FIREFOX".into(), "FIREFOX".into(), "DISCORD".into(), "CODE".into()));
    }

    #[test]
    fn this_process_was_started_before_now() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let boot = fs::read_to_string("/proc/stat").unwrap().lines().find_map(|l| l.strip_prefix("btime ")?.parse().ok()).unwrap();
        let t = started(Path::new("/proc/self"), boot).unwrap();
        assert!(t <= now + 1 && t + 3600 > now, "{t} {now}");
    }
}
