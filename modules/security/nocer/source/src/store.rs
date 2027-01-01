//! The certificates and who is told about them.
//!
//! There is no list that could be lost or wrong: a file in `certs/` is a certificate, and a
//! link in `enabled/` turns it on. Everything else is made from these two, and checked.

use crate::cert::{self, Info};
use crate::nss;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

fn place(key: &str, otherwise: &str) -> PathBuf {
    env::var_os(key).map_or_else(|| otherwise.into(), PathBuf::from)
}

fn state() -> PathBuf {
    place("NOCER_STATE_DIR", "/var/lib/nocer")
}

/// What `SSL_CERT_FILE` and its relatives point to.
fn bundle() -> PathBuf {
    place("NOCER_BUNDLE_PATH", "/run/nocer-ca-bundle.crt")
}

fn policy() -> PathBuf {
    state().join("firefox-policies.json")
}

#[derive(Clone, Debug)]
pub struct Cert {
    pub file: String,
    /// The file without its ending, if that is not ambiguous.
    pub name: String,
    pub on: bool,
    /// The certificate itself (cert.rs); empty if the file is broken.
    pub body: String,
    pub info: Info,
}

impl Cert {
    pub fn path(&self) -> PathBuf {
        state().join("certs").join(&self.file)
    }
}

fn names(dir: &str) -> io::Result<BTreeSet<String>> {
    let all = fs::read_dir(state().join(dir))?;
    Ok(all.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| !n.starts_with('.')).collect())
}

fn stem(file: &str) -> &str {
    file.rsplit_once('.').map_or(file, |(s, _)| s)
}

pub fn list() -> io::Result<Vec<Cert>> {
    let (have, on) = (names("certs")?, names("enabled")?);
    let all: BTreeSet<&String> = have.union(&on).collect();
    let one = |file: &String| {
        let path = state().join(if have.contains(file) { "certs" } else { "enabled" }).join(file);
        let body = fs::read_to_string(&path).ok().and_then(|t| cert::bodies(&t).into_iter().next()).unwrap_or_default();
        let alone = all.iter().filter(|f| stem(f) == stem(file)).count() == 1;
        Cert { name: cert::clean(if alone { stem(file) } else { file }), on: on.contains(file), info: cert::info(&path).unwrap_or_default(), file: file.clone(), body }
    };
    let mut list: Vec<Cert> = all.iter().map(|f| one(f)).collect();
    // The same certificate under two names cannot be on and off.
    let on: BTreeSet<String> = list.iter().filter(|c| c.on && !c.body.is_empty()).map(|c| c.body.clone()).collect();
    list.iter_mut().for_each(|c| c.on |= on.contains(&c.body));
    Ok(list)
}

/// A file name, or the name without its ending.
pub fn find<'a>(list: &'a [Cert], name: &str) -> Result<&'a Cert, String> {
    list.iter().find(|c| c.file == name).or_else(|| list.iter().find(|c| c.name == name)).ok_or(format!("no certificate named {}", cert::clean(name)))
}

/// When something was turned on or off the last time.
pub fn changed() -> u64 {
    let t = fs::metadata(state().join("enabled")).and_then(|m| m.modified()).ok();
    t.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs())
}

/// All of it or nothing: no program ever sees half a list.
fn write(p: &Path, text: &str) -> io::Result<()> {
    let tmp = p.with_extension(format!("tmp{}", std::process::id()));
    let done = fs::write(&tmp, text).and_then(|()| fs::set_permissions(&tmp, Permissions::from_mode(0o644))).and_then(|()| fs::rename(&tmp, p));
    if done.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    done
}

/// One at a time: an older run must not write over what a newer one has done.
fn lock() -> io::Result<File> {
    let f = File::create(bundle().with_extension("lock"))?;
    // SAFETY: the descriptor is ours; the lock ends with the file.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

/// The policies of Nix (programs.firefox.policies) and the certificates that are on.
fn policies(list: &[Cert]) -> Value {
    let base = fs::read(place("NOCER_FIREFOX_BASE_POLICY", "/etc/nocer/firefox-base-policies.json"));
    let base = base.ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).filter(|v| v["policies"].is_object());
    let mut v = base.unwrap_or_else(|| json!({"policies": {}}));
    let on: Vec<PathBuf> = list.iter().filter(|c| c.on).map(Cert::path).collect();
    v["policies"]["Certificates"] = json!({"ImportEnterpriseRoots": true, "Install": on});
    v
}

/// Makes everything that root owns from the two folders: the list of all programs, the
/// policy of Firefox, and the setting of the Nix daemon.
fn make(list: &[Cert]) -> io::Result<()> {
    let system = fs::read_to_string(place("NOCER_SYSTEM_CA", "/etc/ssl/certs/ca-certificates.crt")).unwrap_or_default();
    if cert::bodies(&system).is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "the certificates of the system are missing, nothing was changed for the programs"));
    }
    let on: String = list.iter().filter(|c| c.on && !c.body.is_empty()).map(|c| format!("\n{}", cert::pem(&c.body))).collect();
    write(&bundle(), &(system + &on))?;
    write(&policy(), &format!("{:#}", policies(list)))?;
    // Nix reads this only if it is there (default.nix), so without a list it keeps its own.
    write(&place("NOCER_NIX_CONF", "/run/nocer-nix.conf"), &format!("ssl-cert-file = {}\n", bundle().display()))?;
    // NOCER 0.0.4 reads only this. An older generation must not turn on again what is off.
    let old: Vec<Value> = list.iter().enumerate().map(|(i, c)| json!({"id": i + 1, "name": c.file, "file": c.file, "enabled": c.on})).collect();
    write(&state().join("index.json"), &format!("{:#}", json!({"next_id": old.len() + 1, "certs": old})))
}

/// What does not fit the list, in what root has written.
pub fn check(list: &[Cert]) -> Vec<String> {
    let (here, rules) = (fs::read_to_string(bundle()).unwrap_or_default(), fs::read_to_string(policy()).unwrap_or_default());
    let here: BTreeSet<String> = cert::bodies(&here).into_iter().collect();
    let rules: Value = serde_json::from_str(&rules).unwrap_or(Value::Null);
    let install = |c: &Cert| rules["policies"]["Certificates"]["Install"].as_array().is_some_and(|a| a.contains(&json!(c.path())));
    let mut wrong = Vec::new();
    for c in list {
        if c.body.is_empty() {
            wrong.push(format!("{} CANNOT BE READ", c.name));
            continue;
        }
        for (is, what) in [(here.contains(&c.body), "THE SYSTEM LIST"), (install(c), "THE FIREFOX POLICY")] {
            match (c.on, is) {
                (true, false) => wrong.push(format!("{} IS ON BUT NOT IN {what}", c.name)),
                (false, true) => wrong.push(format!("{} IS OFF BUT STILL IN {what}", c.name)),
                _ => {}
            }
        }
    }
    wrong
}

/// Everything in line with the two folders. Gives what is not right afterwards.
pub fn align() -> io::Result<Vec<String>> {
    let list = list()?;
    let mut wrong = check(&list);
    wrong.extend(nss::users().iter().flat_map(|u| u.align(&list)));
    Ok(wrong)
}

/// At boot, and when the certificates of the system change.
pub fn sync() -> io::Result<()> {
    let _one = lock()?;
    make(&list()?)
}

fn link(file: &str) -> PathBuf {
    state().join("enabled").join(file)
}

fn gone(p: &Path) -> io::Result<()> {
    match fs::remove_file(p) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Turns one on or off, everywhere. Gives what is not right afterwards.
pub fn set(name: &str, on: bool) -> Result<Vec<String>, String> {
    let say = |e: io::Error| e.to_string();
    let _one = lock().map_err(say)?;
    let all = list().map_err(say)?;
    let c = find(&all, name)?;
    if on {
        if c.body.is_empty() {
            return Err(format!("{} cannot be read", c.name));
        }
        gone(&link(&c.file)).and_then(|()| symlink(c.path(), link(&c.file))).map_err(say)?;
    } else {
        for same in all.iter().filter(|o| o.file == c.file || (!c.body.is_empty() && o.body == c.body)) {
            gone(&link(&same.file)).map_err(say)?;
        }
    }
    if let Err(e) = list().and_then(|l| make(&l)) {
        if on {
            // Half on is not on.
            let _ = gone(&link(&c.file));
        }
        return Err(e.to_string());
    }
    align().map_err(say)
}

/// Turned off everywhere first. If it is still somewhere it stays on the list, so that it is
/// not forgotten.
pub fn remove(name: &str) -> Result<(), String> {
    let say = |e: io::Error| e.to_string();
    let c = find(&list().map_err(say)?, name)?.clone();
    let start = format!("{} IS OFF BUT", c.name);
    if let Some(w) = set(&c.file, false)?.into_iter().find(|w| w.starts_with(&start)) {
        return Err(format!("not deleted: {w}"));
    }
    gone(&c.path()).map_err(say)?;
    sync().map_err(say)
}

/// A file that waits for a yes: already a copy, so nobody can exchange it meanwhile.
pub struct New {
    file: String,
    pub info: Info,
    copy: PathBuf,
}

impl New {
    pub fn read(src: &Path) -> Result<New, String> {
        let name = src.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let file = cert::clean(&name).trim_start_matches(['.', '-']).to_string();
        if file.is_empty() {
            return Err("the file needs a name".into());
        }
        let copy = state().join(format!(".new{}", std::process::id()));
        let say = |e: io::Error| format!("{file}: {e}");
        cert::normalize(src, &copy).map_err(say)?;
        let mut n = New { file: file.clone(), info: Info::default(), copy };
        let body = cert::bodies(&fs::read_to_string(&n.copy).map_err(say)?).into_iter().next().unwrap_or_default();
        n.info = cert::info(&n.copy).ok_or(format!("{file}: not a valid certificate"))?;
        for c in list().map_err(say)? {
            if c.body == body {
                return Err(format!("already here as {}", c.name));
            }
            if c.file == file {
                return Err(format!("another certificate is named {file}"));
            }
        }
        Ok(n)
    }

    pub fn name(&self) -> &str {
        stem(&self.file)
    }

    /// Added, but off.
    pub fn add(self) -> Result<String, String> {
        let say = |e: io::Error| e.to_string();
        fs::set_permissions(&self.copy, Permissions::from_mode(0o644)).map_err(say)?;
        fs::rename(&self.copy, state().join("certs").join(&self.file)).map_err(say)?;
        sync().map_err(say)?;
        Ok(self.file.clone())
    }
}

impl Drop for New {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.copy);
    }
}
