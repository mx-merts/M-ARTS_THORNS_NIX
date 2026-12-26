//! Who is that, and who told it to run? Everything PANIC goes by before it lets a
//! program go on that nobody has read yet. A good name is worth nothing here, and
//! neither is a good place: both can be had by anybody.
//!
//!   from THORNS   its package belongs to a generation of THORNS
//!   its desktop   and it belongs to a service that THORNS itself has written down
//!   a hand        and somebody types it, right now, into a shell in a real terminal
//!   its order     and it was not told to run something else
//!
//! All of this was tried out as an attacker on 26 Dec 2026; the tests at the end are
//! what got through that night.

use crate::freeze::{self, package, proc_file, Proc};
use crate::gate::program_of;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Programs with a window for somebody who types.
const TERMINALS: [&str; 8] = ["kitty", "kitten", "konsole", "foot", "alacritty", "ghostty", "tmux", "zellij"];
/// Programs that run others, or code that is no file of their own, next to the
/// interpreters: what matters is what they were told to run.
const RUNNERS: [&str; 34] = [
    "java", "mono", "proton", "bwrap", "env", "box64", "lua", "luajit", "gjs", "gjs-console", "cjs-console", "qjs", "qml", "qmlscene",
    "php", "tclsh", "wish", "expect", "guile", "R", "julia", "deno", "bun", "gawk", "mawk", "awk", "gdb", "lldb", "emacs", "busybox",
    "systemd-run", "xargs", "electron", "flatpak",
];
/// Where programs find code that they load. (Not ZDOTDIR: many have that one set, and the
/// gate guards what a shell reads.)
const LOADERS: [&str; 33] = [
    "LD_PRELOAD", "LD_AUDIT", "BASH_ENV", "LD_LIBRARY_PATH", "GCONV_PATH", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH", "QML_IMPORT_PATH",
    "QML2_IMPORT_PATH", "NIXPKGS_QT6_QML_IMPORT_PATH", "GTK_MODULES", "GTK3_MODULES", "GTK_PATH", "GIO_EXTRA_MODULES", "GIO_MODULE_DIR",
    "GI_TYPELIB_PATH", "GST_PLUGIN_PATH", "GST_PLUGIN_PATH_1_0", "GST_PLUGIN_SYSTEM_PATH_1_0", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
    "PERL5LIB", "PERL5OPT", "RUBYLIB", "RUBYOPT", "NODE_PATH", "NODE_OPTIONS", "LUA_PATH", "LUA_CPATH", "LIBGL_DRIVERS_PATH", "VK_LAYER_PATH",
    "VK_ADD_LAYER_PATH",
];
/// The ones that only an interpreter looks at. Whoever writes programs has them set for his
/// whole session, and the desktop does not care.
const SCRIPTS: [&str; 5] = ["PYTHON", "PERL5", "RUBY", "NODE_", "LUA_"];
/// These come before everything else and have no honest use in a session.
const FIRST: [&str; 3] = ["LD_PRELOAD", "LD_AUDIT", "BASH_ENV"];
/// So long a part of the prompt may take (completion, history), if it has no input.
const PROMPT: u64 = 10;

/// All packages of all generations of THORNS, and its programs with a window. Without
/// the list every package counts: rather a program too few stopped than the desktop.
#[derive(Default, Debug, PartialEq)]
pub struct Rules {
    packages: HashSet<PathBuf>,
    /// The commands in the menu that open a window: "firefox".
    apps: HashSet<String>,
    app_packages: HashSet<PathBuf>,
    /// When PANIC began, in ticks. 0 = not yet.
    pub began: u64,
}

impl Rules {
    /// `list`: every package of every generation, one in a line; "" = nobody knows.
    pub fn new(list: &str, began: u64) -> Rules {
        let mut r = Rules { packages: list.lines().map(PathBuf::from).collect(), began, ..Rules::default() };
        let users = fs::read_dir("/etc/profiles/per-user").into_iter().flatten().flatten().map(|e| e.path());
        for menu in ["/run/current-system/sw".into()].into_iter().chain(users) {
            for f in fs::read_dir(menu.join("share/applications")).into_iter().flatten().flatten() {
                let Some(command) = fs::read_to_string(f.path()).ok().and_then(|t| opens_a_window(&t)) else { continue };
                let name = command.rsplit('/').next().unwrap_or("").to_string();
                if freeze::is_interpreter(&name) || RUNNERS.contains(&name.as_str()) || TERMINALS.contains(&name.as_str()) {
                    continue;
                }
                r.app_packages.extend(fs::canonicalize(menu.join("bin").join(&command)).ok().and_then(|p| package(&p)));
                r.apps.insert(name);
            }
        }
        r
    }

    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }

    pub fn has(&self, exe: &Path) -> bool {
        is_wrapper(exe) || package(exe).is_some_and(|p| self.is_empty() || self.packages.contains(&p))
    }

    /// The same for a path that somebody has written down: links count for what they
    /// lead to.
    fn leads_home(&self, path: &Path) -> bool {
        fs::canonicalize(path).is_ok_and(|p| self.has(&p))
    }

    /// A program with a window, typed or not: it reads what is on the internet.
    pub fn is_app(&self, name: &str) -> bool {
        self.apps.contains(name)
    }

    fn is_part_of_an_app(&self, p: &Proc) -> bool {
        p.args().iter().filter(|a| a.starts_with('/')).filter_map(|a| package(&fs::canonicalize(a).ok()?)).any(|a| self.app_packages.contains(&a))
    }

    /// For the gate, which has no way to ask Nix.
    pub fn save(&self, file: &Path) -> io::Result<()> {
        let mut t = format!("b {}\n", self.began);
        self.packages.iter().for_each(|p| t += &format!("p {}\n", p.display()));
        self.apps.iter().for_each(|a| t += &format!("a {a}\n"));
        self.app_packages.iter().for_each(|p| t += &format!("w {}\n", p.display()));
        let tmp = file.with_extension("tmp");
        fs::write(&tmp, t)?;
        fs::rename(tmp, file)
    }

    pub fn load(file: &Path) -> io::Result<Rules> {
        let mut r = Rules::default();
        for (what, value) in fs::read_to_string(file)?.lines().filter_map(|l| l.split_once(' ')) {
            match what {
                "b" => r.began = value.parse().unwrap_or(0),
                "p" => drop(r.packages.insert(value.into())),
                "a" => drop(r.apps.insert(value.into())),
                "w" => drop(r.app_packages.insert(value.into())),
                _ => {}
            }
        }
        Ok(r)
    }
}

/// NixOS starts sudo, the desktop and a few others through a small program of its own in
/// here. Only root can write there.
pub fn is_wrapper(exe: &Path) -> bool {
    exe.starts_with("/run/wrappers") && !exe.components().any(|c| c.as_os_str() == "..")
}

/// The command of an entry of the menu that opens a window of its own.
fn opens_a_window(entry: &str) -> Option<String> {
    let main = entry.split("\n[").next()?; // after it come the actions of a right click
    let get = |key: &str| main.lines().find_map(|l| l.strip_prefix(key)?.trim_start().strip_prefix('=')).map(str::trim);
    let yes = |key: &str| get(key) == Some("true");
    if get("Type") != Some("Application") || yes("Terminal") || yes("NoDisplay") || yes("Hidden") {
        return None;
    }
    let words = get("Exec")?.split_whitespace().map(|w| w.trim_matches('"'));
    words.skip_while(|w| *w == "env" || w.contains('=')).next().filter(|w| !w.is_empty()).map(str::to_string)
}

// ---- what it was told

pub fn runs_others(p: &Proc) -> bool {
    let name = program_of(p.pid);
    let plain = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    p.script() == Some(true) || ["wine", "ld-linux", "ld.so", "ld-2"].iter().any(|n| name.starts_with(n)) || RUNNERS.contains(&plain)
}

/// Files that its order names, as it sees them: a script, a film, a list of settings.
pub fn named_files(p: &Proc) -> Vec<PathBuf> {
    let cwd = fs::read_link(format!("/proc/{}/cwd", p.pid)).unwrap_or_default();
    let is_file = |f: &PathBuf| fs::metadata(format!("/proc/{}/root{}", p.pid, f.display())).is_ok_and(|m| m.is_file());
    let mut all: Vec<PathBuf> = Vec::new();
    let args = p.args();
    for (i, a) in args.iter().enumerate().take(400).filter(|(_, a)| !a.is_empty() && a.len() < 4096) {
        // The key to the screen: written by the desktop, and no code.
        if i > 0 && args[i - 1].contains("auth") && a.contains("auth") {
            continue;
        }
        let value = a.split_once('=').map(|(_, v)| v);
        let short = (a.starts_with('-') && !a.starts_with("--") && a.is_char_boundary(2)).then(|| a.get(2..).unwrap_or(""));
        let whole = (!a.starts_with('-')).then_some(a.as_str());
        let found = [whole, value, short].into_iter().flatten().filter(|v| !v.is_empty()).map(|v| cwd.join(v.trim_start_matches("file://")));
        all.extend(found.filter(is_file));
    }
    all.dedup();
    all
}

/// Was it told to run something that does not come from THORNS? `kitty +runpy` runs what
/// stands behind it.
pub fn told_foreign(rules: &Rules, p: &Proc) -> bool {
    let kitty = matches!(program_of(p.pid).as_str(), "kitty") && p.args().iter().any(|a| a.starts_with('+') && a != "+kitten");
    kitty || named_files(p).iter().any(|f| !rules.leads_home(f))
}

/// Code that its surroundings make it load, and that does not come from THORNS.
/// `environ`: what it was started with, as in /proc/<pid>/environ. `runs`: it is one that
/// runs scripts.
pub fn foreign_code(rules: &Rules, environ: &str, runs: bool) -> Vec<PathBuf> {
    let counts = |k: &str| LOADERS.contains(&k) && (runs || !SCRIPTS.iter().any(|s| k.starts_with(s)));
    let vars: Vec<(&str, &str)> = environ.split('\0').filter_map(|v| v.split_once('=')).filter(|(k, _)| counts(k)).collect();
    // Firefox puts "libmozsandbox.so" in front of its own children, without a path: it is
    // found where the libraries are, so these have to be ours too.
    let paths = || vars.iter().filter(|(k, _)| *k == "LD_LIBRARY_PATH").flat_map(|(_, v)| v.split(':')).filter(|v| !v.is_empty());
    let found = paths().all(|v| rules.leads_home(Path::new(v)) || package(Path::new(v)).is_some_and(|p| rules.has(&p)));
    let mut out = Vec::new();
    for (key, value) in vars {
        for v in value.split([':', ' ', ';', ',', '=']).filter(|v| !v.is_empty()) {
            let path = Path::new(v);
            // A generation that has just gone, or a line for a library that is not there.
            let system = path.starts_with("/run/current-system") && !v.contains("..");
            let ours = system || rules.leads_home(path) || rules.has(path);
            let foreign = match FIRST.contains(&key) {
                true => !ours && !(v == "libmozsandbox.so" && found),
                // Half of these are folders that nobody has ever made.
                false => !ours && path.is_absolute() && fs::metadata(path).is_ok(),
            };
            if foreign {
                out.push(path.to_path_buf());
            }
        }
    }
    out
}

/// Only what counts from the first moment on; the rest are places to look into.
pub fn preloaded(environ: &str) -> bool {
    environ.split('\0').filter_map(|v| v.split_once('=')).any(|(k, v)| FIRST.contains(&k) && !v.is_empty())
}

/// The part of its surroundings that decides what it runs.
pub fn surroundings(environ: &str) -> String {
    environ.split('\0').filter(|v| v.split_once('=').is_some_and(|(k, _)| LOADERS.contains(&k))).collect::<Vec<_>>().join("\0")
}

// ---- who started it

/// Folders in which a user can write down services of his own, or change those of
/// THORNS. `systemd-run` writes them into "transient".
fn own_places(home: &Path, uid: u32) -> Vec<PathBuf> {
    let run = PathBuf::from(format!("/run/user/{uid}/systemd"));
    let (config, data) = (home.join(".config/systemd"), home.join(".local/share/systemd/user"));
    vec![config.join("user"), config.join("user.control"), data, run.join("user"), run.join("user.control"), run.join("transient")]
}

/// "app-firefox@x.service" and "app-firefox@.service".
fn unit_names(unit: &str) -> Vec<String> {
    let template = unit.split_once('@').and_then(|(a, b)| Some(format!("{a}@.{}", b.rsplit_once('.')?.1)));
    [Some(unit.to_string()), template].into_iter().flatten().collect()
}

fn homes_of(uid: u32) -> Vec<PathBuf> {
    let all = fs::read_dir("/home").into_iter().flatten().flatten().map(|e| e.path());
    all.filter(|h| fs::metadata(h).is_ok_and(|m| m.uid() == uid)).collect()
}

/// Files with which a user has made this service himself.
pub fn own_unit(rules: &Rules, unit: &str, uid: u32) -> Vec<PathBuf> {
    let places: HashSet<PathBuf> = homes_of(uid).iter().chain([&PathBuf::new()]).flat_map(|h| own_places(h, uid)).collect();
    own_unit_in(rules, unit, places.into_iter())
}

fn own_unit_in(rules: &Rules, unit: &str, places: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
    // A process that belongs to no service: an empty name would mean the whole folder.
    let names = if unit.is_empty() { Vec::new() } else { unit_names(unit) };
    let mut out = Vec::new();
    for dir in places.filter(|p| p.is_absolute()) {
        for n in &names {
            let file = dir.join(n);
            // A link to one of THORNS: somebody has only switched it on.
            if fs::symlink_metadata(&file).is_ok() && !rules.leads_home(&file) {
                out.push(file);
            }
            out.extend(fs::read_dir(dir.join(format!("{n}.d"))).into_iter().flatten().flatten().map(|e| e.path()));
        }
    }
    out.sort();
    out
}

/// Is this a service that THORNS has written down, and nobody has changed?
pub fn thorns_unit(rules: &Rules, unit: &str, uid: u32) -> bool {
    let system = ["/etc/systemd/user", "/run/current-system/sw/share/systemd/user"].map(PathBuf::from);
    let there = |n: &String| system.iter().any(|d| fs::metadata(d.join(n)).is_ok_and(|m| m.is_file()));
    unit_names(unit).iter().any(there) && own_unit(rules, unit, uid).is_empty()
}

/// The small services of THORNS itself: they watch the hardware and tell what SPINE and SKIN
/// have to say.
const OURS: [(&str, &str); 5] =
    [("nerv-watch.service", "nerv-"), ("nerv-notify.service", "nerv-"), ("skin-notify.service", "skin-"), ("spine-notify.service", "spine-"), ("spine-decoys.service", "spine-")];

/// The name of the package a file comes from, without its fingerprint: "nerv-0.0.5".
fn package_name(file: &Path) -> Option<String> {
    Some(package(file)?.file_name()?.to_str()?.split_once('-')?.1.to_string())
}

/// Is it a part of one of these? The name proves nothing, and a user can move any program
/// into the group of such a service. So the service has to be the one THORNS has written
/// down, and the program (or the script it runs) from that package, or started by it. The
/// caller has made sure that it is a program of THORNS at all.
pub fn is_ours(rules: &Rules, unit: &str, uid: u32, p: &Proc) -> bool {
    let Some((_, own)) = OURS.iter().find(|(u, _)| *u == unit) else { return false };
    let own_file = |f: &Path| package_name(f).is_some_and(|n| n.starts_with(own)) && rules.leads_home(f);
    let part = |q: &Proc| match runs_others(q) {
        true => q.args().first().filter(|a| a.starts_with('/')).and_then(|a| fs::canonicalize(a).ok()).is_some_and(|f| own_file(&f)) && !told_foreign(rules, q),
        false => q.exe().is_some_and(|f| own_file(&f)),
    };
    let started_by_it = || !runs_others(p) && Proc::read(p.parent).is_some_and(|up| part(&up));
    (part(p) || started_by_it()) && thorns_unit(rules, unit, uid)
}

/// A helper that the user's systemd runs whenever it reads its services again; until it
/// is done nothing can be started. A user can bring his own: those are not from THORNS.
pub fn is_generator(rules: &Rules, unit: &str, p: &Proc) -> bool {
    let place = |f: &Path| f.to_string_lossy().contains("-generators/") && rules.leads_home(f);
    unit == "init.scope" && (p.exe().is_some_and(|e| place(&e)) || (p.script() == Some(true) && named_files(p).first().is_some_and(|f| place(f))))
}

// ---- is somebody typing?

/// The same program with the same start in its memory: a part of a shell that runs on
/// its own, "( ... ) &". Nobody types into that one.
fn is_copy(p: &Proc, of: &Proc) -> bool {
    p.stack != 0 && p.stack == of.stack && p.exe().is_some_and(|e| Some(e) == of.exe())
}

/// `chain`: a shell and everything above it. Does somebody type into it? It says so
/// itself (`Proc::script`), and that is not enough: a program can hold the other end of
/// a terminal and type. So above it there has to be a real one.
fn is_hand(chain: &[Proc], rules: &Rules) -> bool {
    let Some(p) = chain.first() else { return false };
    if p.tty == 0 || p.script() != Some(false) || !p.exe().is_some_and(|e| rules.has(&e)) {
        return false;
    }
    let Some(parent) = chain.get(1) else { return false };
    if p.session == p.pid {
        // Of root: a login without a desktop, su.
        let root = parent.pid > 1 && parent.uids.iter().any(|u| *u == 0);
        let window = || parent.exe().is_some_and(|e| rules.has(&e)) && TERMINALS.contains(&program_of(parent.pid).as_str());
        return root || window();
    }
    // A shell in a shell.
    !is_copy(p, parent) && chain[1..].iter().position(|a| a.pid == p.session).is_some_and(|i| is_hand(&chain[i + 1..], rules))
}

/// The shell of the hand above this one, if there is one: its place in the chain.
fn hand_above(chain: &[Proc], rules: &Rules) -> Option<usize> {
    (1..chain.len()).find(|i| is_hand(&chain[*i..], rules))
}

/// Its own piece of work has the terminal: it, or the program it is a part of. What a
/// shell runs beside that ("&") has not.
fn in_front(new: &[Proc], shell: &Proc) -> bool {
    new.iter().any(|p| p.tty == shell.tty && p.group == p.fore && p.group != shell.group)
}

/// Has somebody typed this, after PANIC began, and waits for it? `chain`: it and
/// everything above it. `now`: in ticks.
pub fn is_typed(chain: &[Proc], rules: &Rules, now: u64, second: u64) -> bool {
    let Some(at) = hand_above(chain, rules) else { return false };
    let (shell, new) = (&chain[at], &chain[..at]);
    if rules.began == 0 || new.iter().any(|p| p.start < rules.began) {
        return false;
    }
    if in_front(new, shell) {
        return true;
    }
    // A part of the prompt, or of the files a shell starts with.
    let first = &new[at - 1];
    let away = fs::read_link(format!("/proc/{}/fd/0", first.pid)).is_ok_and(|f| f == Path::new("/dev/null"));
    first.group == shell.group && shell.group == shell.fore && (!away || now.saturating_sub(first.start) < PROMPT * second)
}

/// A shell somebody types into, or a part of it that he waits for.
pub fn is_shell(chain: &[Proc], rules: &Rules, now: u64, second: u64) -> bool {
    is_hand(chain, rules) || (chain.first().is_some_and(|p| p.script() == Some(false)) && is_typed(chain, rules, now, second))
}

/// It and everything above it, as it is at this moment.
pub fn chain_of(pid: i32) -> Vec<Proc> {
    let mut all: Vec<Proc> = Proc::read(pid).into_iter().collect();
    while let Some(up) = all.last().filter(|p| p.parent > 0 && all.len() < 200).and_then(|p| Proc::read(p.parent)) {
        all.push(up);
    }
    all
}

/// May what was typed run at once? Not a program with a window: that one is read
/// before, like when it is started from the menu. And not a file nobody has read.
pub fn may_be_typed(rules: &Rules, p: &Proc) -> bool {
    let name = program_of(p.pid);
    let window = rules.is_app(&name) || (runs_others(p) && rules.is_part_of_an_app(p));
    !window && !(runs_others(p) && told_foreign(rules, p))
}

pub fn environ(pid: i32) -> String {
    proc_file(pid, "environ").unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;
    use std::process::{Child, Command, Stdio};

    fn child(name: &str, args: &[&str]) -> (Child, Proc) {
        let c = Command::new(name).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let p = Proc::read(c.id() as i32).unwrap();
        (c, p)
    }

    #[test]
    fn a_name_alone_is_no_service_of_thorns() {
        let r = Rules::default();
        assert_eq!(package_name(Path::new("/nix/store/n85sh40ncvzy23i7ngcrzhwffvigq9pv-nerv-0.0.5/bin/NERV")).as_deref(), Some("nerv-0.0.5"));
        assert_eq!(package_name(Path::new("/tmp/nerv-0.0.5/bin/NERV")), None);
        let (mut c, p) = child("sleep", &["5"]);
        assert!(!is_ours(&r, "nerv-watch.service", 1000, &p) && !is_ours(&r, "app-x.service", 1000, &p));
        let _ = (c.kill(), c.wait());
    }

    #[test]
    fn foreign_code_is_seen_wherever_a_program_looks_for_it() {
        let dir = Paths::temp("loads").panic;
        fs::create_dir_all(&dir).unwrap();
        let (r, mine) = (Rules::default(), dir.display().to_string());
        let clean = |e: &str| foreign_code(&r, e, true).is_empty();
        assert!(clean("") && clean("PATH=/x\0HOME=/home/me") && clean("LD_PRELOAD=\0A=b"));
        assert!(clean("LD_PRELOAD=/nix/store/x-a/lib/a.so:/run/current-system/sw/lib/b.so"));
        assert!(!clean("A=b\0LD_PRELOAD=/home/me/x.so") && !clean("BASH_ENV=/tmp/x"));
        assert!(!clean("LD_PRELOAD=/nix/store/x-a/lib/a.so /tmp/x.so") && !clean("LD_AUDIT=x.so"));
        assert!(!clean("LD_PRELOAD=/run/current-system/../../tmp/x.so"));
        // Firefox does this to its children.
        assert!(clean("LD_PRELOAD=libmozsandbox.so\0LD_LIBRARY_PATH=/nix/store/x-a/lib"));
        assert!(!clean(&format!("LD_PRELOAD=libmozsandbox.so\0LD_LIBRARY_PATH={mine}")));
        // 26 Dec 2026: these got through. Only folders that exist: NixOS names many that do not.
        for name in ["LD_LIBRARY_PATH", "QT_PLUGIN_PATH", "GTK_PATH", "PYTHONPATH"] {
            assert_eq!(foreign_code(&r, &format!("{name}=/nix/store/x-a/lib:{mine}"), true), [dir.clone()], "{name}");
            assert!(clean(&format!("{name}=/nix/store/x-a/lib:{mine}/none")), "{name}");
        }
        assert!(!clean(&format!("NODE_OPTIONS=--require={mine}")));
        // The desktop does not look at the settings of a programmer.
        assert!(foreign_code(&r, &format!("PYTHONPATH={mine}\0NODE_PATH={mine}"), false).is_empty());
        assert!(!foreign_code(&r, &format!("QT_PLUGIN_PATH={mine}"), false).is_empty());
        // Everybody can add something to the Nix store.
        let thorns = Rules::new("/nix/store/x-a", 1);
        assert!(foreign_code(&thorns, "LD_PRELOAD=/nix/store/x-a/lib/a.so", true).is_empty());
        assert_eq!(foreign_code(&thorns, "LD_PRELOAD=/nix/store/y-evil/a.so", true).len(), 1);
        assert!(preloaded("LD_PRELOAD=x") && !preloaded("LD_PRELOAD=\0QT_PLUGIN_PATH=/x"));
        assert_eq!(surroundings("A=b\0LD_AUDIT=x\0QT_PLUGIN_PATH=y"), "LD_AUDIT=x\0QT_PLUGIN_PATH=y");
    }

    #[test]
    fn an_order_names_files() {
        let dir = Paths::temp("order").panic;
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a b.txt");
        fs::write(&file, "x").unwrap();
        let (f, r) = (file.to_string_lossy().into_owned(), Rules::default());
        for args in [vec!["-f", f.as_str()], vec!["-f", "/dev/null", &f]] {
            let (mut c, p) = child("tail", &args);
            assert_eq!(named_files(&p), [file.clone()], "{args:?}");
            assert!(told_foreign(&r, &p));
            let _ = (c.kill(), c.wait());
        }
        let (mut c, p) = child("sleep", &["20"]);
        assert!(named_files(&p).is_empty() && !told_foreign(&r, &p) && !runs_others(&p) && may_be_typed(&r, &p));
        let _ = (c.kill(), c.wait());
        // A script somebody types is read first; the order itself he has just seen.
        fs::write(&file, "sleep 20; :").unwrap();
        let (mut c, p) = child("sh", &[&f]);
        assert!(runs_others(&p) && told_foreign(&r, &p) && !may_be_typed(&r, &p));
        let _ = (c.kill(), c.wait());
        let (mut c, p) = child("sh", &["-c", "sleep 1; :"]);
        assert!(runs_others(&p) && may_be_typed(&r, &p));
        let _ = (c.kill(), c.wait());
    }

    #[test]
    fn the_menu_says_what_has_a_window() {
        let e = |more: &str| opens_a_window(&format!("[Desktop Entry]\nType=Application\nName=X\n{more}\n"));
        assert_eq!(e("Exec=firefox %U").as_deref(), Some("firefox"));
        assert_eq!(e("Exec=env A=b /nix/store/x/bin/foo --bar").as_deref(), Some("/nix/store/x/bin/foo"));
        for no in ["Exec=htop\nTerminal=true", "Exec=x\nNoDisplay=true", "Exec=x\nHidden=true", "Exec="] {
            assert_eq!(e(no), None, "{no}");
        }
        assert_eq!(e("Terminal=false\nExec=a\n\n[Desktop Action new]\nExec=b\nTerminal=true").as_deref(), Some("a"));
        assert_eq!(opens_a_window("[Desktop Entry]\nType=Link\nExec=x"), None);
    }

    #[test]
    fn the_gate_reads_what_panic_has_written() {
        let p = Paths::temp("rules");
        let r = Rules {
            packages: HashSet::from(["/nix/store/a-x".into(), "/nix/store/b-y".into()]),
            apps: HashSet::from(["firefox".into()]),
            app_packages: HashSet::from(["/nix/store/a-x".into()]),
            began: 77,
        };
        r.save(&p.state).unwrap();
        let back = Rules::load(&p.state).unwrap();
        assert_eq!(back, r);
        assert!(back.has(Path::new("/nix/store/a-x/bin/x")) && !back.has(Path::new("/nix/store/c-z/bin/x")) && !back.has(Path::new("/home/me/x")));
        assert!(back.has(Path::new("/run/wrappers/wrappers.x/kwin_wayland")) && !back.has(Path::new("/run/wrappers/../../tmp/x")));
        assert!(back.is_app("firefox") && !back.is_app("nano"));
        assert!(Rules::default().has(Path::new("/nix/store/c-z/bin/x")), "without a list everything from the store counts");
    }

    #[test]
    fn a_service_that_somebody_has_made_is_not_one_of_thorns() {
        let dir = Paths::temp("units").panic;
        let (own, r) = (dir.join("user"), Rules::default());
        fs::create_dir_all(own.join("plasma-kded6.service.d")).unwrap();
        fs::create_dir_all(own.join("app-x@.service.d")).unwrap();
        let find = |unit: &str| own_unit_in(&r, unit, [own.clone()].into_iter()).len();
        assert_eq!(find(""), 0, "no service, not all of them");
        assert_eq!(find("plasma-kded6.service"), 0, "an empty folder changes nothing");
        fs::write(own.join("plasma-kded6.service.d/o.conf"), "x").unwrap();
        fs::write(own.join("app-x@.service.d/o.conf"), "x").unwrap();
        fs::write(own.join("evil.service"), "x").unwrap();
        assert_eq!((find("plasma-kded6.service"), find("evil.service"), find("pipewire.service")), (1, 1, 0));
        assert_eq!((find("app-x@1.service"), find("app-y@1.service")), (1, 0));
        assert_eq!(unit_names("a@b.service"), ["a@b.service", "a@.service"]);
        assert!(!thorns_unit(&r, "no-such-thing.service", 1000));
    }

    #[test]
    fn only_the_front_of_a_terminal_is_typed() {
        let p = |pid: i32, group: i32, fore: i32| Proc { pid, group, fore, session: 5, tty: 34816, ..Proc::default() };
        let shell = p(5, 5, 9);
        assert!(in_front(&[p(9, 9, 9)], &shell));
        // Its helper with a piece of work of its own (an editor and its language server).
        assert!(in_front(&[p(12, 12, 9), p(9, 9, 9)], &shell));
        // "( while ...; done ) &" and what it starts.
        assert!(!in_front(&[p(8, 7, 5), p(7, 7, 5)], &p(5, 5, 5)));
        // Another terminal, or none.
        assert!(!in_front(&[Proc { tty: 34817, ..p(9, 9, 9) }], &shell));
        // Nobody types here: no terminal, no shell.
        let me = chain_of(std::process::id() as i32);
        assert!(me.len() > 1 && !is_typed(&me[..1], &Rules::default(), 0, 100));
        assert!(!is_hand(&[Proc::default()], &Rules::default()) && !is_hand(&[], &Rules::default()));
        assert!(!is_typed(&me, &Rules::default(), 0, 100), "PANIC has not begun");
    }

    #[test]
    fn a_part_of_a_shell_is_no_shell() {
        let me = Proc::read(std::process::id() as i32).unwrap();
        assert!(me.stack != 0 && is_copy(&me, &me));
        let (mut c, p) = child("sleep", &["20"]);
        assert!(!is_copy(&p, &me));
        let _ = (c.kill(), c.wait());
    }
}
