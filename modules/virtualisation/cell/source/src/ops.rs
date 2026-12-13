// Hucre islemleri: baslatma argumanlari, anlik goruntu (SNAP/RESET), klon
// (SPLIT), dosya alisverisi (FEED/EJECT), menuye ekleme (EXPORT), kaynak
// siniri (LIMIT) ve BlackArch kurulumu.
//
// Dosya islemleri hucre UYURKEN yapilir: uyanik bir hucre ayni anda bir
// sembolik baglantiyi degistirip THORNS'taki bir dosyaya yonlendiremesin.

use crate::devices;
use crate::model::{Channel, Membrane};
use crate::podman::{self, Host, Mode};
use crate::store::{self, Cell};
use crate::ui::{self, bold, cyan, dim, green, yellow};
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const AACHEN: &str = "https://ftp.halifax.rwth-aachen.de/blackarch/$repo/os/$arch";
const ARCH_AACHEN: &str = "https://ftp.halifax.rwth-aachen.de/archlinux/$repo/os/$arch";

pub fn tty() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Bir hucre oturumu: podman argumanlari + (AUD/MIC acikken) oturum boyunca
/// yasayan pw-container. Oturum bitince (Drop) pw-container kapatilir; kisitli
/// soket onunla birlikte yok olur.
pub struct Session {
    pub args: Vec<String>,
    pw: Option<(std::process::Child, PathBuf)>,
}

impl Session {
    /// podman'i calistir, bitmesini bekle, yardimcilari kapat.
    pub fn wait(self) -> Result<i32, String> {
        podman::run_wait(self.args.clone())
    }

    /// Yardimci yoksa bu islemin yerine podman gecer (sinyaller dogrudan
    /// podman'a); AUD/MIC'te pw-container'i kapatabilmek icin bekler.
    pub fn exec(self) -> Result<i32, String> {
        if self.pw.is_none() {
            return Err(podman::exec(self.args.clone()));
        }
        self.wait()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some((mut child, sock)) = self.pw.take() {
            // SIGTERM: pw-container temiz kapanir ve soketi siler.
            let _ = Command::new("kill").args(["-TERM", &child.id().to_string()]).status();
            let _ = child.wait();
            let _ = fs::remove_file(sock);
        }
    }
}

/// pw-container'i baslatir ve actigi kisitli soketin yolunu okur. Profil
/// (pipewire.sec.app-id) WirePlumber'daki izin listesini secer: bkz. default.nix.
/// stdbuf -oL: pw-container ciktisini satir satir yazsin (boru tamponu).
/// setpriv --pdeathsig: CELL beklenmedik sekilde olurse (kill, terminal
/// kapandi) cekirdek pw-container'a SIGTERM gonderir; soket geride kalmaz.
fn start_pipewire(id: &str) -> Result<(std::process::Child, PathBuf), String> {
    use std::io::{BufRead, BufReader};
    let props = format!("{{ \"pipewire.sec.app-id\": \"{id}\" }}");
    let mut child = Command::new("setpriv")
        .args(["--pdeathsig", "TERM", "--", "stdbuf", "-oL", "pw-container", "-P", &props])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("pw-container: {e}"))?;
    let out = child.stdout.take().ok_or("pw-container: no stdout")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(out).read_line(&mut line);
        let _ = tx.send(line);
    });
    let line = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap_or_default();
    match parse_pw_socket(&line) {
        Some(p) => Ok((child, p)),
        None => {
            let _ = child.kill();
            let _ = child.wait();
            Err(format!("AUD/MIC: pw-container did not start (got '{}')", line.trim()))
        }
    }
}

/// "new socket: /tmp/pipewire-XXXXXX" -> yol.
fn parse_pw_socket(line: &str) -> Option<PathBuf> {
    let p = line.trim().strip_prefix("new socket:")?.trim();
    (p.starts_with('/') && !p.contains(char::is_whitespace)).then(|| PathBuf::from(p))
}

/// AUD/MIC kanallarina gore WirePlumber profili.
pub fn pipewire_profile(aud: bool, mic: bool) -> Option<&'static str> {
    match (aud, mic) {
        (true, true) => Some("cell.aud-mic"),
        (true, false) => Some("cell.aud"),
        (false, true) => Some("cell.mic"),
        (false, false) => None,
    }
}

/// podman run argumanlari + bu oturumluk host kaynaklari (USB secimi, ses).
pub fn launch_args(cell: &Cell, mode: &Mode, tty: bool) -> Result<Session, String> {
    let mut host = Host::detect(cell)?;
    if cell.cfg.has(Channel::Shr) {
        fs::create_dir_all(&host.share).map_err(|e| format!("mkdir {}: {e}", host.share.display()))?;
    }
    fs::create_dir_all(cell.home()).map_err(|e| format!("mkdir {}: {e}", cell.home().display()))?;
    if !cell.root().is_dir() {
        return Err(format!("{} has no root filesystem ({})", cell.cfg.name, cell.root().display()));
    }
    ensure_machine_id(&cell.root())?;
    if cell.cfg.has(Channel::Usb) {
        host.usb = choose_usb(tty)?;
    }
    let mut pw = None;
    let profile = pipewire_profile(cell.cfg.has(Channel::Aud), cell.cfg.has(Channel::Mic));
    if let (Some(id), Membrane::Bare) = (profile, cell.cfg.membrane) {
        let (child, sock) = start_pipewire(id)?;
        host.pipewire = Some(sock.clone());
        pw = Some((child, sock));
    }
    // Hata olursa Session dusurulur ve pw-container kapatilir.
    let mut s = Session { args: Vec::new(), pw };
    s.args = podman::run_args(&cell.cfg, &cell.root(), &cell.home(), &host, mode, tty)?;
    Ok(s)
}

/// Yavas baglanti icin pacman: buyuk paketler hatti doldurunca kucuk .sig
/// dosyalari 10 sn bayt alamiyor ve pacman tum islemi iptal ediyordu
/// ("Operation too slow"). Zaman asimi kapali, ayni anda 2 indirme.
pub fn tune_pacman(root: &Path) {
    let f = root.join("etc/pacman.conf");
    if !inside(&f, root) || fs::symlink_metadata(&f).map(|m| !m.is_file()).unwrap_or(true) {
        return;
    }
    let cur = fs::read_to_string(&f).unwrap_or_default();
    let new = tuned_pacman_conf(&cur);
    if new != cur {
        let _ = fs::write(&f, new);
    }
}

fn tuned_pacman_conf(cur: &str) -> String {
    // Arch imajinda IKI [options] bolumu var (sonuncusu NoExtract icin);
    // satir sadece ilkinin altina, bir kez eklenir.
    let mut has_timeout = cur.lines().any(|l| l.trim() == "DisableDownloadTimeout");
    let mut out = String::new();
    for l in cur.lines() {
        if l.trim_start().starts_with("ParallelDownloads") {
            out.push_str("ParallelDownloads = 2\n");
            continue;
        }
        out.push_str(l);
        out.push('\n');
        if l.trim() == "[options]" && !has_timeout {
            out.push_str("DisableDownloadTimeout\n");
            has_timeout = true;
        }
    }
    out
}

/// Hucrelerin diskte kapladigi yer (bayt), tek "podman unshare du" ile.
pub fn sizes(cells: &[Cell]) -> std::collections::HashMap<String, u64> {
    let dirs: Vec<String> = cells.iter().map(|c| c.dir.to_string_lossy().to_string()).collect();
    let mut args = vec!["du", "-sb", "--"];
    args.extend(dirs.iter().map(|s| s.as_str()));
    let out = podman::unshare_output(&args).unwrap_or_default();
    let mut m = std::collections::HashMap::new();
    for l in out.lines() {
        if let Some((b, p)) = l.split_once('\t') {
            if let (Ok(b), Some(c)) = (b.trim().parse::<u64>(), cells.iter().find(|c| c.dir.to_string_lossy() == p)) {
                m.insert(c.cfg.name.clone(), b);
            }
        }
    }
    m
}

pub fn human(b: u64) -> String {
    if b >= 1 << 30 {
        format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64)
    } else {
        mib(b)
    }
}

/// Uyuyan hucrelerin pacman onbellegini (var/cache/pacman/pkg) bosaltir.
/// Yol hucre disina isaret ediyorsa (sembolik baglanti) dokunulmaz.
pub fn trim() -> Result<(), String> {
    let cells = store::list()?;
    let awake = podman::awake().unwrap_or_default();
    let mut dirs: Vec<(String, String)> = Vec::new();
    for c in &cells {
        if awake.contains(&c.cfg.name) {
            println!("  {} {} is awake, skipped", dim("TRIM"), c.cfg.name);
            continue;
        }
        let d = c.root().join("var/cache/pacman/pkg");
        if !d.is_dir() || !inside(&d, &c.root()) {
            continue;
        }
        if let Ok(real) = fs::canonicalize(&d) {
            dirs.push((c.cfg.name.clone(), real.to_string_lossy().to_string()));
        }
    }
    if dirs.is_empty() {
        println!("{} nothing to trim", bold("CELL"));
        return Ok(());
    }
    // find -P (varsayilan): baglantilari takip etmez; -mindepth 1: klasor kalir.
    let script = "for d in \"$@\"; do b=$(du -sb -- \"$d\" | cut -f1); find \"$d\" -mindepth 1 -delete; a=$(du -sb -- \"$d\" | cut -f1); echo \"$((b-a))\"; done";
    let mut args = vec!["sh", "-c", script, "trim"];
    args.extend(dirs.iter().map(|(_, d)| d.as_str()));
    let out = podman::unshare_output(&args)?;
    let freed: Vec<u64> = out.lines().filter_map(|l| l.trim().parse().ok()).collect();
    let mut total = 0;
    for ((name, _), b) in dirs.iter().zip(freed.iter()) {
        println!("  {} {} {}", cyan("TRIM"), ui::pad(name, 14), human(*b));
        total += b;
    }
    println!("{} freed {}", green("CELL:"), human(total));
    Ok(())
}

/// Yeni hucrenin ayna listesinin basina Aachen (BlackArch ile ayni yer):
/// imajdaki tek CDN aynasi yavas kalinca pacman takiliyordu.
pub fn prefer_mirror(root: &Path) {
    let f = root.join("etc/pacman.d/mirrorlist");
    if !inside(&f, root) || fs::symlink_metadata(&f).map(|m| !m.is_file()).unwrap_or(true) {
        return;
    }
    let cur = fs::read_to_string(&f).unwrap_or_default();
    if !cur.contains(ARCH_AACHEN) {
        let _ = fs::write(&f, format!("Server = {ARCH_AACHEN}\n{cur}"));
    }
}

fn choose_usb(tty: bool) -> Result<Option<PathBuf>, String> {
    let list = devices::usb_devices();
    if list.is_empty() {
        println!("  {}", yellow("USB: no USB device plugged in; none given"));
        return Ok(None);
    }
    if !tty {
        println!("  {}", yellow("USB: needs a terminal to choose; none given"));
        return Ok(None);
    }
    println!("{} USB device for this session:", bold("CELL"));
    let mut items: Vec<String> = list.iter().map(|u| format!("{}  {}  {}", u.id, u.name, dim(&u.dev.to_string_lossy()))).collect();
    items.push(dim("none"));
    match ui::select(&items, 0, "↑↓ move   1-9 jump   Enter select   q cancel")? {
        Some(i) if i < list.len() => Ok(Some(list[i].dev.clone())),
        Some(_) => Ok(None),
        None => Err("cancelled".into()),
    }
}

/// Imajda /etc/machine-id yok: systemd araclari "uninitialized /etc/" der.
/// Hucreye kendine ait RASTGELE bir kimlik yazilir (THORNS'unki kopyalanmaz).
/// Hucre uyurken cagrilir; etc/ veya dosya hucre disina isaret ediyorsa
/// (sembolik baglanti) hicbir sey yazilmaz.
pub fn ensure_machine_id(root: &Path) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    let etc = root.join("etc");
    if !inside(&etc, root) || fs::symlink_metadata(&etc).map(|m| !m.is_dir()).unwrap_or(true) {
        return Ok(());
    }
    let f = etc.join("machine-id");
    match fs::symlink_metadata(&f) {
        Ok(m) if !m.file_type().is_file() => return Ok(()),
        Ok(_) => {
            let cur = fs::read_to_string(&f).unwrap_or_default();
            let cur = cur.trim();
            if cur.len() == 32 && cur.chars().all(|c| c.is_ascii_hexdigit()) {
                return Ok(());
            }
            // Bos / "uninitialized": salt okunur olabilir, once kaldir.
            fs::remove_file(&f).map_err(|e| format!("machine-id: {e}"))?;
        }
        Err(_) => {}
    }
    let mut b = [0u8; 16];
    fs::File::open("/dev/urandom").and_then(|mut r| r.read_exact(&mut b)).map_err(|e| format!("urandom: {e}"))?;
    let id: String = b.iter().map(|x| format!("{x:02x}")).collect();
    // O_NOFOLLOW: arada baglantiya donusmus olsa bile takip edilmez.
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o444)
        .custom_flags(0o400000)
        .open(&f)
        .map_err(|e| format!("machine-id: {e}"))?;
    out.write_all(format!("{id}\n").as_bytes()).map_err(|e| format!("machine-id: {e}"))
}

pub fn require_asleep(cell: &Cell, what: &str) -> Result<(), String> {
    if podman::awake()?.contains(&cell.cfg.name) {
        return Err(format!("{} is awake; {what} needs it asleep (CELL SLEEP {})", cell.cfg.name, cell.cfg.name));
    }
    Ok(())
}

// ------------------------------------------------------------- SNAP / RESET

fn snaps_dir(cell: &Cell) -> PathBuf {
    cell.dir.join("snaps")
}

fn snap_file(cell: &Cell, name: &str) -> PathBuf {
    snaps_dir(cell).join(format!("{name}.tar.zst"))
}

pub fn validate_snap(name: &str) -> Result<(), String> {
    if name.eq_ignore_ascii_case("drop") {
        return Err("'drop' is a command (CELL <cell> SNAP DROP <name>)".into());
    }
    if name.is_empty() || name.len() > 32 || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) || name.starts_with('.') {
        return Err(format!("bad snapshot name '{name}' (a-z 0-9 - _ ., 1-32)"));
    }
    Ok(())
}

/// Hucrenin SISTEMINI (root/) arsivler; ev klasoru (home/) dahil degil.
pub fn snap_take(cell: &Cell, name: &str) -> Result<(), String> {
    validate_snap(name)?;
    require_asleep(cell, "SNAP")?;
    let f = snap_file(cell, name);
    if f.exists() {
        return Err(format!("snapshot '{name}' already exists"));
    }
    fs::create_dir_all(snaps_dir(cell)).map_err(|e| format!("mkdir: {e}"))?;
    let tmp = snaps_dir(cell).join(format!(".{name}.tmp"));
    let dir = cell.dir.to_string_lossy().to_string();
    let t = tmp.to_string_lossy().to_string();
    println!("  {} snapshot '{name}' of {} ...", cyan("SNAP"), cell.cfg.name);
    let r = podman::unshare(&["tar", "--zstd", "--warning=no-file-ignored", "-C", &dir, "-cf", &t, "root"]);
    if let Err(e) = r {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, &f).map_err(|e| format!("save snapshot: {e}"))?;
    println!("{} {} snapshot '{}' saved ({})", green("CELL:"), bold(&cell.cfg.name), name, size_of(&f));
    Ok(())
}

pub fn snap_list(cell: &Cell) -> Result<(), String> {
    let mut v: Vec<(String, SystemTime, u64)> = fs::read_dir(snaps_dir(cell))
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    let n = n.strip_suffix(".tar.zst")?.to_string();
                    if n.starts_with('.') {
                        return None;
                    }
                    let m = e.metadata().ok()?;
                    Some((n, m.modified().ok()?, m.len()))
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort_by_key(|x| x.1);
    println!("{} {} snapshots", bold("CELL"), bold(&cell.cfg.name));
    if v.is_empty() {
        println!("  none · {}", bold(&format!("CELL {} SNAP <name>", cell.cfg.name)));
        return Ok(());
    }
    for (n, t, s) in v {
        println!("  {} {} {}", ui::pad(&n, 16), dim(&fmt_time(t)), mib(s));
    }
    Ok(())
}

/// Tek bir anlik goruntuyu siler (sorar).
pub fn snap_drop(cell: &Cell, name: &str) -> Result<(), String> {
    validate_snap(name)?;
    let f = snap_file(cell, name);
    if !f.is_file() {
        return Err(format!("no snapshot '{name}' (CELL {} SNAP)", cell.cfg.name));
    }
    println!("{} delete snapshot '{name}' of {} ({})?", yellow("CELL:"), bold(&cell.cfg.name), size_of(&f));
    if !ui::confirm("  Continue?", false)? {
        return Err("cancelled".into());
    }
    fs::remove_file(&f).map_err(|e| format!("delete: {e}"))?;
    println!("{} snapshot '{name}' of {} deleted", green("CELL:"), bold(&cell.cfg.name));
    Ok(())
}

pub fn reset(cell: &Cell, name: &str, wipe_home: bool) -> Result<(), String> {
    validate_snap(name)?;
    require_asleep(cell, "RESET")?;
    let f = snap_file(cell, name);
    if !f.exists() {
        return Err(format!("no snapshot '{name}' (CELL {} SNAP)", cell.cfg.name));
    }
    let what = if wipe_home { "its system AND home folder" } else { "its system (home folder kept)" };
    println!("{} reset {} to '{name}': {what} goes back.", yellow("CELL:"), bold(&cell.cfg.name));
    if !ui::confirm("  Continue?", false)? {
        return Err("cancelled".into());
    }
    // Once yana ac, sonra degistir: arsiv bozuksa eski sistem yerinde kalir.
    let tmp = cell.dir.join(".reset");
    let t = tmp.to_string_lossy().to_string();
    podman::unshare(&["rm", "-rf", "--", &t])?;
    fs::create_dir_all(&tmp).map_err(|e| format!("mkdir: {e}"))?;
    if let Err(e) = podman::unshare(&["tar", "--zstd", "-C", &t, "-xf", &f.to_string_lossy()]) {
        let _ = podman::unshare(&["rm", "-rf", "--", &t]);
        return Err(e);
    }
    // Degis-tokus podman unshare icinde: dosyalar alt-kimliklere ait ve kok
    // klasorun izinleri ne olursa olsun hucrenin root'u (DAC_OVERRIDE)
    // tasiyabilir. (fs::rename m-arts olarak "Permission denied" verdi ve
    // hucreyi kok klasorsuz birakti; 30 Kasim, pent.)
    // Sira: eski -> .old-root, yeni -> root; ikinci adim olmazsa eski geri.
    let root = cell.root().to_string_lossy().to_string();
    let old = cell.dir.join(".old-root").to_string_lossy().to_string();
    let new = tmp.join("root").to_string_lossy().to_string();
    podman::unshare(&["rm", "-rf", "--", &old])?;
    if cell.root().exists() {
        podman::unshare(&["mv", "-T", "--", &root, &old])?;
    }
    if let Err(e) = podman::unshare(&["mv", "-T", "--", &new, &root]) {
        let _ = podman::unshare(&["mv", "-T", "--", &old, &root]);
        return Err(format!("{e}: old system kept"));
    }
    let _ = podman::unshare(&["rm", "-rf", "--", &old, &t]);
    if wipe_home {
        podman::unshare(&["rm", "-rf", "--", &cell.home().to_string_lossy()])?;
        fs::create_dir_all(cell.home()).map_err(|e| format!("mkdir: {e}"))?;
    }
    println!("{} {} is back at '{name}'", green("CELL:"), bold(&cell.cfg.name));
    Ok(())
}

// ------------------------------------------------------------------ SPLIT

pub fn split(cell: &Cell, new_name: &str) -> Result<(), String> {
    crate::model::validate_name(new_name)?;
    if store::exists(new_name)? {
        return Err(format!("cell '{new_name}' already exists"));
    }
    require_asleep(cell, "SPLIT")?;
    let dst = store::base_dir()?.join(new_name);
    println!("  {} {} -> {} ...", cyan("SPLIT"), cell.cfg.name, new_name);
    podman::unshare(&["cp", "-a", "--", &cell.dir.to_string_lossy(), &dst.to_string_lossy()])?;
    let mut cfg = cell.cfg.clone();
    cfg.name = new_name.to_string();
    Cell { cfg, dir: dst }.save()?;
    println!("{} {} split into {}", green("CELL:"), bold(&cell.cfg.name), bold(new_name));
    Ok(())
}

// ----------------------------------------------------------- FEED / EJECT

fn inside(path: &Path, base: &Path) -> bool {
    match (fs::canonicalize(path), fs::canonicalize(base)) {
        (Ok(p), Ok(b)) => p.starts_with(b),
        _ => false,
    }
}

/// THORNS'taki dosyalari hucrenin ev klasorune (/root) kopyalar.
/// -H: komut satirindaki sembolik baglanti takip edilir (NixOS /etc/...).
pub fn feed(cell: &Cell, files: &[String]) -> Result<(), String> {
    if files.is_empty() {
        return Err(format!("usage: CELL {} FEED <file..>", cell.cfg.name));
    }
    require_asleep(cell, "FEED")?;
    let home = cell.home();
    fs::create_dir_all(&home).map_err(|e| format!("mkdir: {e}"))?;
    for f in files {
        let src = Path::new(f);
        let base = src.file_name().ok_or_else(|| format!("bad path '{f}'"))?;
        if !src.exists() {
            return Err(format!("{f}: not found"));
        }
        let dst = home.join(base);
        // Var olan hedef (hucrenin koydugu bir sembolik baglanti olabilir) ezilmez.
        if fs::symlink_metadata(&dst).is_ok() {
            return Err(format!("/root/{} already exists in the cell", base.to_string_lossy()));
        }
        let st = Command::new("cp")
            .args(["-RH", "--no-preserve=ownership", "--"])
            .arg(src)
            .arg(&dst)
            .status()
            .map_err(|e| format!("cp: {e}"))?;
        if !st.success() {
            return Err(format!("copying {f} failed"));
        }
        println!("{} {} -> {}:/root/{}", green("FEED"), f, cell.cfg.name, base.to_string_lossy());
    }
    Ok(())
}

/// Hucredeki dosyalari ~/Cells/<hucre>/ altina kopyalar. Goreli yol /root'a
/// gore. Hucrenin disina isaret eden yollar (sembolik baglanti) reddedilir.
pub fn eject(cell: &Cell, paths: &[String]) -> Result<(), String> {
    if paths.is_empty() {
        return Err(format!("usage: CELL {} EJECT <path..>", cell.cfg.name));
    }
    require_asleep(cell, "EJECT")?;
    let out = cell.share()?;
    fs::create_dir_all(&out).map_err(|e| format!("mkdir {}: {e}", out.display()))?;
    for p in paths {
        let (src, base) = map_cell_path(cell, p);
        let ok = if src.starts_with(cell.home()) { inside(&src, &cell.home()) } else { inside(&src, &cell.root()) };
        if !ok {
            return Err(format!("{p}: not found in the cell (or points outside it)"));
        }
        let name = src.file_name().map(|s| s.to_os_string()).ok_or_else(|| format!("bad path '{p}'"))?;
        let dst = out.join(&name);
        if fs::symlink_metadata(&dst).is_ok() {
            return Err(format!("{} already exists", dst.display()));
        }
        // -d: sembolik baglantilari baglanti olarak kopyala (takip etme).
        podman::unshare(&["cp", "-dR", "--preserve=mode,timestamps", "--", &src.to_string_lossy(), &dst.to_string_lossy()])?;
        println!("{} {}:{} -> {}", green("EJECT"), cell.cfg.name, base, dst.display());
    }
    Ok(())
}

/// Hucre icindeki yolu THORNS'taki yoluna cevirir. /root -> home/.
fn map_cell_path(cell: &Cell, p: &str) -> (PathBuf, String) {
    let shown = if p.starts_with('/') { p.to_string() } else { format!("/root/{p}") };
    let rel = shown.trim_start_matches('/');
    let path = match rel.strip_prefix("root") {
        Some("") => cell.home(),
        Some(r) if r.starts_with('/') => cell.home().join(r.trim_start_matches('/')),
        _ => cell.root().join(rel),
    };
    (path, shown)
}

// ----------------------------------------------------------------- EXPORT

fn apps_dir() -> Result<PathBuf, String> {
    match std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        Some(d) => Ok(PathBuf::from(d).join("applications")),
        None => Ok(store::home()?.join(".local/share/applications")),
    }
}

fn entry_path(cell: &str, app: &str) -> Result<PathBuf, String> {
    Ok(apps_dir()?.join(format!("cell-{cell}-{app}.desktop")))
}

struct Desktop {
    name: Option<String>,
    exec: Option<String>,
    icon: Option<String>,
}

fn parse_desktop(text: &str) -> Desktop {
    let mut d = Desktop { name: None, exec: None, icon: None };
    let mut in_main = false;
    for l in text.lines() {
        let l = l.trim();
        if l.starts_with('[') {
            in_main = l == "[Desktop Entry]";
            continue;
        }
        if !in_main {
            continue;
        }
        if let Some(v) = l.strip_prefix("Name=") {
            d.name.get_or_insert(v.to_string());
        } else if let Some(v) = l.strip_prefix("Exec=") {
            d.exec.get_or_insert(v.to_string());
        } else if let Some(v) = l.strip_prefix("Icon=") {
            d.icon.get_or_insert(v.to_string());
        }
    }
    d
}

/// Exec satirindan %f %U (tirnakli "%f" / '%U' dahil) alan kodlarini atar.
fn clean_exec(exec: &str) -> String {
    exec.split_whitespace()
        .filter(|t| !t.trim_matches(['"', '\'']).starts_with('%'))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn export(cell: &Cell, args: &[String]) -> Result<(), String> {
    let remove = args.iter().any(|a| a == "--remove");
    let app = args.iter().find(|a| !a.starts_with("--"));
    let Some(app) = app else { return export_list(cell) };
    if app.is_empty() || !app.chars().all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c)) {
        return Err(format!("bad app name '{app}'"));
    }
    let entry = entry_path(&cell.cfg.name, app)?;
    if remove {
        fs::remove_file(&entry).map_err(|_| format!("{app} is not exported from {}", cell.cfg.name))?;
        println!("{} {} removed from the menu", cyan("EXPORT"), app);
        return Ok(());
    }
    require_asleep(cell, "EXPORT")?;
    if !cell.cfg.has(Channel::Win) {
        println!("  {}", yellow(&format!("{} has no WIN channel: the app will not open a window (CELL {} OPEN WIN)", cell.cfg.name, cell.cfg.name)));
    }
    let src = cell.root().join("usr/share/applications").join(format!("{app}.desktop"));
    let d = if inside(&src, &cell.root()) {
        parse_desktop(&fs::read_to_string(&src).unwrap_or_default())
    } else {
        Desktop { name: None, exec: None, icon: None }
    };
    let exec = clean_exec(d.exec.as_deref().unwrap_or(app));
    let name = d.name.unwrap_or_else(|| app.to_string());
    // Simge adi THORNS'un temasinda varsa gorunur; hucre icindeki dosya yolu degil.
    let icon = d.icon.filter(|i| !i.contains('/')).unwrap_or_else(|| "utilities-terminal".into());
    let text = format!(
        "[Desktop Entry]\nType=Application\nName={name} ({cell})\nComment=CELL {cell}: {app}\nExec=CELL {cell} RUN {exec}\nIcon={icon}\nTerminal=false\nCategories=Utility;\nX-CELL={cell}\n",
        cell = cell.cfg.name
    );
    fs::create_dir_all(apps_dir()?).map_err(|e| format!("mkdir: {e}"))?;
    fs::write(&entry, text).map_err(|e| format!("write {}: {e}", entry.display()))?;
    println!("{} \"{name} ({})\" added to the menu · runs: CELL {} RUN {exec}", green("EXPORT"), cell.cfg.name, cell.cfg.name);
    Ok(())
}

fn export_list(cell: &Cell) -> Result<(), String> {
    let prefix = format!("cell-{}-", cell.cfg.name);
    let mut v: Vec<String> = fs::read_dir(apps_dir()?)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter_map(|n| n.strip_prefix(&prefix).and_then(|r| r.strip_suffix(".desktop")).map(String::from))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    println!("{} {} exported apps: {}", bold("CELL"), bold(&cell.cfg.name), if v.is_empty() { "-".into() } else { v.join(" ") });
    Ok(())
}

/// Hucre silinirken menudeki kayitlari da kaldirir.
pub fn export_remove_all(name: &str) {
    let prefix = format!("cell-{name}-");
    if let Ok(rd) = apps_dir().and_then(|d| fs::read_dir(d).map_err(|e| e.to_string())) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with(&prefix) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

// ------------------------------------------------------------------- PORT

/// CELL <hucre> PORT [n..] [--remove]: listele / ekle / kaldir.
pub fn port(mut cell: Cell, args: &[String]) -> Result<(), String> {
    let remove = args.iter().any(|a| a == "--remove");
    let nums: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if nums.is_empty() {
        let p: Vec<String> = cell.cfg.ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
        println!("{} {} ports: {}", bold("CELL"), bold(&cell.cfg.name), if p.is_empty() { "-".into() } else { p.join(" ") });
        return Ok(());
    }
    if cell.cfg.membrane == Membrane::Wall && !remove {
        return Err("PORT: BARE only for now".into());
    }
    for n in nums {
        let p: u16 = n.parse().map_err(|_| format!("bad port '{n}'"))?;
        if remove {
            cell.cfg.ports.retain(|x| *x != p);
        } else {
            cell.cfg.add_port(p)?;
        }
    }
    cell.save()?;
    if !remove && !cell.cfg.has(Channel::Net) {
        println!("  {}", yellow(&format!("PORT needs NET to work (CELL {} OPEN NET)", cell.cfg.name)));
    }
    println!("{} {} ports: {} (next wake; only from THORNS, 127.0.0.1)", bold("CELL"), bold(&cell.cfg.name), {
        let p: Vec<String> = cell.cfg.ports.iter().map(|p| p.to_string()).collect();
        if p.is_empty() { "-".to_string() } else { p.join(" ") }
    });
    Ok(())
}

// ------------------------------------------------------------------ LIMIT

pub fn limit(mut cell: Cell, args: &[String]) -> Result<(), String> {
    if args.len() != 2 {
        return Err(format!("usage: CELL {} LIMIT <cpus> <ram_mib>   (0 = no limit on BARE)", cell.cfg.name));
    }
    let cpus: u32 = args[0].parse().map_err(|_| format!("bad CPU count '{}'", args[0]))?;
    let ram: u32 = args[1].parse().map_err(|_| format!("bad RAM '{}'", args[1]))?;
    if cell.cfg.membrane == Membrane::Wall && (cpus == 0 || ram < 512) {
        return Err("WALL needs at least 1 CPU and 512 MiB".into());
    }
    if ram != 0 && ram < 256 {
        return Err("RAM limit below 256 MiB is not useful".into());
    }
    cell.cfg.cpus = cpus;
    cell.cfg.ram_mib = ram;
    cell.save()?;
    println!("{} {} limits: {} (next wake)", bold("CELL"), bold(&cell.cfg.name), cell.cfg.resources());
    Ok(())
}

// -------------------------------------------------------------- BLACKARCH

/// BlackArch deposunu hucreye ekler: strap.sh indirilir, SHA1'i gosterilir,
/// kullanici blackarch.org ile karsilastirip onaylar; sonra calistirilir,
/// Aachen aynasi one alinir ve "blackarch" anlik goruntusu alinir.
pub fn blackarch(cell: &Cell) -> Result<(), String> {
    if !cell.cfg.has(Channel::Net) {
        return Err(format!("BLACKARCH needs NET (CELL {} OPEN NET)", cell.cfg.name));
    }
    require_asleep(cell, "BLACKARCH")?;
    let t = tty();
    let run = |script: &str| -> Result<i32, String> {
        let cmd = vec!["sh".to_string(), "-c".to_string(), script.to_string()];
        launch_args(cell, &Mode::Cmd(cmd), t)?.wait()
    };
    println!("{} downloading strap.sh into {} ...", cyan("BLACKARCH"), cell.cfg.name);
    if run("cd /root && curl -fsSLO https://blackarch.org/strap.sh && sha1sum strap.sh")? != 0 {
        return Err("downloading strap.sh failed".into());
    }
    println!("  compare the SHA1 above with {}", bold("https://blackarch.org/downloads.html#install-repo"));
    if !ui::confirm("  Does it match?", false)? {
        let _ = run("rm -f /root/strap.sh");
        return Err("not matching: strap.sh removed, nothing installed".into());
    }
    let script = format!(
        "set -e; bash /root/strap.sh; rm -f /root/strap.sh; \
         sed -i '1i Server = {AACHEN}' /etc/pacman.d/blackarch-mirrorlist; \
         pacman -Syu --noconfirm"
    );
    if run(&script)? != 0 {
        return Err("BlackArch setup failed (see above)".into());
    }
    println!("{} BlackArch repository ready in {}", green("BLACKARCH"), bold(&cell.cfg.name));
    let _ = snap_take(cell, "blackarch");
    Ok(())
}

// --------------------------------------------------------------- yardimci

fn size_of(p: &Path) -> String {
    fs::metadata(p).map(|m| mib(m.len())).unwrap_or_default()
}

fn mib(b: u64) -> String {
    format!("{:.0} MiB", b as f64 / 1048576.0)
}

/// UTC "YYYY-MM-DD HH:MM" (bagimliliksiz).
fn fmt_time(t: SystemTime) -> String {
    let s = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (days, rem) = (s.div_euclid(86400), s.rem_euclid(86400));
    let (y, m, d) = civil(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rem / 3600, rem % 3600 / 60)
}

fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Config;

    fn cell() -> Cell {
        Cell { cfg: Config::new("t", Membrane::Bare), dir: PathBuf::from("/c/t") }
    }

    #[test]
    fn maps_paths() {
        let c = cell();
        assert_eq!(map_cell_path(&c, "out.txt").0, PathBuf::from("/c/t/home/out.txt"));
        assert_eq!(map_cell_path(&c, "/root/a/b").0, PathBuf::from("/c/t/home/a/b"));
        assert_eq!(map_cell_path(&c, "/etc/hosts").0, PathBuf::from("/c/t/root/etc/hosts"));
        assert_eq!(map_cell_path(&c, "/rootx").0, PathBuf::from("/c/t/root/rootx"));
    }

    #[test]
    fn desktop_entry() {
        let d = parse_desktop("[Desktop Entry]\nName=Wireshark\nExec=wireshark %f\nIcon=org.wireshark.Wireshark\n[Desktop Action x]\nName=Other\n");
        assert_eq!(d.name.as_deref(), Some("Wireshark"));
        assert_eq!(clean_exec(d.exec.as_deref().unwrap()), "wireshark");
        assert_eq!(clean_exec("app --open \"%U\" '%f'"), "app --open");
        assert_eq!(d.icon.as_deref(), Some("org.wireshark.Wireshark"));
    }

    #[test]
    fn snap_names() {
        assert!(validate_snap("clean").is_ok());
        assert!(validate_snap("pre-aur_1.2").is_ok());
        assert!(validate_snap("../x").is_err());
        assert!(validate_snap(".hidden").is_err());
    }

    #[test]
    fn dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20787), (2026, 11, 30));
    }

    #[test]
    fn pipewire_bits() {
        assert_eq!(parse_pw_socket("new socket: /tmp/pipewire-AbC123\n"), Some(PathBuf::from("/tmp/pipewire-AbC123")));
        assert_eq!(parse_pw_socket("error: no security context"), None);
        assert_eq!(parse_pw_socket("new socket: relative"), None);
        assert_eq!(pipewire_profile(true, false), Some("cell.aud"));
        assert_eq!(pipewire_profile(true, true), Some("cell.aud-mic"));
        assert_eq!(pipewire_profile(false, true), Some("cell.mic"));
        assert_eq!(pipewire_profile(false, false), None);
    }

    #[test]
    fn pacman_tuning() {
        let conf = "[options]\nHoldPkg = pacman\nParallelDownloads = 5\n\n[core]\nInclude = /etc/pacman.d/mirrorlist\n[options]\nNoExtract = x\n";
        let t = tuned_pacman_conf(conf);
        assert!(t.starts_with("[options]\nDisableDownloadTimeout\n"));
        assert_eq!(t.matches("DisableDownloadTimeout").count(), 1, "only under the first [options]");
        assert!(t.contains("ParallelDownloads = 2\n") && !t.contains("= 5"));
        assert_eq!(tuned_pacman_conf(&t), t, "idempotent");
        assert!(validate_snap("drop").is_err() && validate_snap("DROP").is_err());
        assert_eq!(human(3 << 30), "3.0 GiB");
    }

    #[test]
    fn mirror_first() {
        let d = std::env::temp_dir().join(format!("cell-mirror-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("etc/pacman.d")).unwrap();
        fs::write(d.join("etc/pacman.d/mirrorlist"), "Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch\n").unwrap();
        prefer_mirror(&d);
        prefer_mirror(&d);
        let s = fs::read_to_string(d.join("etc/pacman.d/mirrorlist")).unwrap();
        assert!(s.starts_with("Server = https://ftp.halifax.rwth-aachen.de/archlinux/"));
        assert_eq!(s.matches("aachen").count(), 1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn machine_id() {
        let d = std::env::temp_dir().join(format!("cell-mid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("etc")).unwrap();
        ensure_machine_id(&d).unwrap();
        let a = fs::read_to_string(d.join("etc/machine-id")).unwrap();
        assert_eq!(a.trim().len(), 32);
        ensure_machine_id(&d).unwrap();
        assert_eq!(fs::read_to_string(d.join("etc/machine-id")).unwrap(), a, "kept");
        // salt okunur, bos dosya yenilenir
        fs::remove_file(d.join("etc/machine-id")).unwrap();
        fs::write(d.join("etc/machine-id"), "uninitialized\n").unwrap();
        let mut p = fs::metadata(d.join("etc/machine-id")).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut p, 0o444);
        fs::set_permissions(d.join("etc/machine-id"), p).unwrap();
        ensure_machine_id(&d).unwrap();
        assert_eq!(fs::read_to_string(d.join("etc/machine-id")).unwrap().trim().len(), 32);
        // etc/ hucre disina isaret ediyorsa dokunulmaz
        let e = std::env::temp_dir().join(format!("cell-mid-out-{}", std::process::id()));
        let _ = fs::remove_dir_all(&e);
        fs::create_dir_all(e.join("r")).unwrap();
        fs::create_dir_all(e.join("host")).unwrap();
        std::os::unix::fs::symlink(e.join("host"), e.join("r/etc")).unwrap();
        ensure_machine_id(&e.join("r")).unwrap();
        assert!(!e.join("host/machine-id").exists());
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&e);
    }

    #[test]
    fn symlink_escape_is_refused() {
        let d = std::env::temp_dir().join(format!("cell-esc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("root/etc")).unwrap();
        fs::write(d.join("root/etc/ok"), "x").unwrap();
        std::os::unix::fs::symlink("/etc", d.join("root/evil")).unwrap();
        assert!(inside(&d.join("root/etc/ok"), &d.join("root")));
        assert!(!inside(&d.join("root/evil/passwd"), &d.join("root")));
        let _ = fs::remove_dir_all(&d);
    }
}
