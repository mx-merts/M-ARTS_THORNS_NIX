// Podman ile konusma. Her WAKE / RUN, hucrenin kalici klasorunden (--rootfs)
// o anki kanallarla TAZE bir konteyner baslatir (--rm): kanal degistirmek
// aninda olur, kurulan paketler klasorde kalir.

use crate::model::{Channel, Config, Membrane};
use crate::store::Cell;
use std::collections::HashSet;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// pacman'in calismasi icin gereken en az yetki; gerisi --cap-drop=ALL.
// SETFCAP: pacman, newuidmap gibi dosyalara (hucrenin kendi kimlik alaninda
// gecerli) yetki etiketi yazabilsin; no-new-privileges acik oldugu icin
// bu etiketler hucrede yetki kazandirmaz. Podman da varsayilan olarak verir.
const CAPS: &str = "CHOWN,DAC_OVERRIDE,FOWNER,SETUID,SETGID,SETFCAP,SYS_CHROOT";

/// Hucrenin gorebilecegi host kaynaklari (testlerde elle verilir).
pub struct Host {
    pub wayland: Option<PathBuf>,
    pub dri: bool,
    pub share: PathBuf,
    pub cameras: Vec<PathBuf>,
    /// USB kanali acikken bu oturum icin secilen aygit (yoksa verilmez).
    pub usb: Option<PathBuf>,
    /// AUD/MIC: bu oturum icin pw-container'in actigi KISITLI PipeWire soketi.
    pub pipewire: Option<PathBuf>,
    /// Hucrede xwayland-satellite kurulu mu (WIN ile X11 uygulamalari, Java GUI).
    pub xsat: bool,
    /// Hucrede pipewire-pulse kurulu mu (PulseAudio konusan uygulamalar).
    pub pulse: bool,
}

impl Host {
    pub fn detect(cell: &Cell) -> Result<Host, String> {
        let wayland = match (std::env::var_os("XDG_RUNTIME_DIR"), std::env::var_os("WAYLAND_DISPLAY")) {
            (_, Some(d)) if Path::new(&d).is_absolute() => Some(PathBuf::from(d)),
            (Some(r), Some(d)) => Some(PathBuf::from(r).join(d)),
            _ => None,
        }
        .filter(|p| p.exists());
        Ok(Host {
            wayland,
            dri: Path::new("/dev/dri").exists(),
            share: cell.share()?,
            cameras: crate::devices::cameras(),
            usb: None,
            pipewire: None,
            xsat: cell.root().join("usr/bin/xwayland-satellite").exists(),
            pulse: cell.root().join("usr/bin/pipewire-pulse").exists(),
        })
    }
}

pub enum Mode {
    Shell,
    Cmd(Vec<String>),
}

/// "podman run ..." argumanlari (podman haric). Saf fonksiyon: test edilir.
pub fn run_args(cfg: &Config, root: &Path, home: &Path, host: &Host, mode: &Mode, tty: bool) -> Result<Vec<String>, String> {
    let mut a: Vec<String> = Vec::new();
    let mut push = |v: &[&str]| a.extend(v.iter().map(|s| s.to_string()));

    // --replace: yarim kalmis (olusmus ama calismayan) ayni adli konteyner
    // varsa silinir. Uyanik hucre buraya gelmez (once podman ps bakilir).
    push(&["run", "--rm", "--replace"]);
    if tty {
        push(&["-it"]);
    } else {
        push(&["-i"]);
    }
    let name = crate::store::container_name(&cfg.name);
    push(&["--name", &name, "--hostname", &cfg.name, "--label", &format!("cell={}", cfg.name)]);
    // --rootfs bir bayrak: kok klasor, komuttan hemen once konumsal arguman
    // olarak verilir (imaj adinin yerine gecer). Asagiya bakin.
    push(&["--rootfs"]);
    push(&["-v", &format!("{}:/root", home.to_string_lossy())]);
    push(&["--workdir", "/root", "-e", "HOME=/root", "-e", "LANG=C.UTF-8", "-e", &format!("CELL={}", cfg.name)]);
    push(&["--cap-drop=ALL", &format!("--cap-add={CAPS}"), "--security-opt=no-new-privileges"]);

    match cfg.membrane {
        Membrane::Bare => {
            if cfg.cpus > 0 {
                push(&["--cpus", &cfg.cpus.to_string()]);
            }
            if cfg.ram_mib > 0 {
                push(&["--memory", &format!("{}m", cfg.ram_mib)]);
            }
        }
        Membrane::Wall => {
            push(&["--runtime", "krun"]);
            if cfg.cpus > 0 {
                push(&["--annotation", &format!("krun.cpus={}", cfg.cpus)]);
            }
            if cfg.ram_mib > 0 {
                push(&["--annotation", &format!("krun.ram_mib={}", cfg.ram_mib)]);
            }
        }
    }

    // Konteyner icinde komuttan once baslatilacak yardimcilar.
    let mut prelude: Vec<&str> = Vec::new();
    let mut pw_bound = false;
    for &ch in &cfg.channels {
        if let Err(why) = ch.available(cfg.membrane) {
            return Err(format!("{ch} on {}: {why} (CELL {} SEAL {ch})", cfg.membrane, cfg.name));
        }
        match ch {
            Channel::Net => {
                // WALL (krun, TSI): UDP DNS guvenilmez -> DNS'i TCP'ye zorla.
                if cfg.membrane == Membrane::Wall {
                    push(&["--dns-opt", "use-vc"]);
                }
            }
            Channel::Win => {
                let sock = host.wayland.as_ref().ok_or("WIN: no Wayland session found (WAYLAND_DISPLAY)")?;
                push(&["-v", &format!("{}:/tmp/wayland-0", sock.to_string_lossy())]);
                push(&["-e", "WAYLAND_DISPLAY=wayland-0", "-e", "XDG_RUNTIME_DIR=/tmp"]);
                push(&["-e", "QT_QPA_PLATFORM=wayland", "-e", "GDK_BACKEND=wayland", "-e", "MOZ_ENABLE_WAYLAND=1"]);
                push(&["-e", "SDL_VIDEODRIVER=wayland", "-e", "ELECTRON_OZONE_PLATFORM_HINT=wayland"]);
                // X11 (Java GUI'ler: Burp, ZAP, Ghidra): THORNS'un X sunucusu
                // degil, hucrenin KENDI X sunucusu (xwayland-satellite), pencereleri
                // Wayland'e cevirir. X11 hucrenin icinde kalir.
                if host.xsat {
                    // Java (AWT/Swing): xwayland-satellite pencere sarmalamiyor;
                    // bu olmadan Java pencereleri bos/gri acilabiliyor.
                    push(&["-e", "DISPLAY=:0", "-e", "_JAVA_AWT_WM_NONREPARENTING=1"]);
                    prelude.push(XSAT);
                }
            }
            Channel::Aud | Channel::Mic => {
                // Iki kanal ayni soketi paylasir; sadece bir kez bagla.
                if !pw_bound {
                    pw_bound = true;
                    let sock = host.pipewire.as_ref().ok_or("AUD/MIC: no PipeWire socket (pw-container)")?;
                    push(&["-v", &format!("{}:/tmp/pipewire-0", sock.to_string_lossy())]);
                    push(&["-e", "XDG_RUNTIME_DIR=/tmp"]);
                    if host.pulse {
                        prelude.push(PULSE);
                    }
                }
            }
            Channel::Gpu => {
                if !host.dri {
                    return Err("GPU: /dev/dri not found on this machine".into());
                }
                push(&["--device", "/dev/dri"]);
            }
            Channel::Shr => {
                push(&["-v", &format!("{}:/mnt/share", host.share.to_string_lossy())]);
            }
            Channel::Cam => {
                if host.cameras.is_empty() {
                    return Err("CAM: no camera (/dev/video*) on this machine".into());
                }
                for c in &host.cameras {
                    push(&["--device", &c.to_string_lossy()]);
                }
            }
            Channel::Usb => {
                if let Some(d) = &host.usb {
                    push(&["--device", &d.to_string_lossy()]);
                }
            }
            _ => unreachable!("checked by available()"),
        }
    }
    if !cfg.has(Channel::Net) {
        push(&["--network=none"]);
    }
    // PORT: sadece THORNS'un 127.0.0.1'ine; yerel agdan erisilemez.
    if !cfg.ports.is_empty() {
        if cfg.membrane == Membrane::Wall {
            return Err(format!("PORT on WALL: BARE only for now (CELL {} PORT <n> --remove)", cfg.name));
        }
        if !cfg.has(Channel::Net) {
            return Err(format!("PORT needs NET (CELL {} OPEN NET)", cfg.name));
        }
        for p in &cfg.ports {
            push(&["-p", &format!("127.0.0.1:{p}:{p}")]);
        }
    }

    // --rootfs ile: imaj adinin yerine hucrenin kok klasoru.
    push(&[&root.to_string_lossy()]);
    if !prelude.is_empty() {
        let script = format!("{}exec \"$@\"", prelude.concat());
        push(&["/bin/sh", "-c", &script, "cell"]);
    }
    match mode {
        Mode::Shell => push(&["/bin/bash", "-l"]),
        Mode::Cmd(cmd) => a.extend(cmd.iter().cloned()),
    }
    Ok(a)
}

/// Hucre ici X sunucusu: eski kilit/soket temizlenir, soket hazir olana kadar
/// (en fazla 5 sn) beklenir.
const XSAT: &str = "rm -f /tmp/.X0-lock /tmp/.X11-unix/X0; \
xwayland-satellite :0 >/tmp/xwayland-satellite.log 2>&1 & \
i=0; while [ ! -S /tmp/.X11-unix/X0 ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done; ";

/// PulseAudio konusan uygulamalar icin hucre ici pipewire-pulse: kisitli
/// sokete baglanir, /tmp/pulse/native sunar.
const PULSE: &str = "pipewire-pulse >/tmp/pipewire-pulse.log 2>&1 & ";

fn podman() -> Command {
    Command::new("podman")
}

fn output(args: &[&str]) -> Result<String, String> {
    let out = podman()
        .args(args)
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("podman: {e}"))?;
    if !out.status.success() {
        return Err(format!("podman {}: {}", args[0], String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Uyanik hucrelerin adlari.
pub fn awake() -> Result<HashSet<String>, String> {
    let out = output(&["ps", "--format", "{{.Names}}"])?;
    Ok(out.lines().filter_map(|l| l.trim().strip_prefix("cell-")).map(String::from).collect())
}

/// Bu islemin yerine podman gecer (sinyaller, terminal dogrudan podman'a).
pub fn exec(args: Vec<String>) -> String {
    let e = podman().args(args).exec();
    format!("podman: {e}")
}

pub fn run_wait(args: Vec<String>) -> Result<i32, String> {
    let st = podman().args(args).status().map_err(|e| format!("podman: {e}"))?;
    Ok(st.code().unwrap_or(1))
}

/// "podman unshare <komut..>" ciktisi (du gibi olcumler icin).
pub fn unshare_output(args: &[&str]) -> Result<String, String> {
    let out = podman().arg("unshare").args(args).stderr(Stdio::null()).output().map_err(|e| format!("podman unshare: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// "podman unshare <komut..>": hucre dosyalarina (alt-kimliklere ait)
/// dokunan islemler icin.
pub fn unshare(args: &[&str]) -> Result<(), String> {
    let st = podman().arg("unshare").args(args).status().map_err(|e| format!("podman unshare: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("podman unshare {} failed", args.first().unwrap_or(&"")))
    }
}

pub fn stop(container: &str) -> Result<(), String> {
    output(&["stop", "-t", "5", container]).map(|_| ())
}

/// Imaji hucrenin klasorune acar: podman export | podman unshare tar -x.
/// unshare: dosya sahiplikleri hucrenin icinden dogru gorunsun (root = m-arts).
pub fn extract(image: &str, root: &Path, tmp_name: &str) -> Result<(), String> {
    if podman().args(["image", "exists", image]).status().map(|s| !s.success()).unwrap_or(true) {
        println!("  pulling {image} ...");
        let st = podman().args(["pull", "-q", image]).status().map_err(|e| format!("podman: {e}"))?;
        if !st.success() {
            return Err(format!("podman pull {image} failed"));
        }
    }
    std::fs::create_dir_all(root).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
    let _ = output(&["rm", "-f", tmp_name]);
    output(&["create", "--name", tmp_name, image, "true"])?;
    let result = (|| {
        let mut exp = podman()
            .args(["export", tmp_name])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("podman export: {e}"))?;
        let pipe = exp.stdout.take().ok_or("podman export: no stdout")?;
        let tar = podman()
            .args(["unshare", "tar", "-C"])
            .arg(root)
            .args(["-xf", "-"])
            .stdin(pipe)
            .status()
            .map_err(|e| format!("podman unshare tar: {e}"))?;
        let exp_ok = exp.wait().map(|s| s.success()).unwrap_or(false);
        if !tar.success() || !exp_ok {
            return Err("extracting the image failed".to_string());
        }
        Ok(())
    })();
    let _ = output(&["rm", "-f", tmp_name]);
    result
}

/// Hucre klasorunu siler. unshare: icindeki dosyalar alt-kimliklere ait.
pub fn remove_dir(dir: &Path) -> Result<(), String> {
    let st = podman()
        .args(["unshare", "rm", "-rf", "--"])
        .arg(dir)
        .status()
        .map_err(|e| format!("podman unshare rm: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("could not remove {}", dir.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> Host {
        Host {
            wayland: Some(PathBuf::from("/run/user/1000/wayland-0")),
            dri: true,
            share: PathBuf::from("/h/CELL/t"),
            cameras: vec![PathBuf::from("/dev/video0"), PathBuf::from("/dev/video1")],
            usb: Some(PathBuf::from("/dev/bus/usb/001/007")),
            pipewire: Some(PathBuf::from("/tmp/pipewire-AbC123")),
            xsat: false,
            pulse: false,
        }
    }

    fn args(cfg: &Config) -> Vec<String> {
        run_args(cfg, Path::new("/c/t/root"), Path::new("/c/t/home"), &host(), &Mode::Shell, true).unwrap()
    }

    #[test]
    fn closed_cell_has_no_network() {
        let mut c = Config::new("t", Membrane::Bare);
        c.set_channels(&[]);
        let a = args(&c);
        assert!(a.contains(&"--network=none".to_string()));
        assert!(a.contains(&"--cap-drop=ALL".to_string()));
        assert!(!a.iter().any(|x| x.contains("wayland")));
        assert_eq!(a.last().unwrap(), "-l");
        // kok klasor tum seceneklerden sonra, komuttan hemen once
        let i = a.iter().position(|x| x == "/c/t/root").unwrap();
        assert_eq!(&a[i + 1..], ["/bin/bash", "-l"]);
        assert!(a[..i].iter().all(|x| x != "/c/t/root"));
        assert!(a.contains(&"--rootfs".to_string()));
    }

    #[test]
    fn wall_uses_krun_and_tcp_dns() {
        let c = Config::new("t", Membrane::Wall);
        let a = args(&c);
        assert!(a.windows(2).any(|w| w == ["--runtime", "krun"]));
        assert!(a.windows(2).any(|w| w == ["--dns-opt", "use-vc"]));
        assert!(!a.contains(&"--network=none".to_string()));
    }

    #[test]
    fn bare_win_gpu_shr() {
        let mut c = Config::new("t", Membrane::Bare);
        c.set_channels(&[Channel::Win, Channel::Gpu, Channel::Shr]);
        let a = args(&c);
        assert!(a.contains(&"/run/user/1000/wayland-0:/tmp/wayland-0".to_string()));
        assert!(a.windows(2).any(|w| w == ["--device", "/dev/dri"]));
        assert!(a.contains(&"/h/CELL/t:/mnt/share".to_string()));
        assert!(a.contains(&"--network=none".to_string()));
    }

    #[test]
    fn audio_and_x11() {
        let mut c = Config::new("t", Membrane::Bare);
        c.set_channels(&[Channel::Aud, Channel::Mic]);
        let a = args(&c);
        assert_eq!(a[..3], ["run", "--rm", "--replace"]);
        assert_eq!(a.iter().filter(|s| s.ends_with(":/tmp/pipewire-0")).count(), 1);
        assert!(a.windows(2).any(|w| w == ["-v", "/tmp/pipewire-AbC123:/tmp/pipewire-0"]));
        assert_eq!(a[a.len() - 2..], ["/bin/bash", "-l"], "no prelude without helpers");

        let mut h = host();
        h.xsat = true;
        h.pulse = true;
        c.set_channels(&[Channel::Win, Channel::Aud]);
        let a = run_args(&c, Path::new("/r"), Path::new("/h"), &h, &Mode::Cmd(vec!["java".into(), "-jar".into(), "x.jar".into()]), false).unwrap();
        let i = a.iter().position(|s| s == "/r").unwrap();
        assert_eq!(a[i + 1..i + 2], ["/bin/sh"]);
        assert!(a[i + 3].contains("xwayland-satellite :0") && a[i + 3].contains("pipewire-pulse") && a[i + 3].ends_with("exec \"$@\""));
        assert_eq!(a[i + 4..], ["cell", "java", "-jar", "x.jar"]);
        assert!(a.windows(2).any(|w| w == ["-e", "DISPLAY=:0"]));
        assert!(a.windows(2).any(|w| w == ["-e", "_JAVA_AWT_WM_NONREPARENTING=1"]));

        let mut w = Config::new("w", Membrane::Wall);
        w.set_channels(&[Channel::Aud]);
        assert!(run_args(&w, Path::new("/r"), Path::new("/h"), &host(), &Mode::Shell, true).is_err());
    }

    #[test]
    fn ports_localhost_only() {
        let mut c = Config::new("t", Membrane::Bare);
        c.add_port(8080).unwrap();
        let a = args(&c);
        assert!(a.windows(2).any(|w| w == ["-p", "127.0.0.1:8080:8080"]));
        c.set_channels(&[]);
        assert!(run_args(&c, Path::new("/r"), Path::new("/h"), &host(), &Mode::Shell, true).is_err(), "needs NET");
        let mut w = Config::new("w", Membrane::Wall);
        w.add_port(8080).unwrap();
        assert!(run_args(&w, Path::new("/r"), Path::new("/h"), &host(), &Mode::Shell, true).is_err());
    }

    #[test]
    fn bare_cam_usb() {
        let mut c = Config::new("t", Membrane::Bare);
        c.set_channels(&[Channel::Cam, Channel::Usb]);
        let a = args(&c);
        assert!(a.windows(2).any(|w| w == ["--device", "/dev/video1"]));
        assert!(a.windows(2).any(|w| w == ["--device", "/dev/bus/usb/001/007"]));
    }

    #[test]
    fn wall_refuses_win() {
        let mut c = Config::new("t", Membrane::Wall);
        c.set_channels(&[Channel::Win]);
        assert!(run_args(&c, Path::new("/r"), Path::new("/h"), &host(), &Mode::Shell, true).is_err());
    }

    #[test]
    fn cmd_mode() {
        let c = Config::new("t", Membrane::Bare);
        let a = run_args(&c, Path::new("/r"), Path::new("/h"), &host(), &Mode::Cmd(vec!["nmap".into(), "-sT".into()]), false).unwrap();
        assert_eq!(&a[a.len() - 3..], ["/r", "nmap", "-sT"]);
        assert!(a.contains(&"-i".to_string()));
    }
}
