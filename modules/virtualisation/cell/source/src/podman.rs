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

    push(&["run", "--rm"]);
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

    // --rootfs ile: imaj adinin yerine hucrenin kok klasoru.
    push(&[&root.to_string_lossy()]);
    match mode {
        Mode::Shell => push(&["/bin/bash", "-l"]),
        Mode::Cmd(cmd) => a.extend(cmd.iter().cloned()),
    }
    Ok(a)
}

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
