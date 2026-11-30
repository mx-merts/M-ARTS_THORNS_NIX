// Hucreye tek tek verilebilen aygitlar: kameralar (/dev/video*) ve USB
// aygitlari (/dev/bus/usb/BBB/DDD). Sadece BARE: microVM'e aygit gecmez.

use std::fs;
use std::path::{Path, PathBuf};

/// /dev/video* (kamera ve yakalama aygitlari).
pub fn cameras() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir("/dev")
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("video"))
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

#[derive(Clone, Debug, PartialEq)]
pub struct Usb {
    pub dev: PathBuf,
    pub id: String,
    pub name: String,
}

fn read(p: &Path, f: &str) -> String {
    fs::read_to_string(p.join(f)).map(|s| s.trim().to_string()).unwrap_or_default()
}

/// Takili USB aygitlari (hub'lar haric).
pub fn usb_devices() -> Vec<Usb> {
    usb_devices_in(Path::new("/sys/bus/usb/devices"))
}

pub fn usb_devices_in(sys: &Path) -> Vec<Usb> {
    let Ok(rd) = fs::read_dir(sys) else { return Vec::new() };
    let mut out: Vec<Usb> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("busnum").exists() && p.join("devnum").exists())
        .filter(|p| read(p, "bDeviceClass") != "09")
        .filter_map(|p| {
            let bus: u32 = read(&p, "busnum").parse().ok()?;
            let dev: u32 = read(&p, "devnum").parse().ok()?;
            let id = format!("{}:{}", read(&p, "idVendor"), read(&p, "idProduct"));
            let name = [read(&p, "manufacturer"), read(&p, "product")]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            Some(Usb {
                dev: PathBuf::from(format!("/dev/bus/usb/{bus:03}/{dev:03}")),
                id,
                name: if name.is_empty() { "unknown device".into() } else { name },
            })
        })
        .collect();
    out.sort_by(|a, b| a.dev.cmp(&b.dev));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_sysfs_and_skips_hubs() {
        let d = std::env::temp_dir().join(format!("cell-usb-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let mk = |n: &str, class: &str, prod: &str| {
            let p = d.join(n);
            fs::create_dir_all(&p).unwrap();
            for (f, v) in [("busnum", "1"), ("devnum", "7"), ("idVendor", "1d6b"), ("idProduct", "0003"), ("bDeviceClass", class), ("product", prod)] {
                fs::write(p.join(f), format!("{v}\n")).unwrap();
            }
        };
        mk("1-1", "00", "Flipper Zero");
        mk("usb1", "09", "Root Hub");
        let v = usb_devices_in(&d);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].dev, PathBuf::from("/dev/bus/usb/001/007"));
        assert_eq!(v[0].name, "Flipper Zero");
        assert_eq!(v[0].id, "1d6b:0003");
        let _ = fs::remove_dir_all(&d);
    }
}
