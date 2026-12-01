// Hucre modeli: zar (BARE / WALL), kanallar ve hucre ayar dosyasi (cell.conf).

use std::fmt;

pub const DEFAULT_IMAGE: &str = "docker.io/library/archlinux:latest";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membrane {
    /// crun: THORNS cekirdegini paylasir, tam hiz.
    Bare,
    /// krun: KVM microVM, kendi cekirdegi.
    Wall,
}

impl Membrane {
    pub fn parse(s: &str) -> Option<Membrane> {
        match s.to_ascii_uppercase().as_str() {
            "BARE" => Some(Membrane::Bare),
            "WALL" => Some(Membrane::Wall),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Membrane::Bare => "BARE",
            Membrane::Wall => "WALL",
        }
    }
    pub fn describe(self) -> &'static str {
        match self {
            Membrane::Bare => "thin  - shares the THORNS kernel, full speed, NVIDIA available",
            Membrane::Wall => "thick - own kernel (microVM), stronger isolation",
        }
    }
}

impl fmt::Display for Membrane {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Net,
    Win,
    Aud,
    Mic,
    Cam,
    Gpu,
    Shr,
    Bus,
    Usb,
}

/// Menu ve ayar dosyasindaki sira.
pub const ALL: [Channel; 9] = [
    Channel::Net,
    Channel::Win,
    Channel::Aud,
    Channel::Mic,
    Channel::Cam,
    Channel::Gpu,
    Channel::Shr,
    Channel::Bus,
    Channel::Usb,
];

impl Channel {
    pub fn parse(s: &str) -> Option<Channel> {
        ALL.iter().copied().find(|c| c.code().eq_ignore_ascii_case(s))
    }
    pub fn code(self) -> &'static str {
        match self {
            Channel::Net => "NET",
            Channel::Win => "WIN",
            Channel::Aud => "AUD",
            Channel::Mic => "MIC",
            Channel::Cam => "CAM",
            Channel::Gpu => "GPU",
            Channel::Shr => "SHR",
            Channel::Bus => "BUS",
            Channel::Usb => "USB",
        }
    }
    pub fn describe(self) -> &'static str {
        match self {
            Channel::Net => "internet access (SKIN rules apply)",
            Channel::Win => "windows (Wayland + clipboard)",
            Channel::Aud => "speakers (restricted PipeWire, no recording)",
            Channel::Mic => "microphone (restricted PipeWire)",
            Channel::Cam => "camera",
            Channel::Gpu => "hardware acceleration (/dev/dri)",
            Channel::Shr => "shared folder (~/Cells/<cell> <-> /mnt/share)",
            Channel::Bus => "notifications + file picker (filtered D-Bus)",
            Channel::Usb => "a single USB device (asked at wake)",
        }
    }
    /// Riskli kanallar menude isaretlenir.
    pub fn warning(self) -> Option<&'static str> {
        match self {
            Channel::Mic | Channel::Cam => Some("sensitive"),
            _ => None,
        }
    }
    /// Bu zarda bu kanal kullanilabilir mi? Err: neden olmadigi.
    pub fn available(self, m: Membrane) -> Result<(), &'static str> {
        match (self, m) {
            (Channel::Net, _) | (Channel::Shr, _) => Ok(()),
            (Channel::Win, Membrane::Bare) | (Channel::Gpu, Membrane::Bare) => Ok(()),
            (Channel::Cam, Membrane::Bare) | (Channel::Usb, Membrane::Bare) => Ok(()),
            (Channel::Aud, Membrane::Bare) | (Channel::Mic, Membrane::Bare) => Ok(()),
            (Channel::Aud, Membrane::Wall) | (Channel::Mic, Membrane::Wall) => Err("BARE only (no sockets into the microVM)"),
            (Channel::Win, Membrane::Wall) | (Channel::Gpu, Membrane::Wall) => Err("BARE only for now"),
            (Channel::Cam, Membrane::Wall) | (Channel::Usb, Membrane::Wall) => Err("BARE only"),
            _ => Err("not available yet"),
        }
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Hucre adi: kucuk harf, rakam, '-'; 1-32 karakter; komut adi olamaz.
pub fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 32 {
        return Err("name must be 1-32 characters".into());
    }
    if !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
        return Err("name may only use a-z, 0-9 and '-'".into());
    }
    if name.starts_with('-') || name.starts_with('_') {
        return Err("name cannot start with '-'".into());
    }
    const RESERVED: [&str; 24] = [
        "new", "wake", "sleep", "run", "open", "seal", "lyse", "rm", "help", "export", "snap",
        "reset", "split", "clone", "feed", "eject", "push", "pull", "limit", "blackarch", "version",
        "all", "trim", "port",
    ];
    if RESERVED.contains(&name) {
        return Err(format!("'{name}' is a command name"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub name: String,
    pub membrane: Membrane,
    pub channels: Vec<Channel>,
    /// 0 = sinirsiz (BARE); WALL'da microVM cekirdek sayisi.
    pub cpus: u32,
    /// MiB. 0 = sinirsiz (BARE); WALL'da microVM bellegi.
    pub ram_mib: u32,
    pub image: String,
    /// PORT: hucredeki bu portlar THORNS'ta sadece 127.0.0.1'e acilir (BARE).
    pub ports: Vec<u16>,
}

impl Config {
    pub fn new(name: &str, membrane: Membrane) -> Config {
        let (cpus, ram_mib) = match membrane {
            Membrane::Bare => (0, 0),
            Membrane::Wall => (default_cpus(), 4096),
        };
        Config {
            name: name.to_string(),
            membrane,
            channels: vec![Channel::Net],
            cpus,
            ram_mib,
            image: DEFAULT_IMAGE.to_string(),
            ports: Vec::new(),
        }
    }

    pub fn has(&self, c: Channel) -> bool {
        self.channels.contains(&c)
    }

    /// Kanallari ALL sirasina gore duzenler, tekrarlari atar.
    pub fn set_channels(&mut self, list: &[Channel]) {
        self.channels = ALL.iter().copied().filter(|c| list.contains(c)).collect();
    }

    pub fn channel_list(&self) -> String {
        if self.channels.is_empty() {
            "-".into()
        } else {
            let mut s = self.channels.iter().map(|c| c.code()).collect::<Vec<_>>().join(" ");
            if !self.ports.is_empty() {
                let p: Vec<String> = self.ports.iter().map(|p| p.to_string()).collect();
                s.push_str(&format!(" PORT {}", p.join(",")));
            }
            s
        }
    }

    /// Portu ekler (sirali, tekrarsiz). 1024 alti rootless podman'da acilamaz.
    pub fn add_port(&mut self, p: u16) -> Result<(), String> {
        if p < 1024 {
            return Err(format!("port {p}: below 1024 cannot be opened without root"));
        }
        if !self.ports.contains(&p) {
            self.ports.push(p);
            self.ports.sort_unstable();
        }
        Ok(())
    }

    pub fn resources(&self) -> String {
        let cpu = if self.cpus == 0 { "all CPUs".to_string() } else { format!("{} CPU", self.cpus) };
        let ram = if self.ram_mib == 0 { "no RAM limit".to_string() } else { format!("{} MiB", self.ram_mib) };
        format!("{cpu}, {ram}")
    }

    pub fn serialize(&self) -> String {
        let ch: Vec<&str> = self.channels.iter().map(|c| c.code()).collect();
        let mut s = format!(
            "# CELL hucre ayari (elle duzenlenebilir)\nname={}\nmembrane={}\nchannels={}\ncpus={}\nram_mib={}\nimage={}\n",
            self.name,
            self.membrane,
            ch.join(","),
            self.cpus,
            self.ram_mib,
            self.image
        );
        if !self.ports.is_empty() {
            let p: Vec<String> = self.ports.iter().map(|p| p.to_string()).collect();
            s.push_str(&format!("ports={}\n", p.join(",")));
        }
        s
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let mut name = None;
        let mut membrane = None;
        let mut channels = Vec::new();
        let mut cpus = 0;
        let mut ram_mib = 0;
        let mut image = DEFAULT_IMAGE.to_string();
        let mut ports: Vec<u16> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            match k.trim() {
                "name" => name = Some(v.to_string()),
                "membrane" => {
                    membrane = Some(Membrane::parse(v).ok_or_else(|| format!("unknown membrane '{v}'"))?)
                }
                "channels" => {
                    for c in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        channels.push(Channel::parse(c).ok_or_else(|| format!("unknown channel '{c}'"))?);
                    }
                }
                "cpus" => cpus = v.parse().map_err(|_| format!("bad cpus '{v}'"))?,
                "ram_mib" => ram_mib = v.parse().map_err(|_| format!("bad ram_mib '{v}'"))?,
                "image" => image = v.to_string(),
                "ports" => {
                    for p in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        ports.push(p.parse().map_err(|_| format!("bad port '{p}'"))?);
                    }
                }
                _ => {}
            }
        }
        let mut cfg = Config {
            name: name.ok_or("missing name=")?,
            membrane: membrane.ok_or("missing membrane=")?,
            channels: Vec::new(),
            cpus,
            ram_mib,
            image,
            ports: Vec::new(),
        };
        cfg.set_channels(&channels);
        for p in ports {
            cfg.add_port(p)?;
        }
        Ok(cfg)
    }
}

pub fn default_cpus() -> u32 {
    let n = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(2);
    n.clamp(1, 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip() {
        let mut c = Config::new("arch-dev", Membrane::Wall);
        c.set_channels(&[Channel::Shr, Channel::Net, Channel::Net]);
        c.add_port(8080).unwrap();
        c.add_port(1080).unwrap();
        c.add_port(8080).unwrap();
        assert!(c.add_port(80).is_err());
        assert_eq!(c.ports, vec![1080, 8080]);
        let back = Config::parse(&c.serialize()).unwrap();
        assert_eq!(back, c);
        assert_eq!(back.channels, vec![Channel::Net, Channel::Shr]);
    }

    #[test]
    fn names() {
        assert!(validate_name("arch-dev").is_ok());
        assert!(validate_name("Arch").is_err());
        assert!(validate_name("-x").is_err());
        assert!(validate_name("wake").is_err());
        assert!(validate_name("").is_err());
        assert!(validate_name("a b").is_err());
    }

    #[test]
    fn availability() {
        assert!(Channel::Win.available(Membrane::Bare).is_ok());
        assert!(Channel::Win.available(Membrane::Wall).is_err());
        assert!(Channel::Net.available(Membrane::Wall).is_ok());
        assert!(Channel::Aud.available(Membrane::Bare).is_ok());
        assert!(Channel::Mic.available(Membrane::Wall).is_err());
        assert!(Channel::Bus.available(Membrane::Bare).is_err());
        assert!(Channel::Usb.available(Membrane::Bare).is_ok());
        assert!(Channel::Cam.available(Membrane::Wall).is_err());
    }

    #[test]
    fn parse_case_insensitive() {
        assert_eq!(Channel::parse("net"), Some(Channel::Net));
        assert_eq!(Membrane::parse("wall"), Some(Membrane::Wall));
    }
}
