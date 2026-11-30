// Hucrelerin diskteki yeri:
//   ~/.local/share/cell/<ad>/cell.conf   ayarlar
//   ~/.local/share/cell/<ad>/root/       hucrenin dosya sistemi (kalici)
//   ~/.local/share/cell/<ad>/home/       hucrenin ev klasoru (/root olarak baglanir)
//   ~/Cells/<ad>/                        SHR kanali acikken paylasim klasoru
//     (~/CELL degil: zsh AUTO_CD, "CELL" yazinca komut yerine o klasore giriyordu)

use crate::model::Config;
use std::fs;
use std::path::PathBuf;

pub fn home() -> Result<PathBuf, String> {
    std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| "HOME is not set".to_string())
}

pub fn base_dir() -> Result<PathBuf, String> {
    match std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        Some(d) => Ok(PathBuf::from(d).join("cell")),
        None => Ok(home()?.join(".local/share/cell")),
    }
}

pub struct Cell {
    pub cfg: Config,
    pub dir: PathBuf,
}

impl Cell {
    pub fn root(&self) -> PathBuf {
        self.dir.join("root")
    }
    pub fn home(&self) -> PathBuf {
        self.dir.join("home")
    }
    pub fn share(&self) -> Result<PathBuf, String> {
        Ok(home()?.join("Cells").join(&self.cfg.name))
    }
    pub fn container(&self) -> String {
        container_name(&self.cfg.name)
    }
    pub fn save(&self) -> Result<(), String> {
        let p = self.dir.join("cell.conf");
        let tmp = self.dir.join("cell.conf.tmp");
        fs::write(&tmp, self.cfg.serialize()).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        fs::rename(&tmp, &p).map_err(|e| format!("save {}: {e}", p.display()))
    }
}

pub fn container_name(name: &str) -> String {
    format!("cell-{name}")
}

pub fn load(name: &str) -> Result<Cell, String> {
    let dir = base_dir()?.join(name);
    let p = dir.join("cell.conf");
    let text = fs::read_to_string(&p).map_err(|_| format!("no cell named '{name}' (CELL to list)"))?;
    let cfg = Config::parse(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(Cell { cfg, dir })
}

/// Butun hucreler, ada gore sirali. '_' ile baslayan klasorler (deneme) atlanir.
pub fn list() -> Result<Vec<Cell>, String> {
    let base = base_dir()?;
    let Ok(rd) = fs::read_dir(&base) else { return Ok(Vec::new()) };
    let mut names: Vec<String> = rd
        .flatten()
        .filter(|e| e.path().join("cell.conf").is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('_'))
        .collect();
    names.sort();
    names.iter().map(|n| load(n)).collect()
}

pub fn exists(name: &str) -> Result<bool, String> {
    Ok(base_dir()?.join(name).exists())
}
