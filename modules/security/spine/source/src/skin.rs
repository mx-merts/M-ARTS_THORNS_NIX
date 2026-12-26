//! What SKIN (modules/network/skin) says about the tunnel. PANIC lets a program talk only
//! when the tunnel stands, so nobody gets out without it.
//!
//! On 26 Dec 2026 PANIC had cut WARP off together with everything else. When Firefox
//! opened, WARP did not find its way back, SKIN held the traffic, and nothing loaded. So
//! WARP keeps its line now: it carries nothing as long as all programs are cut.

use std::fs;
use std::path::Path;

/// SKIN looks every three seconds. While one of its commands works it cannot.
const FRESH: u64 = 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tunnel {
    /// It stands, or the user has taken it down himself (`SKIN SEVER TUN`), or there is no
    /// SKIN.
    Ready,
    /// Why not, in a few words.
    Waits(String),
}

/// `dir`: /run/skin. The file is written by SKIN: "<time>\t<ready|waits>\t<why>".
pub fn tunnel(dir: &Path, now: u64) -> Tunnel {
    if !dir.join("state").exists() {
        return Tunnel::Ready;
    }
    let text = fs::read_to_string(dir.join("tunnel")).unwrap_or_default();
    let mut f = text.trim_end().splitn(3, '\t');
    let (at, word, why) = (f.next().and_then(|t| t.parse::<u64>().ok()), f.next(), f.next().unwrap_or(""));
    match (at, word) {
        (Some(t), Some("ready")) if now.saturating_sub(t) < FRESH => Tunnel::Ready,
        (Some(t), Some("waits")) if now.saturating_sub(t) < FRESH => Tunnel::Waits(why.chars().filter(|c| !c.is_control()).take(80).collect()),
        _ => Tunnel::Waits("SKIN does not answer".into()),
    }
}

/// The addresses of WARP as SKIN has them in its own rules (/run/skin/rules): (name of the
/// set, its line). They go into the rules of PANIC, so only what looks like a list counts.
pub fn warp_sets(dir: &Path) -> Vec<(String, String)> {
    let plain = |l: &str| l.bytes().all(|b| b.is_ascii_alphanumeric() || b"_ .:,/{};=".contains(&b)) && l.ends_with(" } }") && l.matches('{').count() == 2;
    let one = |l: &str| {
        let l = l.trim();
        let name = l.strip_prefix("set ")?.split(' ').next()?;
        (matches!(name, "warp4" | "warp6" | "warpcheck4") && plain(l)).then(|| (name.to_string(), l.to_string()))
    };
    fs::read_to_string(dir.join("rules")).unwrap_or_default().lines().filter_map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;

    #[test]
    fn only_a_tunnel_that_stands_now_is_ready() {
        let dir = Paths::temp("skin").skin;
        assert_eq!(tunnel(&dir, 1000), Tunnel::Ready, "no SKIN here");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("state"), "").unwrap();
        let silent = Tunnel::Waits("SKIN does not answer".into());
        assert_eq!(tunnel(&dir, 1000), silent);
        for (text, right) in [
            ("990\tready\tconnected\n", Tunnel::Ready),
            ("900\tready\tconnected\n", silent.clone()),
            ("990\twaits\tWARP connecting\n", Tunnel::Waits("WARP connecting".into())),
            ("990", silent.clone()),
            ("x\tready\t", silent.clone()),
            ("990\tnonsense\t", silent.clone()),
        ] {
            fs::write(dir.join("tunnel"), text).unwrap();
            assert_eq!(tunnel(&dir, 1000), right, "{text}");
        }
    }

    #[test]
    fn takes_the_addresses_of_warp_and_nothing_else() {
        let dir = Paths::temp("skin-sets").skin;
        fs::create_dir_all(&dir).unwrap();
        assert!(warp_sets(&dir).is_empty());
        let good = "set warp4 { type ipv4_addr; flags interval; elements = { 162.159.137.105, 162.159.192.0/24 } }";
        fs::write(dir.join("rules"), format!("table inet skin {{\n\t{good}\n\tset dns4 {{ type ipv4_addr; elements = {{ 1.1.1.2 }} }}\n\tset warp6 {{ type ipv6_addr; elements = {{ ::1 }} }}; accept\n\tset warpcheck4 \"x\"\n}}\n")).unwrap();
        assert_eq!(warp_sets(&dir), [("warp4".to_string(), good.to_string())]);
    }
}
