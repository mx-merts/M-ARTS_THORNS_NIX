//! NERV RESCUE: runs once per boot as root (nerv-rescue.service).
//!
//! Some Ethernet cards come up dead on some boots: the link is up, packets go
//! out, nothing is ever received (RTL8168h / r8169, 29 Nov and 23 Dec 2026).
//! Taking the driver off and putting it back repairs them. This does exactly
//! that, at most ONCE per card and boot, for cards on the PCI bus only; a card
//! that has received a single packet is never touched.
//!
//! What it did goes to /run/nerv/rescue; NERV WATCH tells the user.

use crate::action;
use crate::probe::rx_dead;
use crate::scan;
use crate::state::{self, Rescue};
use crate::sys::{self, p};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long after the start of the service a card may still get its link.
const WATCH: Duration = Duration::from_secs(120);
const LOOK_EVERY_MS: u64 = 2000;
/// How long a reset card has to receive something.
const RECOVER: Duration = Duration::from_secs(25);

#[derive(Clone, Copy, PartialEq, Debug)]
enum Health {
    Works,
    Dead,
    /// No cable, link just came up, or too few packets sent to tell.
    Unclear,
}

struct Card {
    dev: PathBuf,
    iface: String,
    health: Health,
}

fn judge(linked: bool, rx: Option<u64>, tx: Option<u64>) -> Health {
    if rx.is_some_and(|n| n > 0) {
        Health::Works
    } else if rx_dead(linked, rx, tx) {
        Health::Dead
    } else {
        Health::Unclear
    }
}

/// Wired network cards on the PCI bus (not Wi-Fi, USB or virtual ones).
fn cards(root: &Path) -> Vec<Card> {
    let mut out = Vec::new();
    for e in sys::list(root) {
        let dev = sys::real(&e.join("device"));
        if e.join("wireless").exists() || e.join("phy80211").exists() || !dev.join("config").exists() {
            continue;
        }
        let stats = e.join("statistics");
        let linked = sys::read_at(&e, "carrier").as_deref() == Some("1");
        out.push(Card {
            iface: sys::file_name(&e),
            health: judge(linked, sys::num_at(&stats, "rx_packets"), sys::num_at(&stats, "tx_packets")),
            dev,
        });
    }
    out
}

fn reset(card: &Card, root: &Path) -> Rescue {
    let name = scan::pci_devices()
        .into_iter()
        .find(|d| sys::real(&d.path) == card.dev)
        .map_or_else(|| "Ethernet card".to_string(), |d| d.name());
    println!("{name} ({}): link up, nothing received: resetting it", card.iface);
    let outcome = match action::rebind(&card.dev) {
        Err(e) => e,
        Ok(()) => {
            let start = Instant::now();
            loop {
                if cards(root).iter().any(|c| c.dev == card.dev && c.health == Health::Works) {
                    break state::FIXED.to_string();
                }
                if start.elapsed() > RECOVER {
                    break "still receives nothing".to_string();
                }
                sys::sleep_ms(1000);
            }
        }
    };
    println!("{name}: {outcome}");
    Rescue { path: card.dev.clone(), name, iface: card.iface.clone(), outcome }
}

pub fn run() -> i32 {
    if !sys::is_root() {
        eprintln!("NERV RESCUE must run as root (it is started by nerv-rescue.service)");
        return 1;
    }
    let root = p("/sys/class/net");
    let mut done = state::load_rescues();
    let mut dead_before: HashSet<PathBuf> = HashSet::new();
    let start = Instant::now();
    while start.elapsed() < WATCH {
        let now = cards(&root);
        let todo = |c: &&Card| !done.iter().any(|r| r.path == c.dev);
        if !now.is_empty() && now.iter().filter(todo).all(|c| c.health == Health::Works) {
            break;
        }
        let dead: Vec<&Card> = now.iter().filter(todo).filter(|c| c.health == Health::Dead).collect();
        // Dead in two looks in a row, so a link that just came up is safe.
        if let Some(card) = dead.iter().find(|c| dead_before.contains(&c.dev)) {
            done.push(reset(card, &root));
            if let Err(e) = state::save_rescues(&done) {
                eprintln!("NERV RESCUE: cannot write the result: {e}");
                return 1; // without it the same card would be reset again
            }
            dead_before.clear();
            continue;
        }
        dead_before = dead.iter().map(|c| c.dev.clone()).collect();
        sys::sleep_ms(LOOK_EVERY_MS);
    }
    if done.is_empty() {
        println!("no Ethernet card needed help");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn only_a_card_that_never_received_is_dead() {
        assert_eq!(judge(true, Some(0), Some(9)), Health::Dead);
        assert_eq!(judge(true, Some(1), Some(900)), Health::Works);
        assert_eq!(judge(true, Some(0), Some(2)), Health::Unclear); // link is fresh
        assert_eq!(judge(false, Some(0), Some(9)), Health::Unclear); // no cable
        assert_eq!(judge(true, None, None), Health::Unclear);
    }

    #[test]
    fn looks_at_wired_pci_cards_only() {
        let dir = std::env::temp_dir().join(format!("nerv-rescue-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for (iface, pci, wifi) in [("enp4s0", true, false), ("wlo1", true, true), ("enx00", false, false)] {
            let (net, dev) = (dir.join("net").join(iface), dir.join("devices").join(iface));
            fs::create_dir_all(net.join("statistics")).unwrap();
            fs::create_dir_all(&dev).unwrap();
            if pci {
                fs::write(dev.join("config"), "").unwrap();
            }
            if wifi {
                fs::create_dir_all(net.join("phy80211")).unwrap();
            }
            std::os::unix::fs::symlink(&dev, net.join("device")).unwrap();
            for (f, v) in [("carrier", "1"), ("statistics/rx_packets", "0"), ("statistics/tx_packets", "12")] {
                fs::write(net.join(f), v).unwrap();
            }
        }
        let got = cards(&dir.join("net"));
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].iface.as_str(), got[0].health), ("enp4s0", Health::Dead));
        let _ = fs::remove_dir_all(&dir);
    }
}
