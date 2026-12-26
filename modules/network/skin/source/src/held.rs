//! What was refused: SKIN HELD. The rules note every refused address, protocol, port and
//! user in two sets of the kernel; the watcher reads them and keeps the list, because the
//! sets are gone whenever the rules are loaded again.
//!
//! /run/skin/held: "<number>\t<address>\t<tcp|udp>\t<port>\t<uid>\t<packets>\t<last seen>"

use crate::state;
use crate::sys::{self, p};
use std::collections::HashMap;

const MOST: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// Stays the same as long as it is on the list: `SKIN EXCEPT ADD 3` means what was shown.
    pub number: u32,
    pub ip: String,
    pub proto: &'static str,
    pub port: u16,
    pub uid: u32,
    pub packets: u64,
    pub last: u64,
}

type Key = (String, &'static str, u16, u32);

/// Refused packets by reason, as the counters of the kernel have them.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Totals {
    pub ks: u64,
    pub lan: u64,
    pub dns: u64,
}

#[derive(Default)]
pub struct Book {
    pub list: Vec<Held>,
    pub totals: Totals,
    /// What the kernel said the last time; from zero after the rules were loaded.
    seen: HashMap<Key, u64>,
    counted: Totals,
}

fn proto(word: &str) -> Option<&'static str> {
    match word {
        "6" | "tcp" => Some("tcp"),
        "17" | "udp" => Some("udp"),
        _ => None,
    }
}

/// `nft -n list table`: the elements of both sets and the counters of the rules.
fn read(text: &str) -> (HashMap<Key, u64>, Totals) {
    let (mut out, mut t) = (HashMap::new(), Totals::default());
    let packets = |s: &str| s.split("packets ").nth(1).and_then(|r| r.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0);
    for l in text.lines().filter(|l| l.contains("comment \"skin: ")) {
        let n = packets(l);
        for (why, sum) in [("outside the tunnel", &mut t.ks), ("LAN isolated", &mut t.lan), ("plain DNS", &mut t.dns)] {
            if l.contains(why) {
                *sum += n;
            }
        }
    }
    for set in text.split("\tset held").skip(1) {
        let Some(all) = set.split("\n\t}").next().and_then(|s| s.split("elements = {").nth(1)) else { continue };
        for e in all.trim_end().trim_end_matches('}').split(',') {
            let mut w = e.split_whitespace().filter(|w| *w != ".");
            if let (Some(ip), Some(proto), Some(Ok(port)), Some(Ok(uid))) = (w.next(), w.next().and_then(proto), w.next().map(str::parse), w.next().map(str::parse)) {
                *out.entry((ip.to_string(), proto, port, uid)).or_insert(0) += packets(e).max(1);
            }
        }
    }
    (out, t)
}

/// Packets that the exceptions have let out since the rules were loaded: somebody there is
/// still trying.
pub fn passed(text: &str) -> u64 {
    let ours = text.lines().filter(|l| l.contains("comment \"skin: exception") || l.contains("comment \"skin: vpn endpoints"));
    ours.filter_map(|l| l.split("packets ").nth(1)?.split_whitespace().next()?.parse::<u64>().ok()).sum()
}

impl Book {
    /// The list of the last watcher, so that a restart forgets nothing.
    pub fn open() -> Book {
        Book { list: load(), ..Book::default() }
    }

    /// Before the rules are loaded again: the counters of the kernel start from zero then.
    pub fn fresh(&mut self) {
        self.seen.clear();
        self.counted = Totals::default();
    }

    /// Takes in what `nft -n list table` says. True when something was added.
    pub fn take(&mut self, text: &str, now: u64) -> bool {
        let (found, t) = read(text);
        let more = |new: u64, old: u64| if new >= old { new - old } else { new };
        self.totals = Totals { ks: self.totals.ks + more(t.ks, self.counted.ks), lan: self.totals.lan + more(t.lan, self.counted.lan), dns: self.totals.dns + more(t.dns, self.counted.dns) };
        self.counted = t;
        let mut changed = false;
        for (key, n) in &found {
            let new = more(*n, self.seen.get(key).copied().unwrap_or(0));
            if new == 0 {
                continue;
            }
            changed = true;
            let (ip, proto, port, uid) = key;
            match self.list.iter_mut().find(|h| h.ip == *ip && h.proto == *proto && h.port == *port && h.uid == *uid) {
                Some(h) => (h.packets, h.last) = (h.packets + new, now),
                None => {
                    let number = self.list.iter().map(|h| h.number).max().unwrap_or(0) + 1;
                    self.list.push(Held { number, ip: ip.clone(), proto, port: *port, uid: *uid, packets: new, last: now });
                }
            }
        }
        self.seen = found;
        while self.list.len() > MOST {
            let oldest = self.list.iter().enumerate().min_by_key(|(_, h)| h.last).map(|(i, _)| i).unwrap_or(0);
            self.list.remove(oldest);
        }
        changed
    }

    pub fn save(&self) {
        let text: String = self.list.iter().map(|h| format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\n", h.number, h.ip, h.proto, h.port, h.uid, h.packets, h.last)).collect();
        let _ = sys::write_atomic(&p(&format!("{}/held", state::DIR)), &text);
    }
}

fn parse(text: &str) -> Vec<Held> {
    let one = |l: &str| {
        let f: Vec<&str> = l.split('\t').collect();
        let [number, ip, pr, port, uid, packets, last] = f[..] else { return None };
        ip.parse::<std::net::IpAddr>().ok()?;
        Some(Held { number: number.parse().ok()?, ip: ip.into(), proto: proto(pr)?, port: port.parse().ok()?, uid: uid.parse().ok()?, packets: packets.parse().ok()?, last: last.parse().ok()? })
    };
    text.lines().filter_map(one).collect()
}

pub fn load() -> Vec<Held> {
    parse(&std::fs::read_to_string(p(&format!("{}/held", state::DIR))).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "table inet skin {\n\tset held4 {\n\t\ttypeof ip daddr . meta l4proto . th dport . meta skuid\n\t\tsize 512\n\t\tflags dynamic,timeout\n\t\tcounter\n\t\ttimeout 900s\n\t\telements = { 203.0.113.7 . 17 . 51820 . 0 counter packets 14 bytes 800 timeout 900s expires 899s996ms,\n\t\t\t     192.168.1.40 . 6 . 631 . 1000 timeout 900s expires 3s counter packets 2 bytes 80 }\n\t}\n\n\tset held6 {\n\t\ttypeof ip6 daddr . meta l4proto . th dport . meta skuid\n\t\ttimeout 900s\n\t}\n\n\tchain out {\n\t\tcounter packets 14 bytes 800 reject with icmpx 3 comment \"skin: outside the tunnel\"\n\t}\n\tchain isolated {\n\t\tcounter packets 2 bytes 80 reject with icmpx 3 comment \"skin: LAN isolated\"\n\t}\n}\n";

    #[test]
    fn reads_what_nft_prints_and_counts_over_a_reload() {
        let mut b = Book::default();
        assert!(b.take(LIST, 100));
        assert_eq!(b.totals, Totals { ks: 14, lan: 2, dns: 0 });
        let server = |b: &Book| b.list.iter().find(|h| h.port == 51820).unwrap().clone();
        assert_eq!((server(&b).ip.as_str(), server(&b).proto, server(&b).uid, server(&b).packets), ("203.0.113.7", "udp", 0, 14));
        let number = server(&b).number;
        assert!(!b.take(LIST, 103), "nothing new");
        assert!(b.take(&LIST.replace("packets 14", "packets 20"), 106));
        assert_eq!((server(&b).packets, server(&b).last, b.totals.ks), (20, 106, 20));
        b.fresh();
        assert!(b.take(LIST, 109));
        assert_eq!((server(&b).packets, server(&b).number, b.totals.ks), (34, number, 34));
        // and what is written can be read again
        let text: String = b.list.iter().map(|h| format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\n", h.number, h.ip, h.proto, h.port, h.uid, h.packets, h.last)).collect();
        assert_eq!(parse(&text), b.list);
        assert!(parse("1\tx\ttcp\t1\t1\t1\t1\n2\t1.2.3.4\ttcp\n").is_empty());
    }

    #[test]
    fn the_list_has_an_end_and_numbers_stay() {
        let mut b = Book::default();
        for i in 0..300u64 {
            b.take(&format!("\tset held4 {{\n\t\telements = {{ 10.0.{}.{} . 6 . 80 . 0 counter packets 1 bytes 1 }}\n\t}}\n", i / 200, i % 200), i);
        }
        assert_eq!((b.list.len(), b.list.last().unwrap().number), (MOST, 300));
    }
}
