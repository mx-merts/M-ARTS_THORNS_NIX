//! What is blocked and stands in no book: ZAP finds it out while the internet is used.
//!
//! A page is many names. The one that was typed is in the book, the one that its CSS and scripts
//! come from is not, and a program does not say at all which names it needs. So behind the sites
//! of the book stands one more profile, for every other name ("hostlist-auto" of zapret2). It
//! changes nothing and only watches: a name that fails twice within five minutes the way blocked
//! names fail (cut with RST, or no answer to the first packet) goes into the file, and from then
//! on the strategies apply to it. Whatever opens by itself is never touched.
//!
//! The strategies are those of the book and a few that work in many places (general.txt), and
//! the last one changes nothing: a name that got here by mistake finds its way out by itself.
//! With an empty book that is all there is, and often enough.
//!
//! QUIC (UDP 443) is refused for the names of the book and the learned ones: the program then
//! takes TCP, where the strategies are.

use crate::book::{self, Entry, Strategy, WARP};
use crate::site::{is_host, Site};
use crate::sys::p;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

/// One name in each line. zap.service may write into it (and nowhere else), so it always stays
/// the same file: it is changed in place. nfqws2 looks at it again when it has changed.
const FILE: &str = "/var/lib/zap/learned";
/// So many strategies for a learned name, and so many of them from the book.
const MANY: usize = 5;
const FROM_BOOK: usize = 3;
/// Failed connections until a name is learned, and until one that has opened before gets its next
/// strategy (zap.lua).
const FAILS: u32 = 2;
/// A name that exists nowhere (RFC 6761). Without it and with an empty file the list would be
/// empty, and for nfqws2 an empty list means every name: QUIC would be gone altogether.
const NOBODY: &str = "zap.invalid";
/// So many seconds may lie between the failures that make a name learned. A program may wait
/// longer than a minute (the default) before it tries again. One success in between, and the
/// counting begins anew.
const APART_S: u32 = 300;
/// Cut (RST) before so many bytes of an answer: blocked. A blocker does that in place of the
/// answer. A server may cut too, after a short one: 217 bytes for a resumed session of TLS 1.2
/// (2 Jan 2027, in the lab), and with 1000 such a healthy name was learned.
const CUT: u32 = 100;
/// More names than that are not kept: the newest ones stay.
const KEPT: usize = 2000;
/// What the learned names go by: zap.lua.
pub const LUA: &str = include_str!("../zap.lua");

/// nfqws2 writes down whatever a program calls a server, so anything can stand there. Other than
/// in a link there are names with "_" too.
fn is_name(n: &str) -> bool {
    is_host(&n.replace('_', "x"))
}

fn read(bytes: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in String::from_utf8_lossy(bytes).lines().rev().map(|l| l.trim().to_lowercase()).filter(|l| is_name(l)) {
        if out.len() < KEPT && !out.contains(&name) {
            out.push(name);
        }
    }
    out.reverse();
    out
}

fn text(names: &[String]) -> String {
    names.iter().map(|n| format!("{n}\n")).collect()
}

/// None: there is no file, nothing can be learned.
pub fn names() -> Option<Vec<String>> {
    std::fs::read(p(FILE)).ok().map(|b| read(&b))
}

/// The name itself and everything below it: "example.org" takes cdn.example.org along.
fn covers(site: &Site, name: &str) -> bool {
    [&site.name, &site.host].into_iter().any(|s| name == s || name.strip_suffix(s.as_str()).is_some_and(|r| r.ends_with('.')))
}

/// Keeps what `stays`, and nothing that is no name. Gives how many names have gone.
fn keep(file: &Path, stays: impl Fn(&str) -> bool) -> Result<usize, String> {
    let bad = |e: std::io::Error| format!("{FILE}: {e}");
    let old = std::fs::read(file).map_err(bad)?;
    let all = read(&old);
    let left: Vec<String> = all.iter().filter(|n| stays(n)).cloned().collect();
    let new = text(&left);
    if new.as_bytes() != old {
        OpenOptions::new().write(true).truncate(true).open(file).and_then(|mut f| f.write_all(new.as_bytes())).map_err(bad)?;
    }
    Ok(all.len() - left.len())
}

/// How many were there. None (the site): all of them.
pub fn forget(site: Option<&Site>) -> Result<usize, String> {
    if names().is_none() {
        return Ok(0);
    }
    keep(&p(FILE), |n| site.is_some_and(|s| !covers(s, n)))
}

/// Before nfqws2 reads it: a file that begins like one of gzip, for instance, it would not take,
/// and never start again.
pub fn clean() -> Result<(), String> {
    keep(&p(FILE), |_| true).map(|_| ())
}

/// May the service write into it? Without the file ZAP works for the sites of the book, like
/// before 0.3.0.
pub fn can() -> bool {
    OpenOptions::new().append(true).open(p(FILE)).is_ok()
}

/// What is tried on a learned name, from the first to the last: what works for most of the sites
/// of the book, then the general ones.
fn strategies(book: &[Entry]) -> Vec<Strategy> {
    let mut own: Vec<(usize, &Strategy)> = Vec::new();
    for s in book.iter().filter(|e| e.name != WARP).flat_map(|e| &e.strategies) {
        match own.iter_mut().find(|(_, o)| *o == s) {
            Some((n, _)) => *n += 1,
            None => own.push((1, s)),
        }
    }
    own.sort_by_key(|(n, _)| std::cmp::Reverse(*n));
    let mut out: Vec<Strategy> = own.into_iter().take(FROM_BOOK).map(|(_, s)| s.clone()).collect();
    for s in book::general_list() {
        if out.len() < MANY && !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// The profiles that stand behind those of the book. The learning one has to be the last: it
/// takes every name there is.
pub fn arguments(book: &[Entry], ports: &str) -> Vec<String> {
    let file = p(FILE).display().to_string();
    let sites: Vec<&str> = [NOBODY].into_iter().chain(book.iter().filter(|e| e.name != WARP).map(|e| e.name.as_str())).collect();
    let mut out: Vec<String> = ["--name=quic", "--filter-udp=443", "--filter-l7=quic"].map(String::from).to_vec();
    out.extend([format!("--hostlist-domains={}", sites.join(",")), format!("--hostlist={file}")]);
    out.extend(["--payload=quic_initial", "--lua-desync=drop", "--new", "--name=learned"].map(String::from));
    out.extend([format!("--filter-tcp={ports}"), "--filter-l7=tls".into(), format!("--hostlist-exclude-domains={}", never().join(","))]);
    // The ranges: see book.rs. "reset": where the blocker is silent the
    // program is told after three repeats, and does not wait half a minute for its next try.
    out.extend([format!("--hostlist-auto={file}"), format!("--hostlist-auto-fail-threshold={FAILS}"), format!("--hostlist-auto-fail-time={APART_S}"), format!("--hostlist-auto-incoming-maxseq={CUT}")]);
    out.extend(["--out-range=-s34228", "--in-range=-s5556", "--lua-desync=zap_first:key=learned"].map(String::from));
    out.push(format!("--lua-desync=circular:key=learned:inseq={CUT}:fails={FAILS}:reset:success_detector=zap_opened:failure_detector=zap_failed"));
    out.extend(["--in-range=x", "--payload=tls_client_hello"].map(String::from));
    let all = strategies(book);
    for (i, s) in all.iter().enumerate() {
        out.extend(s.numbered(i + 1));
    }
    out.push(format!("--lua-desync=pass:strategy={}", all.len() + 1));
    out
}

fn never() -> Vec<&'static str> {
    include_str!("../never.txt").lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::site;

    fn entry(name: &str, list: &[&str]) -> Entry {
        Entry { name: name.into(), host: name.into(), found: 5, checked: 0, opens: None, strategies: list.iter().map(|s| Strategy::parse(s).unwrap()).collect() }
    }

    #[test]
    fn an_empty_book_is_enough() {
        let a = arguments(&[], "443,8443");
        let text = a.join(" ");
        assert_eq!((a.iter().filter(|w| *w == "--new").count(), a.iter().filter(|w| w.contains(":strategy=")).count()), (1, MANY + 1));
        assert!(text.ends_with(":strategy=5 --lua-desync=pass:strategy=6"), "{text}");
        assert!(text.contains("--hostlist-domains=zap.invalid --hostlist=/var/lib/zap/learned --payload=quic_initial --lua-desync=drop --new "), "never an empty list: {text}");
        assert!(text.contains("--filter-tcp=443,8443 --filter-l7=tls --hostlist-exclude-domains=cloudflareclient.com,gov.tr,"));
    }

    #[test]
    fn what_works_for_most_sites_comes_first_and_nothing_twice() {
        let (a, b, c) = ("--lua-desync=multisplit:pos=1", "--lua-desync=multidisorder:pos=2:seqovl=1", "--lua-desync=multisplit:pos=2");
        let book = [entry("a.test", &[a, c, b]), entry("b.test", &[b]), Entry { host: "162.159.198.2".into(), ..entry(WARP, &["--lua-desync=fake:blob=stun"]) }];
        let all: Vec<String> = strategies(&book).iter().map(Strategy::short).collect();
        assert_eq!(all[..3], ["multidisorder:pos=2:seqovl=1", "multisplit:pos=1", "multisplit:pos=2"]);
        assert!(all.len() == MANY && !all.iter().any(|s| s.contains("stun")) && all.iter().enumerate().all(|(i, s)| !all[..i].contains(s)), "{all:?}");
        assert!(arguments(&book, "443").join(" ").contains("--hostlist-domains=zap.invalid,a.test,b.test "));
    }

    #[test]
    fn every_line_of_both_lists_is_understood() {
        let lines = include_str!("../general.txt").lines().filter(|l| !l.starts_with('#')).count();
        assert_eq!((lines, book::general_list().len()), (MANY, MANY));
        assert!(never().len() > 20 && never().iter().all(|n| is_host(n)), "{:?}", never());
    }

    #[test]
    fn only_names_are_read_and_a_site_takes_those_below_it_along() {
        let all = read(b"cdn.example.org\nCDN.example.org\n\x1b[2Jx\n\x1f\x8b.org\n10.0.0.1\na b.org\ntest\nnotexample.org\na_b.example.org\n");
        assert_eq!(all, ["CDN.example.org".to_lowercase().as_str(), "notexample.org", "a_b.example.org"]);
        let many: String = (0..KEPT + 5).map(|i| format!("n{i}.test\n")).collect();
        assert_eq!((read(many.as_bytes()).len(), read(many.as_bytes())[0].as_str()), (KEPT, "n5.test"), "the newest stay");
        let s = site::parse("https://www.example.org/").unwrap();
        assert!(covers(&s, "cdn.example.org") && covers(&s, "www.example.org") && covers(&s, "example.org") && !covers(&s, "notexample.org"));
    }

    #[test]
    fn a_failure_is_counted_the_way_the_lua_test_expects() {
        let text = arguments(&[], "443").join(" ");
        assert!(text.contains(" --hostlist-auto=/var/lib/zap/learned --hostlist-auto-fail-threshold=2 --hostlist-auto-fail-time=300 --hostlist-auto-incoming-maxseq=100 "), "{text}");
        assert!(text.contains(" --lua-desync=zap_first:key=learned --lua-desync=circular:key=learned:inseq=100:fails=2:reset:success_detector=zap_opened:failure_detector=zap_failed "), "{text}");
    }

    #[test]
    fn the_file_stays_the_same_one_and_rubbish_goes() {
        use std::os::unix::fs::MetadataExt;
        let f = std::env::temp_dir().join(format!("zap-learned-{}", std::process::id()));
        std::fs::write(&f, b"\x1f\x8bx\na.test\ncdn.b.test\nb.test\n").unwrap();
        let inode = std::fs::metadata(&f).unwrap().ino();
        let now = || std::fs::read_to_string(&f).unwrap();
        assert_eq!((keep(&f, |_| true), now().as_str()), (Ok(0), "a.test\ncdn.b.test\nb.test\n"));
        let b = site::parse("b.test").unwrap();
        assert_eq!((keep(&f, |n| !covers(&b, n)), now().as_str()), (Ok(2), "a.test\n"));
        std::fs::write(&f, b"\x1f\x8b\n").unwrap();
        assert_eq!((keep(&f, |_| false), now().as_str()), (Ok(0), ""), "also when nothing in it is a name");
        assert_eq!(std::fs::metadata(&f).unwrap().ino(), inode);
        let _ = std::fs::remove_file(&f);
        assert!(keep(&f, |_| true).is_err());
    }

    /// zap.lua with the real "circular". It needs luajit and the files of zapret2; package.nix has
    /// both, so every rebuild tries it with the version that is installed then.
    #[test]
    fn the_strategies_come_one_after_the_other() {
        let Ok(share) = std::env::var("ZAP_ZAPRET2") else { return eprintln!("SKIPPED: no ZAP_ZAPRET2") };
        let here = |f: &str| format!("{}/{f}", env!("CARGO_MANIFEST_DIR"));
        let out = std::process::Command::new("luajit").args([here("lua_test.lua"), format!("{share}/lua"), here("zap.lua")]).output().expect("luajit");
        assert!(out.status.success() && out.stdout == b"OK\n", "{}", String::from_utf8_lossy(&out.stderr));
    }
}
