//! The book: which strategies open which site (/var/lib/zap/book, only root writes it).
//!
//!   site <name> <host> <found> <checked> <opens: 1, 0 or ->
//!   <strategy>
//!   ...
//!
//! zapret2 has no such book of its own, only arguments. All strategies of a site go into one
//! profile under "circular", an orchestrator of zapret2: it begins with the first one and takes
//! the next when the site failed three times within a minute.
//!
//! One entry is no site: "site warp 162.159.198.2 ...", WARP itself and its address (warp.rs).
//! Its profile goes by address and has only the first strategy: whether one works shows not in
//! the packets but in the tunnel, so ZAP ON looks, and moves the one that works to the top.

use crate::site::is_host;
use crate::sys::{self, p};
use std::net::Ipv4Addr;

const PATH: &str = "/var/lib/zap/book";
/// The name of WARP in the book. No site can have it: it has no dot.
pub const WARP: &str = "warp";
/// A strategy that changes nothing: WARP over TCP was enough.
const PLAIN: &str = "plain";
/// That many are looked for. Fewer than FEW are taken as well, but the screen says so.
pub const MOST: usize = 7;
pub const FEW: usize = 3;
/// What every strategy of the book begins with in the output of blockcheck2.
const PAYLOAD: &str = "--payload=tls_client_hello";
const STEP: &str = "--lua-desync=";
/// "inseq": a site that has answered with more than so many bytes is open. A blocker that cuts
/// the connection (RST) does it before that, but servers cut connections too, after a short
/// answer. By default (4096) that counted as a failure, and three of them took a strategy away
/// that worked (tried on 27 Dec 2026). The first answer of TLS 1.3, with the certificate in it,
/// is longer than this.
const CIRCULAR: &str = "--lua-desync=circular:inseq=1000";
/// The functions of zapret-antidpi.lua that ZAP knows and that work for a single site.
const KINDS: [&str; 7] = ["fake", "multisplit", "multidisorder", "fakedsplit", "fakeddisorder", "hostfakesplit", "tcpseg"];

/// One strategy: its steps, "multisplit:pos=1,midsld".
#[derive(Clone, Debug, PartialEq)]
pub struct Strategy(Vec<String>);

impl Strategy {
    /// "--lua-desync=a:b=c --lua-desync=d", with or without the payload before it. None: one
    /// that does not fit into the book.
    pub fn parse(text: &str) -> Option<Strategy> {
        let mut words = text.split_whitespace().peekable();
        words.next_if_eq(&PAYLOAD);
        let steps: Option<Vec<String>> = words.map(|w| w.strip_prefix(STEP).filter(|s| fits(s)).map(str::to_string)).collect();
        steps.filter(|s| !s.is_empty()).map(Strategy)
    }

    pub fn plain() -> Strategy {
        Strategy(Vec::new())
    }

    /// The same functions: probably the same trick.
    pub fn kind(&self) -> String {
        self.0.iter().map(|s| s.split(':').next().unwrap_or("")).collect::<Vec<_>>().join(" + ")
    }

    /// For the screen.
    pub fn short(&self) -> String {
        if self.0.is_empty() { "TCP IS ENOUGH".into() } else { self.0.join(" + ") }
    }

    /// The way blockcheck2 and the book write it.
    pub fn text(&self) -> String {
        if self.0.is_empty() { PLAIN.into() } else { self.0.iter().map(|s| format!("{STEP}{s}")).collect::<Vec<_>>().join(" ") }
    }

    /// As number `n` under "circular".
    pub fn numbered(&self, n: usize) -> impl Iterator<Item = String> + '_ {
        self.0.iter().map(move |s| format!("{STEP}{s}:strategy={n}"))
    }
}

/// A function that ZAP knows, with arguments that are neither Lua nor shell, and without those
/// that "circular" reads itself.
fn fits(step: &str) -> bool {
    let mut parts = step.split(':');
    let good = |b: u8| b.is_ascii_alphanumeric() || b"_=:.,+-".contains(&b);
    parts.next().is_some_and(|f| KINDS.contains(&f)) && step.len() < 300 && step.bytes().all(good) && parts.all(|a| !matches!(a.split('=').next(), Some("strategy" | "final" | "")))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub name: String,
    pub host: String,
    pub found: u64,
    /// When it was last opened with ZAP (0: never), and whether it did.
    pub checked: u64,
    pub opens: Option<bool>,
    pub strategies: Vec<Strategy>,
}

impl Entry {
    /// The address of WARP, if this is the entry of WARP.
    pub fn warp(&self) -> Option<Ipv4Addr> {
        if self.name == WARP { self.host.parse().ok() } else { None }
    }
}

/// Only an address of the network that SKIN lets out (skin/default.nix, consumer MASQUE).
fn is_warp(name: &str, host: &str) -> bool {
    name == WARP && host.parse::<Ipv4Addr>().is_ok_and(|a| a.octets()[..3] == [162, 159, 198])
}

fn parse(text: &str) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    // Lines below a site that nobody understands belong to nobody.
    let mut open = false;
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.first() == Some(&"site") {
            open = false;
            if let ["site", name, host, found, checked, opens] = words[..] {
                if (is_warp(name, host) || is_host(name) && is_host(host)) && out.iter().all(|e| e.name != name) {
                    let opens = match opens {
                        "1" => Some(true),
                        "0" => Some(false),
                        _ => None,
                    };
                    out.push(Entry { name: name.into(), host: host.into(), found: found.parse().unwrap_or(0), checked: checked.parse().unwrap_or(0), opens, strategies: Vec::new() });
                    open = true;
                }
            }
        } else if let (true, Some(e)) = (open, out.last_mut()) {
            let s = if e.name == WARP && line.trim() == PLAIN { Some(Strategy::plain()) } else { Strategy::parse(line) };
            e.strategies.extend(s.filter(|_| e.strategies.len() < MOST));
        }
    }
    out.retain(|e| !e.strategies.is_empty());
    out
}

fn format(book: &[Entry]) -> String {
    let mut out = String::new();
    for e in book {
        let opens = e.opens.map_or("-", |o| if o { "1" } else { "0" });
        out += &format!("site {} {} {} {} {opens}\n", e.name, e.host, e.found, e.checked);
        e.strategies.iter().for_each(|s| out += &format!("{}\n", s.text()));
    }
    out
}

pub fn load() -> Vec<Entry> {
    parse(&sys::read(&p(PATH)).unwrap_or_default())
}

pub fn save(book: &[Entry]) -> Result<(), String> {
    sys::write_atomic(&p(PATH), &format(book))
}

/// Puts a site into the book; the strategies it had before are gone.
pub fn put(book: &mut Vec<Entry>, new: Entry) {
    match book.iter_mut().find(|e| e.name == new.name) {
        Some(e) => *e = new,
        None => book.push(new),
    }
}

/// The profile of WARP: its own connection, to `nets` (the servers of WARP in the list of SKIN).
/// "-d10": after the first packets nothing is looked at any more, it is one connection for all.
pub fn warp_profile(nets: &[String], s: &Strategy) -> Vec<String> {
    let mut out = vec![format!("--name={WARP}"), "--filter-tcp=443".into(), format!("--ipset-ip={}", nets.join(","))];
    if !s.0.is_empty() {
        out.extend(["--out-range=-d10".into(), PAYLOAD.to_string()]);
        out.extend(s.0.iter().map(|s| format!("{STEP}{s}")));
    }
    out
}

/// The part of the arguments of nfqws2 that is the book: one profile for each site. Whatever
/// belongs to no site of the book passes unchanged. `nets`: see warp_profile.
pub fn arguments(book: &[Entry], nets: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // Goes by address, so it does not get in the way of the others.
    if let Some(s) = book.iter().find(|e| e.name == WARP).and_then(|e| e.strategies.first()) {
        out = warp_profile(nets, s);
    }
    // The first profile that fits is taken: "cdn.example.org" has to stand before "example.org".
    let mut sites: Vec<&Entry> = book.iter().filter(|e| e.name != WARP).collect();
    sites.sort_by_key(|e| std::cmp::Reverse(e.name.split('.').count()));
    for e in sites {
        if !out.is_empty() {
            out.push("--new".into());
        }
        out.push(format!("--name={}", e.name));
        out.push("--filter-tcp=443".into());
        out.push("--filter-l7=tls".into());
        out.push(format!("--hostlist-domains={}", e.name));
        // The ranges are those of the manual of zapret2: "circular" has to see the beginning of
        // the answers, the strategies only what goes out.
        for word in ["--out-range=-s34228", "--in-range=-s5556", CIRCULAR, "--in-range=x", PAYLOAD] {
            out.push(word.into());
        }
        for (i, s) in e.strategies.iter().enumerate() {
            out.extend(s.numbered(i + 1));
        }
    }
    out
}

fn read_list(text: &str) -> Vec<Strategy> {
    text.lines().filter(|l| !l.starts_with('#')).filter_map(Strategy::parse).collect()
}

/// The short list of ZAP FIND, in the form that blockcheck2 reads.
pub fn short_list() -> Vec<Strategy> {
    read_list(include_str!("../strategies.txt"))
}

/// The few for names that stand in no book (learn.rs).
pub fn general_list() -> Vec<Strategy> {
    read_list(include_str!("../general.txt"))
}

/// The strategies that are there for WARP.
pub fn own_list() -> Vec<Strategy> {
    read_list(include_str!("../warp.txt"))
}

/// What ZAP FIND WARP tries: its own list, then the short one.
pub fn warp_list() -> Vec<Strategy> {
    let mut all = own_list();
    all.extend(short_list());
    all
}

pub fn list_file(list: &[Strategy]) -> String {
    list.iter().map(|s| format!("{PAYLOAD} {}\n", s.text())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, list: &[&str]) -> Entry {
        Entry { name: name.into(), host: name.into(), found: 5, checked: 0, opens: None, strategies: list.iter().map(|s| Strategy::parse(s).unwrap()).collect() }
    }

    #[test]
    fn every_line_of_the_short_list_is_understood_and_there_once() {
        let lines = include_str!("../strategies.txt").lines().filter(|l| !l.starts_with('#')).count();
        let list = short_list();
        assert_eq!((lines, list.len()), (48, 48));
        assert!(list.iter().enumerate().all(|(i, s)| !list[..i].contains(s)));
        let warp = include_str!("../warp.txt").lines().filter(|l| !l.starts_with('#')).count();
        assert_eq!((warp, own_list().len(), warp_list().len()), (12, 12, 60));
        assert!(warp_list().iter().enumerate().all(|(i, s)| !warp_list()[..i].contains(s)));
        // The first ones that work should be of different kinds.
        let mut kinds: Vec<String> = list[..8].iter().map(Strategy::kind).collect();
        kinds.sort();
        kinds.dedup();
        assert!(kinds.len() >= 6, "{kinds:?}");
    }

    #[test]
    fn only_steps_without_lua_and_shell_get_into_the_book() {
        let s = Strategy::parse("--payload=tls_client_hello --lua-desync=fake:blob=0x00000000:tcp_md5 --lua-desync=multisplit:pos=1,midsld").unwrap();
        assert_eq!((s.kind().as_str(), s.0.len()), ("fake + multisplit", 2));
        assert_eq!(Strategy::parse(&s.text()), Some(s));
        for bad in [
            "",
            "--payload=tls_client_hello",
            "multisplit:pos=1",
            "--lua-desync=luaexec:code=os.exit()",
            "--lua-desync=multisplit:pos=1;id",
            "--lua-desync=multisplit:pos=$x",
            "--lua-desync=circular",
            "--lua-desync=multisplit:pos=1:strategy=4",
            "--lua-desync=multisplit:pos=1:final",
            "--lua-desync=wssize:wsize=1:scale=6 --lua-desync=multisplit:pos=1",
            "--lua-init=@/tmp/x --lua-desync=multisplit:pos=1",
            "--payload=empty --lua-desync=multisplit:pos=1",
            "--in-range=-s1 --lua-desync=oob:urp=b",
        ] {
            assert_eq!(Strategy::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_book_comes_back_as_it_was_and_bad_lines_do_not() {
        let book = vec![entry("example.org", &["--lua-desync=multisplit:pos=1", "--lua-desync=fake:blob=0x00000000:tcp_md5"]), Entry { checked: 9, opens: Some(false), ..entry("a.test", &["--lua-desync=multidisorder:pos=2"]) }];
        assert_eq!(parse(&format(&book)), book);
        let odd = "--lua-desync=multisplit:pos=1\nsite x;id x 1 1 1\n--lua-desync=multisplit:pos=1\nsite empty.test empty.test 1 1 1\nsite good.test good.test 1 0 -\nnonsense\n--lua-desync=multisplit:pos=2\n";
        let read = parse(odd);
        assert_eq!((read.len(), read[0].name.as_str(), read[0].strategies.len()), (1, "good.test", 1));
    }

    #[test]
    fn warp_has_a_place_of_its_own_in_the_book() {
        let text = "site warp 162.159.198.27 5 0 -\n--lua-desync=fake:blob=stun:tcp_ts=-600000:repeats=6\n--lua-desync=multisplit:pos=1\nsite a.test a.test 5 0 -\n--lua-desync=multisplit:pos=2\n";
        let book = parse(text);
        assert_eq!((format(&book).as_str(), book[0].warp(), book[1].warp()), (text, Some(Ipv4Addr::new(162, 159, 198, 27)), None));
        let nets = ["162.159.192.0/24".to_string(), "162.159.198.0/24".into()];
        assert_eq!(
            arguments(&book, &nets).join(" ").split(" --new ").collect::<Vec<_>>()[0],
            "--name=warp --filter-tcp=443 --ipset-ip=162.159.192.0/24,162.159.198.0/24 --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=stun:tcp_ts=-600000:repeats=6",
            "only the first one, and not under circular"
        );
        assert_eq!(arguments(&book, &nets).iter().filter(|w| *w == "--new").count(), 1);
        // Over TCP alone: nothing is changed, but nfqws2 has something to do.
        let plain = parse("site warp 162.159.198.2 5 0 1\nplain\n");
        assert_eq!((format(&plain).as_str(), arguments(&plain, &nets).join(" ").as_str()), ("site warp 162.159.198.2 5 0 1\nplain\n", "--name=warp --filter-tcp=443 --ipset-ip=162.159.192.0/24,162.159.198.0/24"));
        // Not to anywhere else, and no site is "plain".
        assert!(parse("site warp 1.2.3.4 5 0 1\nplain\nsite a.test a.test 5 0 1\nplain\nsite x.test 162.159.198.2 5 0 1\n--lua-desync=multisplit:pos=1\n").is_empty());
    }

    #[test]
    fn a_new_search_replaces_the_old_strategies() {
        let mut book = vec![entry("a.test", &["--lua-desync=multisplit:pos=1"]), entry("b.test", &["--lua-desync=multisplit:pos=1"])];
        put(&mut book, entry("a.test", &["--lua-desync=multidisorder:pos=2"]));
        put(&mut book, entry("c.test", &["--lua-desync=multidisorder:pos=2"]));
        assert_eq!(book.iter().map(|e| (e.name.as_str(), e.strategies[0].kind())).collect::<Vec<_>>(), [("a.test", "multidisorder".to_string()), ("b.test", "multisplit".into()), ("c.test", "multidisorder".into())]);
    }

    #[test]
    fn every_site_has_its_own_profile_and_the_narrow_one_comes_first() {
        let a = arguments(&[entry("example.org", &["--lua-desync=fake:blob=0x00000000 --lua-desync=multisplit:pos=1", "--lua-desync=multidisorder:pos=2"]), entry("cdn.example.org", &["--lua-desync=multisplit:pos=1"])], &[]);
        let text = a.join(" ");
        assert_eq!(a.iter().filter(|w| *w == "--new").count(), 1);
        assert!(text.starts_with("--name=cdn.example.org --filter-tcp=443 --filter-l7=tls --hostlist-domains=cdn.example.org "));
        assert!(text.ends_with("--lua-desync=circular:inseq=1000 --in-range=x --payload=tls_client_hello --lua-desync=fake:blob=0x00000000:strategy=1 --lua-desync=multisplit:pos=1:strategy=1 --lua-desync=multidisorder:pos=2:strategy=2"));
        assert!(arguments(&[], &[]).is_empty());
    }
}
