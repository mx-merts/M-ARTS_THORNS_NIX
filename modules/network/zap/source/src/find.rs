//! ZAP FIND: blockcheck2 of zapret2 tries strategies on one site, ZAP reads what it says and
//! stops it as soon as there are enough.
//!
//! Left alone, blockcheck2 would try about 9,300 strategies (hours). It gets the short list
//! instead (strategies.txt, its test "custom"). With DEEP it goes through its own catalogue,
//! and ZAP takes at most two of a kind.
//!
//! It is asked for TLS 1.3 (browsers), IPv4 and three openings in a row for each strategy. Its
//! DNS test is off: that one asks foreign servers in plain for names of blocked sites.

use crate::book::{self, Strategy, MOST};
use crate::site::Site;
use crate::sys::{self, p};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::{Duration, Instant};

const DIR: &str = "/run/zap";
/// Of the same kind, in a deep search.
const ALIKE: usize = 2;

/// Set by Ctrl+C: what was found until then counts.
pub static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: i32) {
    STOP.store(true, Ordering::Relaxed);
}

/// From here on Ctrl+C, a closed window or a shutdown only sets STOP: what was changed for the
/// moment has to be put back first.
pub fn catch() {
    // SAFETY: the handler only sets a flag.
    unsafe {
        for s in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::signal(s, stop as extern "C" fn(i32) as usize);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug, Default)]
enum Now {
    #[default]
    Before,
    Plain,
    Trying,
}

/// What blockcheck2 has said so far.
#[derive(Debug, Default, PartialEq)]
pub struct Search {
    now: Now,
    deep: bool,
    trying: Option<Strategy>,
    pub tried: usize,
    pub found: Vec<Strategy>,
    /// It opens without any strategy.
    pub open: bool,
    /// How it fails without one ("Connection reset by peer").
    pub why: String,
    /// blockcheck2 has given up before the first strategy.
    pub aborted: Option<String>,
}

impl Search {
    pub fn new(deep: bool) -> Search {
        Search { deep, ..Search::default() }
    }

    pub fn enough(&self) -> bool {
        self.open || self.aborted.is_some() || self.found.len() >= MOST
    }

    fn worked(&mut self) {
        let Some(s) = self.trying.take() else { return };
        let alike = self.found.iter().filter(|f| f.kind() == s.kind()).count();
        if !self.found.contains(&s) && (!self.deep || alike < ALIKE) && self.found.len() < MOST {
            self.found.push(s);
        }
    }

    pub fn line(&mut self, line: &str) {
        let line = line.trim();
        if line == "- checking without DPI bypass" {
            self.now = Now::Plain;
        } else if let Some((_, rest)) = line.strip_prefix("- curl_test_").and_then(|l| l.split_once(" : nfqws2 ")) {
            self.now = Now::Trying;
            self.tried += 1;
            self.trying = Strategy::parse(rest);
        } else if line == "!!!!! AVAILABLE !!!!!" {
            match self.now {
                Now::Plain => self.open = true,
                Now::Trying => self.worked(),
                Now::Before => {}
            }
        } else if self.now == Now::Plain {
            // "[attempt 1] curl: (35) Recv failure: Connection reset by peer"
            if let Some((_, why)) = line.split_once("curl: (").and_then(|(_, r)| r.split_once(") ")) {
                self.why = sys::printable(why);
            } else if let Some((_, code)) = line.split_once("no reason to continue. curl code ") {
                self.aborted = Some(if code.starts_with('6') { "THE NAME HAS NO ADDRESS".into() } else { format!("NOT A BLOCK, CURL SAYS {}", sys::printable(code)) });
            }
        }
    }
}

/// Everything blockcheck2 is told. It would ask for the rest, or take its own values.
fn settings(host: &str, deep: bool) -> Vec<(&'static str, String)> {
    let mut v = vec![
        ("BATCH", "1".to_string()),
        ("DOMAINS", host.to_string()),
        ("IPVS", "4".into()),
        ("ENABLE_HTTP", "0".into()),
        ("ENABLE_HTTPS_TLS12", "0".into()),
        ("ENABLE_HTTPS_TLS13", "1".into()),
        ("ENABLE_HTTP3", "0".into()),
        ("REPEATS", "3".into()),
        ("PARALLEL", "0".into()),
        ("CURL_MAX_TIME", "3".into()),
        ("SCANLEVEL", if deep { "veryquick" } else { "quick" }.into()),
        ("TEST", if deep { "standard" } else { "custom" }.into()),
        ("SKIP_DNSCHECK", "1".into()),
        ("SKIP_IPBLOCK", "1".into()),
        ("FWTYPE", "nftables".into()),
        // An empty file: otherwise it writes one with its defaults to /etc/zapret2.
        ("ZAPRET_CONFIG", format!("{DIR}/config")),
    ];
    if !deep {
        v.push(("LIST_HTTPS_TLS13", format!("{DIR}/list")));
    }
    v
}

/// Its table has no "bypass": left behind, it would hold the site for good.
fn sweep(pid: u32) {
    let table = format!("blockcheck2-{pid}");
    let _ = sys::run_input("nft", &["-f", "-"], Some(&format!("table inet {table}\ndelete table inet {table}\n")), 10);
}

/// `show` is called for every step and once a second: what is known, and the time so far.
pub fn search(site: &Site, deep: bool, mut show: impl FnMut(&Search, u64)) -> Result<Search, String> {
    sys::write_atomic(&p(&format!("{DIR}/config")), "")?;
    sys::write_atomic(&p(&format!("{DIR}/list")), &book::list_file(&book::short_list()))?;
    let mut log = std::fs::File::create(p(&format!("{DIR}/find.log"))).map_err(|e| e.to_string())?;
    catch();
    let mut child = Command::new("blockcheck2")
        .envs(settings(&site.host, deep))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("blockcheck2: {e}"))?;
    let pid = child.id();
    let out = child.stdout.take().ok_or("blockcheck2 without output")?;
    let (to, lines) = channel();
    std::thread::spawn(move || {
        // Not lines(): what is no text (an answer of a server) must not end the search.
        for line in BufReader::new(out).split(b'\n').map_while(Result::ok) {
            if to.send(String::from_utf8_lossy(&line).into_owned()).is_err() {
                return;
            }
        }
    });
    let (start, mut s, mut last) = (Instant::now(), Search::new(deep), String::new());
    loop {
        match lines.recv_timeout(Duration::from_secs(1)) {
            Ok(line) => {
                let _ = writeln!(log, "{line}");
                s.line(&line);
                if !line.trim().is_empty() {
                    last = line;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        show(&s, start.elapsed().as_secs());
        if s.enough() || STOP.load(Ordering::Relaxed) {
            break;
        }
    }
    drop(lines);
    // It takes its rules and its nfqws2 away itself when it is asked to end.
    // SAFETY: a signal to our own child, which was not waited for yet.
    unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    let ended = (0..150).any(|_| {
        let done = !matches!(child.try_wait(), Ok(None));
        if !done {
            sys::sleep_ms(100);
        }
        done
    });
    if !ended {
        let _ = child.kill();
        let _ = child.wait();
    }
    sweep(pid);
    if s.now == Now::Before && !STOP.load(Ordering::Relaxed) {
        return Err(format!("blockcheck2: {}", sys::printable(&last)));
    }
    Ok(s)
}

/// Opens the site once, like a browser would (TLS 1.3, IPv4).
pub fn opens(host: &str) -> Result<(), String> {
    sys::run("curl", &["-sS", "-4", "-I", "--tlsv1.3", "--max-time", "4", "-A", "Mozilla/5.0", "-o", "/dev/null", &format!("https://{host}")], 8).map(|_| ())
}

/// With ZAP on. "circular" takes the next strategy after three failures, so a book whose first
/// strategies have gone stale needs a few tries.
pub fn opens_with(entry: &book::Entry) -> Result<(), String> {
    let tries = 3 * (entry.strategies.len().min(3) - 1) + 2;
    let mut why = String::new();
    for _ in 0..tries {
        match opens(&entry.host) {
            Ok(()) => return Ok(()),
            Err(e) => why = e,
        }
        if STOP.load(Ordering::Relaxed) {
            break;
        }
    }
    Err(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(deep: bool, text: &str) -> Search {
        let mut s = Search::new(deep);
        text.lines().for_each(|l| s.line(l));
        s
    }

    const BLOCKED: &str = "* curl_test_https_tls13 ipv4 a.test\n- checking without DPI bypass\n[attempt 1] curl: (35) Recv failure: Connection reset by peer\nUNAVAILABLE code=35\n";

    fn tried(steps: &str, works: bool) -> String {
        format!("- curl_test_https_tls13 ipv4 a.test : nfqws2 --payload=tls_client_hello {steps}\n[attempt 1] AVAILABLE\n{}\n", if works { "!!!!! AVAILABLE !!!!!" } else { "UNAVAILABLE code=28" })
    }

    #[test]
    fn it_reads_what_blockcheck2_says() {
        let text = format!("{BLOCKED}{}{}!!!!! curl_test_https_tls13: working strategy found for ipv4 a.test : nfqws2 x !!!!!\n", tried("--lua-desync=multisplit:pos=1", false), tried("--lua-desync=multidisorder:pos=2", true));
        let s = after(false, &text);
        assert_eq!((s.tried, s.open, s.why.as_str(), s.enough()), (2, false, "Recv failure: Connection reset by peer", false));
        assert_eq!(s.found.iter().map(Strategy::short).collect::<Vec<_>>(), ["multidisorder:pos=2"]);
    }

    #[test]
    fn a_site_that_opens_anyway_needs_nothing() {
        let s = after(false, "- checking without DPI bypass\n[attempt 1] AVAILABLE\n[attempt 2] AVAILABLE\n[attempt 3] AVAILABLE\n!!!!! AVAILABLE !!!!!\n");
        assert!(s.open && s.enough() && s.found.is_empty());
        // The mirror of zapret2's own check of another site comes before it and does not count.
        assert!(!after(false, "!!!!! AVAILABLE !!!!!\n").open);
    }

    #[test]
    fn a_name_without_an_address_is_no_block() {
        let s = after(false, "- checking without DPI bypass\nUNAVAILABLE code=6\ncurl_test_https_tls13 ipv4 a.test : test aborted, no reason to continue. curl code 6: could not resolve host\n");
        assert_eq!((s.aborted.as_deref(), s.enough()), (Some("THE NAME HAS NO ADDRESS"), true));
    }

    #[test]
    fn it_stops_at_seven_and_a_deep_search_wants_different_kinds() {
        let many: String = (1..=9).map(|n| tried(&format!("--lua-desync=multisplit:pos={n}"), true)).collect();
        let (short, deep) = (after(false, &format!("{BLOCKED}{many}")), after(true, &format!("{BLOCKED}{many}")));
        assert_eq!((short.found.len(), short.enough()), (MOST, true));
        assert_eq!((deep.found.len(), deep.enough(), deep.tried), (2, false, 9));
        // One that does not fit into the book is tried, but not taken.
        assert!(after(true, &format!("{BLOCKED}{}", tried("--lua-desync=syndata", true))).found.is_empty());
    }

    #[test]
    fn it_never_asks_and_never_writes_to_etc() {
        let s = settings("a.test", false);
        let of = |k: &str| s.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str());
        assert_eq!((of("BATCH"), of("SKIP_DNSCHECK"), of("ZAPRET_CONFIG"), of("LIST_HTTPS_TLS13")), (Some("1"), Some("1"), Some("/run/zap/config"), Some("/run/zap/list")));
        assert!(settings("a.test", true).iter().all(|(k, _)| *k != "LIST_HTTPS_TLS13"));
    }
}
