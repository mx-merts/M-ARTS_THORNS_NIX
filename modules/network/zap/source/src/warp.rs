//! WARP itself as something that ZAP can open. warp-cli does the switching; what SKIN and
//! warp.nix have set stays as it is.
//!
//! By default WARP speaks MASQUE over QUIC (UDP). ZAP cannot reach into that, but WARP can also
//! speak it over HTTP/2: TCP 443, a connection like that to any site. To this one the strategies
//! apply. While it is used, everything goes through the tunnel and SKIN stays in SEAL.
//!
//! Two settings of WARP are borrowed for that: "tunnel masque-options" and, if its usual address
//! does not answer, "tunnel endpoint". They outlive a restart, so LOAN says what they were before
//! the first is touched, and ZAP OFF (or the next boot, ZAP BACK) puts them back.

use crate::find::STOP;
use crate::sys::{self, p};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// What the borrowed settings were. It is there: they are borrowed.
pub const LOAN: &str = "/var/lib/zap/loan";
/// The name WARP asks for over MASQUE, and where it goes for HTTP/2 (usque, a WARP client whose
/// source is open: internal/, config/endpoints.go). For the tests before WARP is asked; WARP
/// itself is never told.
pub const NAME: &str = "consumer-masque.cloudflareclient.com";
pub const USUAL: Ipv4Addr = Ipv4Addr::new(162, 159, 198, 2);
/// The same for QUIC.
const QUIC: Ipv4Addr = Ipv4Addr::new(162, 159, 198, 1);
/// The network they belong to answers at most of its addresses (docs/HISTORY.md of warp-panel:
/// 47 of 51 while the usual one was blocked). All are in the list of SKIN.
const OTHERS: [u8; 12] = [1, 3, 5, 17, 27, 64, 100, 128, 160, 200, 230, 250];
/// If WARP connects at all, it does within one or two seconds.
pub const CONNECT_S: u64 = 10;
/// Left to itself it first tries QUIC and then TCP.
pub const ITSELF_S: u64 = 20;
/// So much is fetched through the tunnel, and less than the second is a frozen connection (the
/// rest may just be a slow network).
const FILE_KB: u64 = 1000;
const FROZEN_KB: u64 = 100;
/// Where that comes from. The first one refuses now and then (403 through the tunnel, 27 Dec
/// 2026), and a refusal is too short to say anything: then the next one is asked. The others are
/// files that stay where they are.
const FILES: [&str; 3] = [
    "https://speed.cloudflare.com/__down?bytes=1000000",
    "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.6.tar.xz",
    "https://releases.nixos.org/nix/nix-2.24.9/nix-2.24.9-x86_64-linux.tar.xz",
];

fn cli(args: &[&str]) -> Result<String, String> {
    let all: Vec<&str> = ["--accept-tos"].iter().chain(args).copied().collect();
    sys::run("warp-cli", &all, 10).map_err(|e| format!("warp-cli {}: {}", args.join(" "), sys::printable(&e)))
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum State {
    Connected,
    Connecting,
    Disconnected,
    /// warp-cli does not answer.
    Missing,
}

fn read_state(out: &str) -> State {
    let line = out.lines().find(|l| l.contains("Status update")).unwrap_or("").to_lowercase();
    if line.contains("connected") && !line.contains("disconnected") {
        State::Connected
    } else if line.contains("connecting") {
        State::Connecting
    } else {
        State::Disconnected
    }
}

pub fn state() -> State {
    cli(&["status"]).map_or(State::Missing, |o| read_state(&o))
}

/// "Status update: Connecting. Reason: Performing connectivity checks", on one line.
pub fn status_text() -> String {
    let out = cli(&["status"]).unwrap_or_else(|e| e);
    let lines: Vec<String> = out.lines().map(|l| sys::printable(l.trim())).filter(|l| !l.is_empty()).collect();
    lines.join(". ").chars().take(200).collect()
}

/// While it is held, the watcher of SKIN waits, as it does for SKIN's own commands: in SEAL it
/// would connect WARP again in the middle of a test. Never hold it while SKIN is asked to do
/// something, and not for long: the watcher keeps the firewall in order.
pub fn quiet() -> Option<sys::Lock> {
    let lock = p("/run/skin/lock");
    if lock.exists() { sys::wait_lock(&lock, 5) } else { None }
}

/// Until it is really gone: before that the firewall of WARP lets nothing pass.
pub fn disconnect() -> Result<(), String> {
    if state() == State::Disconnected {
        return Ok(());
    }
    cli(&["disconnect"])?;
    let gone = (0..20).any(|_| {
        sys::sleep_ms(250);
        state() == State::Disconnected
    });
    if gone { Ok(()) } else { Err("WARP DOES NOT DISCONNECT".into()) }
}

pub fn connect() -> Result<(), String> {
    cli(&["connect"]).map(|_| ())
}

/// The settings of WARP that ZAP may touch, each the way warp-cli takes it. None: not touched.
#[derive(Clone, Debug, Default, PartialEq)]
struct Loan {
    protocol: Option<String>,
    http: Option<String>,
    endpoint: Option<String>,
}

/// The value of a line of `warp-cli settings`, and whether the user has set it:
/// "(user set)   Override WARP endpoint: 162.159.198.27:443".
fn setting<'a>(text: &'a str, name: &str) -> Option<(bool, &'a str)> {
    text.lines().find_map(|l| l.split_once(name)).map(|(who, v)| (who.contains("user set"), v.trim()))
}

/// The address of an endpoint: "1.2.3.4:443", "[2606::1]:443".
fn is_endpoint(e: &str) -> bool {
    e.parse::<SocketAddr>().is_ok()
}

fn read_loan(settings: &str) -> Loan {
    // Whatever the user did not set himself comes back with "reset".
    let http = match (setting(settings, "MASQUE Protocol Settings:"), setting(settings, "HTTP Version:")) {
        (Some((true, _)), Some((_, v))) if v.contains("fallback") => "h3-with-h2-fallback",
        (Some((true, _)), Some((_, v))) if v.contains("HTTP/3") => "h3-only",
        (Some((true, _)), Some((_, v))) if v.contains("HTTP/2") => "h2-only",
        _ => "reset",
    };
    let protocol = setting(settings, "WARP tunnel protocol:").filter(|(_, v)| *v != "MASQUE");
    Loan {
        // Only if it has to be changed. "WireGuard" is the only other one there is.
        protocol: protocol.map(|(user, v)| if user && v == "WireGuard" { v } else { "reset" }.into()),
        http: Some(http.into()),
        endpoint: Some(setting(settings, "Override WARP endpoint:").map(|(_, v)| v).filter(|v| is_endpoint(v)).unwrap_or("reset").into()),
    }
}

impl Loan {
    fn rows(&self) -> [(&'static str, &Option<String>); 3] {
        [("protocol", &self.protocol), ("masque-options", &self.http), ("endpoint", &self.endpoint)]
    }

    fn text(&self) -> String {
        self.rows().iter().filter_map(|(k, v)| v.as_ref().map(|v| format!("{k} {v}\n"))).collect()
    }

    fn parse(text: &str) -> Loan {
        let of = |k: &str, good: &dyn Fn(&str) -> bool| text.lines().filter_map(|l| l.split_once(' ')).find(|(n, v)| *n == k && (*v == "reset" || good(v))).map(|(_, v)| v.to_string());
        Loan {
            protocol: of("protocol", &|v| v == "WireGuard"),
            http: of("masque-options", &|v| ["h3-with-h2-fallback", "h3-only", "h2-only"].contains(&v)),
            endpoint: of("endpoint", &is_endpoint),
        }
    }
}

pub fn borrowed() -> bool {
    p(LOAN).exists()
}

/// What has to be in LOAN before WARP goes to `to`: `before` is what is in it already.
/// The endpoint only if it is going to be touched.
fn noted(before: Option<Loan>, settings: &str, to: Ipv4Addr) -> Loan {
    let now = read_loan(settings);
    let mut loan = before.unwrap_or(Loan { endpoint: None, ..now.clone() });
    if to != USUAL || overridden(settings) {
        loan.endpoint = loan.endpoint.or(now.endpoint);
    }
    loan
}

fn overridden(settings: &str) -> bool {
    setting(settings, "Override WARP endpoint:").is_some()
}

/// WARP over TCP, to this address. It has to be disconnected; the next connect uses it.
pub fn borrow(to: Ipv4Addr) -> Result<(), String> {
    let settings = cli(&["settings"])?;
    let before = sys::read(&p(LOAN)).map(|t| Loan::parse(&t));
    sys::write_atomic(&p(LOAN), &noted(before, &settings, to).text())?;
    if setting(&settings, "WARP tunnel protocol:").is_none_or(|(_, v)| v != "MASQUE") {
        cli(&["tunnel", "protocol", "set", "MASQUE"])?;
    }
    cli(&["tunnel", "masque-options", "set", "h2-only"])?;
    if to != USUAL {
        cli(&["tunnel", "endpoint", "set", &format!("{to}:443")])?;
    } else if overridden(&settings) {
        // The usual one is what it takes by itself.
        cli(&["tunnel", "endpoint", "reset"])?;
    }
    Ok(())
}

/// Puts the settings back. WARP is disconnected after that. If one step fails, LOAN stays, so the
/// next ZAP OFF or the next boot tries it again. Not while it is quiet: it asks for that itself.
pub fn give_back() -> Result<(), String> {
    let Some(text) = sys::read(&p(LOAN)) else {
        // Empty or gone: nothing was touched.
        let _ = std::fs::remove_file(p(LOAN));
        return Ok(());
    };
    let _quiet = quiet();
    disconnect()?;
    let loan = Loan::parse(&text);
    let mut bad = None;
    for (what, value) in loan.rows() {
        let done = match value.as_deref() {
            None => continue,
            Some("reset") => cli(&["tunnel", what, "reset"]),
            Some(v) => cli(&["tunnel", what, "set", v]),
        };
        bad = bad.or(done.err());
    }
    match bad {
        Some(e) => Err(format!("THE SETTINGS OF WARP ARE NOT BACK: {e}")),
        None => std::fs::remove_file(p(LOAN)).map_err(|e| e.to_string()),
    }
}

/// How far a TLS connection got.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Answer {
    pub tcp: bool,
    pub tls: bool,
    pub why: String,
}

impl Answer {
    pub fn text(&self) -> String {
        match (self.tcp, self.tls) {
            (_, true) => "ANSWERS".into(),
            (true, _) => format!("CUT AFTER THE FIRST PACKET  {}", self.why),
            _ => format!("NO CONNECTION  {}", self.why),
        }
    }
}

/// Was the TLS handshake finished? What comes after it (WARP wants a certificate, a site sends an
/// error) does not matter. curl says when it was: "0.031", or "0.000000" for never.
fn read_tls(out: &str, err: &str) -> Result<(), String> {
    if out.trim().parse::<f64>().unwrap_or(0.0) > 0.0 {
        return Ok(());
    }
    // "curl: (35) Recv failure: Connection reset by peer"
    let why = err.lines().find_map(|l| l.strip_prefix("curl: (")?.split_once(") ")).map_or("curl SAYS NOTHING", |(_, r)| r);
    Err(sys::printable(why).chars().take(90).collect())
}

/// Opens a TLS connection to `name` (at `ip`, if given). Nothing is asked of the server, and its
/// certificate is not looked at: that of WARP belongs to no name.
pub fn tls(name: &str, ip: Option<Ipv4Addr>, secs: u64) -> Result<(), String> {
    let mut a: Vec<String> = ["-q", "-sS", "-4", "-k", "-I", "--noproxy", "*", "-o", "/dev/null", "-w", "%{time_appconnect}", "--max-time"].map(String::from).to_vec();
    a.push(secs.to_string());
    if let Some(ip) = ip {
        a.extend(["--resolve".into(), format!("{name}:443:{ip}")]);
    }
    a.push(format!("https://{name}/"));
    let words: Vec<&str> = a.iter().map(String::as_str).collect();
    let (_, out, err) = sys::said("curl", &words, None, secs + 3)?;
    read_tls(&out, &err)
}

/// Step by step: an address, a TCP connection to it, TLS. (curl alone does not tell a connection
/// that never came from one that died in the middle.)
pub fn ask(name: &str, ip: Option<Ipv4Addr>, secs: u64) -> Answer {
    let found = ip.or_else(|| (name, 443).to_socket_addrs().ok()?.find_map(|a| if let IpAddr::V4(v4) = a.ip() { Some(v4) } else { None }));
    let Some(at) = found else { return Answer { why: "THE NAME HAS NO ADDRESS".into(), ..Answer::default() } };
    if let Err(e) = TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(at), 443), Duration::from_secs(secs)) {
        return Answer { why: sys::printable(&e.to_string()), ..Answer::default() };
    }
    match tls(name, Some(at), secs) {
        Ok(()) => Answer { tcp: true, tls: true, why: String::new() },
        Err(why) => Answer { tcp: true, tls: false, why },
    }
}

/// Who has signed the certificate that comes back: "Google Trust Services". A network that opens
/// TLS on the way (a school with a certificate of its own) shows its own name here.
pub fn issuer(name: &str, ip: Option<Ipv4Addr>, secs: u64) -> Option<String> {
    let (time, url) = (secs.to_string(), format!("https://{name}/"));
    let to = ip.map(|ip| format!("{name}:443:{ip}"));
    let mut a = vec!["-q", "-sS", "-4", "-k", "-I", "--noproxy", "*", "-o", "/dev/null", "-w", "%{certs}", "--max-time", &time];
    if let Some(to) = &to {
        a.extend(["--resolve", to]);
    }
    a.push(&url);
    read_issuer(&sys::said("curl", &a, None, secs + 3).ok()?.1)
}

/// "Issuer:C = US, O = Google Trust Services, CN = WR2": the first one is that of the site.
fn read_issuer(certs: &str) -> Option<String> {
    let line = certs.lines().find_map(|l| l.trim().strip_prefix("Issuer:"))?;
    let of = |key: &str| line.split(',').filter_map(|p| p.split_once('=')).find(|(k, _)| k.trim() == key).map(|(_, v)| v.trim().trim_matches('"'));
    let who = of("O").or(of("CN")).unwrap_or(line);
    Some(sys::printable(who).chars().take(60).collect()).filter(|w: &String| !w.is_empty())
}

/// Which addresses of WARP take a TCP connection. All at once, so it takes three seconds.
pub fn open_addresses() -> Vec<Ipv4Addr> {
    let all: Vec<Ipv4Addr> = [USUAL].into_iter().chain(OTHERS.map(|n| Ipv4Addr::new(162, 159, 198, n))).collect();
    let asked: Vec<_> = all.iter().map(|ip| (*ip, std::thread::spawn({
        let to = SocketAddr::new(IpAddr::V4(*ip), 443);
        move || TcpStream::connect_timeout(&to, Duration::from_secs(3)).is_ok()
    }))).collect();
    asked.into_iter().filter_map(|(ip, t)| t.join().unwrap_or(false).then_some(ip)).collect()
}

/// How many addresses `open_addresses` asks.
pub const ASKED: usize = OTHERS.len() + 1;

/// A first packet of QUIC in a version that does not exist: a server has to answer it with the
/// list of its own versions (RFC 9000, 6.1), whoever asks.
fn quic_hello() -> Vec<u8> {
    let mut b = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8];
    b.extend((sys::millis() as u64).to_be_bytes());
    b.push(8);
    b.extend((sys::millis() as u64 ^ 0x5a5a).to_be_bytes());
    b.resize(1200, 0);
    b
}

/// Does QUIC get to WARP (UDP 443)? What it uses by itself.
pub fn quic_answers() -> bool {
    let ask = || -> std::io::Result<bool> {
        let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        s.connect((QUIC, 443))?;
        s.set_read_timeout(Some(Duration::from_millis(1500)))?;
        s.send(&quic_hello())?;
        let mut b = [0u8; 1500];
        let n = s.recv(&mut b)?;
        // Long header, version 0: a list of versions.
        Ok(n > 5 && b[0] & 0x80 != 0 && b[1..5] == [0; 4])
    };
    (0..2).any(|_| ask().unwrap_or(false))
}

/// Does the tunnel carry something? "Connected" is not enough: some blockers let a connection
/// begin and freeze it after 16 KB.
fn carries() -> Result<(), String> {
    let mut trace = String::new();
    // A tunnel that has just come up may need a moment, one that carries nothing says nothing.
    let (start, mut asked) = (Instant::now(), false);
    while !asked || start.elapsed().as_secs() < 6 {
        asked = true;
        trace = sys::run("curl", &["-q", "-sS", "--noproxy", "*", "--max-time", "5", "https://www.cloudflare.com/cdn-cgi/trace"], 8).unwrap_or_else(|e| e);
        if trace.lines().any(|l| l == "warp=on" || l == "warp=plus") {
            return flows();
        }
        if STOP.load(Ordering::Relaxed) {
            break;
        }
        sys::sleep_ms(700);
    }
    let said = trace.lines().find(|l| l.starts_with("warp=")).or(trace.lines().last()).unwrap_or("");
    Err(format!("CONNECTED, BUT NOTHING GOES THROUGH  {}", sys::printable(said)))
}

/// What came back for one of the FILES.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Flow {
    Good,
    Frozen(u64),
    /// Another answer: it came through the tunnel, but it was too short to freeze.
    Refused,
    Nothing,
}

/// A frozen connection is given up after four seconds, a slow one may take twelve.
fn flows() -> Result<(), String> {
    let range = format!("0-{}", FILE_KB * 1000 - 1);
    judge(FILES.iter().map(|url| {
        let args = ["-q", "-sS", "--noproxy", "*", "--max-time", "12", "--speed-limit", "1000", "--speed-time", "4", "-r", &range, "-o", "/dev/null", "-w", "%{http_code} %{size_download}", url];
        sys::said("curl", &args, None, 15).map_or(Flow::Nothing, |(_, out, _)| read_flow(&out))
    }))
}

/// The first one that says something counts. Nothing at all from the first: the tunnel is dead.
/// Nothing after a refusal may be the fault of that one server, so the last one decides.
fn judge(answers: impl Iterator<Item = Flow>) -> Result<(), String> {
    let nothing = || Err("CONNECTED, BUT NOTHING COMES BACK".into());
    let mut last = Flow::Nothing;
    for (i, flow) in answers.enumerate() {
        match flow {
            Flow::Good => return Ok(()),
            Flow::Frozen(kb) => return Err(format!("FREEZES AFTER {kb} KB")),
            Flow::Nothing if i == 0 => return nothing(),
            Flow::Refused | Flow::Nothing => last = flow,
        }
        if STOP.load(Ordering::Relaxed) {
            break;
        }
    }
    // Refused by all: nobody could measure it, but answers did come.
    if last == Flow::Nothing { nothing() } else { Ok(()) }
}

fn read_flow(out: &str) -> Flow {
    match out.trim().split_once(' ').map(|(c, n)| (c, n.parse::<u64>().unwrap_or(0) / 1000)) {
        // 206: the part that was asked for.
        Some(("200" | "206", kb)) if kb < FROZEN_KB => Flow::Frozen(kb),
        Some(("200" | "206", _)) => Flow::Good,
        Some(("000", _)) | None => Flow::Nothing,
        _ => Flow::Refused,
    }
}

/// Is it up and does it carry something, just as it is?
pub fn stands() -> bool {
    state() == State::Connected && carries().is_ok()
}

/// Connects WARP the way it is set now and looks whether it carries. Better while it is quiet.
pub fn works(secs: u64) -> Result<(), String> {
    disconnect()?;
    connect()?;
    let start = Instant::now();
    while state() != State::Connected {
        if STOP.load(Ordering::Relaxed) {
            return Err("STOPPED".into());
        }
        if start.elapsed().as_secs() >= secs {
            let said = status_text();
            return Err(format!("DOES NOT CONNECT  {}", said.strip_prefix("Status update: ").unwrap_or(&said)));
        }
        sys::sleep_ms(250);
    }
    carries()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRESH: &str = "Merged configuration:\n(derived)\tAlways On: true\n(user set)\tMode: TunnelOnly\n(consumer overrides)\tWARP tunnel protocol: MASQUE\n(default)\tMASQUE Protocol Settings: \n  HTTP Version: MASQUE (HTTP/3 with HTTP/2 fallback)\n";

    #[test]
    fn only_what_is_changed_comes_back_and_the_way_it_was() {
        assert_eq!(read_loan(FRESH), Loan { protocol: None, http: Some("reset".into()), endpoint: Some("reset".into()) });
        let own = "(user set)\tWARP tunnel protocol: WireGuard\n(user set)\tMASQUE Protocol Settings:\n  HTTP Version: MASQUE (HTTP/3)\n(user set)\tOverride WARP endpoint: 162.159.198.27:443\n";
        let loan = read_loan(own);
        assert_eq!(loan, Loan { protocol: Some("WireGuard".into()), http: Some("h3-only".into()), endpoint: Some("162.159.198.27:443".into()) });
        assert_eq!(Loan::parse(&loan.text()), loan);
        assert_eq!(Loan::parse(&read_loan(FRESH).text()), read_loan(FRESH));
        assert_eq!(read_loan("(user set)\tMASQUE Protocol Settings:\n  HTTP Version: MASQUE (HTTP/3 with HTTP/2 fallback)\n").http.as_deref(), Some("h3-with-h2-fallback"));
        // Settings that look different one day: the way WARP comes.
        assert_eq!(read_loan("").text(), "masque-options reset\nendpoint reset\n");
        assert_eq!(Loan::parse("protocol x;id\nmasque-options $(id)\nendpoint here\n"), Loan::default());
    }

    #[test]
    fn only_what_will_be_touched_is_borrowed() {
        let other = Ipv4Addr::new(162, 159, 198, 27);
        let own = format!("{FRESH}(user set)\tOverride WARP endpoint: 162.159.198.5:443\n");
        assert_eq!(noted(None, FRESH, USUAL).text(), "masque-options reset\n");
        assert_eq!(noted(None, FRESH, other).text(), "masque-options reset\nendpoint reset\n");
        assert_eq!(noted(None, &own, USUAL).text(), "masque-options reset\nendpoint 162.159.198.5:443\n");
        // Borrowed already: what it was before stays, not what ZAP has made of it.
        let first = noted(None, &own, other);
        let zap = "(user set)\tMASQUE Protocol Settings:\n  HTTP Version: MASQUE (HTTP/2)\n(user set)\tOverride WARP endpoint: 162.159.198.27:443\n";
        assert_eq!(noted(Some(first.clone()), zap, other), first);
    }

    #[test]
    fn the_words_of_warp_are_understood() {
        assert_eq!(read_state("Status update: Connected\nNetwork: healthy\n"), State::Connected);
        assert_eq!(read_state("Status update: Connecting\nReason: Performing connectivity checks\n"), State::Connecting);
        assert_eq!(read_state("Status update: Disconnected\nReason: Manual Disconnection\n"), State::Disconnected);
        assert_eq!(read_state("Status update: Unable\nReason: Failed to perform happy eyeballs\n"), State::Disconnected);
    }

    #[test]
    fn it_knows_how_far_a_connection_got() {
        assert_eq!(read_tls("0.000000", "curl: (35) Recv failure: Connection reset by peer\n"), Err("Recv failure: Connection reset by peer".into()));
        // The handshake was finished; that WARP wants a certificate after it does not matter.
        assert_eq!(read_tls("0.031", "curl: (56) alert certificate required"), Ok(()));
        assert!(read_tls("", "").is_err());
        let text = |tcp, tls, why: &str| Answer { tcp, tls, why: why.into() }.text();
        assert_eq!((text(true, true, ""), text(true, false, "x"), text(false, false, "y")), ("ANSWERS".into(), "CUT AFTER THE FIRST PACKET  x".into(), "NO CONNECTION  y".into()));
    }

    #[test]
    fn it_reads_who_signed_a_certificate() {
        let text = "Subject:CN = www.google.com\nIssuer:C = US, O = Google Trust Services, CN = WR2\nVersion:2\nIssuer:C = US, O = Other, CN = R1\n";
        assert_eq!(read_issuer(text).as_deref(), Some("Google Trust Services"));
        assert_eq!(read_issuer("Issuer:CN=School Root\n").as_deref(), Some("School Root"));
        assert_eq!((read_issuer(""), read_issuer("Issuer:\n")), (None, None));
    }

    #[test]
    fn a_tunnel_that_freezes_is_none() {
        assert_eq!((read_flow("200 1000000"), read_flow("206 1000000")), (Flow::Good, Flow::Good));
        assert_eq!((read_flow("200 16384"), read_flow("206 16384")), (Flow::Frozen(16), Flow::Frozen(16)));
        assert_eq!(read_flow("200 400000"), Flow::Good, "slow, but it flows");
        assert_eq!((read_flow("403 4693"), read_flow("429 0")), (Flow::Refused, Flow::Refused));
        assert_eq!((read_flow("000 0"), read_flow("")), (Flow::Nothing, Flow::Nothing));
    }

    #[test]
    fn a_refusal_says_nothing_about_the_tunnel() {
        let of = |all: &[Flow]| judge(all.iter().copied());
        assert!(of(&[Flow::Refused, Flow::Good]).is_ok() && of(&[Flow::Refused, Flow::Nothing, Flow::Good]).is_ok());
        assert_eq!(of(&[Flow::Refused, Flow::Frozen(16)]), Err("FREEZES AFTER 16 KB".into()));
        // The others are not asked when the first one is silent.
        assert!(of(&[Flow::Nothing, Flow::Good]).is_err() && of(&[Flow::Refused, Flow::Nothing, Flow::Nothing]).is_err());
        assert!(of(&[Flow::Refused; 3]).is_ok());
    }

    #[test]
    fn the_question_in_quic_is_long_enough_to_be_answered() {
        let q = quic_hello();
        assert_eq!((q.len(), q[0], &q[1..5], q[5], q[14]), (1200, 0xc0, &[0x1a, 0x2a, 0x3a, 0x4a][..], 8, 8));
    }
}
