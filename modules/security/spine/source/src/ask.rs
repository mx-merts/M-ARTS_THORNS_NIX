//! `SPINE ASK <number or file>`: what do the other scanners say? VirusTotal has
//! the results of about 70 of them.
//!
//! Only the SHA-256 of the file is sent, never the file, its name or its place,
//! and only when somebody types this command. Without an API key it prints the
//! address of the result page; with one (README) the answer appears here.

use crate::util::{local_time, printable};
use serde_json::Value;
use std::fs;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

const KEY: &str = "/var/lib/secrets/virustotal.key";
const API: &str = "https://www.virustotal.com/api/v3/files/";
const PAGE: &str = "https://www.virustotal.com/gui/file/";
const NOBODY: u32 = 65_534;

pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Letters and digits only: the key becomes a line of the request.
fn key() -> Option<String> {
    let k = fs::read_to_string(KEY).ok()?.trim().to_string();
    (k.len() >= 32 && k.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(k)
}

/// (HTTP status, body). curl gets the key through a pipe, because a command line
/// can be read by every program, and it runs without any rights.
fn request(url: &str, protocol: &str, key: &str) -> io::Result<(u32, String)> {
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "--max-time", "30", "--max-filesize", "10000000", "--proto", protocol, "-H", "@-", "-w", "\n%{http_code}", url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir("/");
    // SAFETY: geteuid never fails.
    if unsafe { libc::geteuid() } == 0 {
        cmd.uid(NOBODY).gid(NOBODY);
    }
    let mut child = cmd.spawn()?;
    if let Some(mut pipe) = child.stdin.take() {
        pipe.write_all(format!("x-apikey: {key}\naccept: application/json\n").as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_string()));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", &text));
    Ok((code.trim().parse().unwrap_or(0), body.to_string()))
}

/// The answer in plain words.
fn explain(code: u32, body: &str) -> Result<Vec<String>, String> {
    match code {
        200 => {}
        404 => {
            return Ok(vec![
                "VirusTotal has never seen this file.".into(),
                "That proves nothing: it can be a file only you have, or something brand new.".into(),
            ])
        }
        401 | 403 => return Err(format!("VirusTotal does not accept the key in {KEY}")),
        429 => return Err("the free limit is used up (4 questions a minute, 500 a day): try later".into()),
        n => return Err(format!("VirusTotal answered with error {n}")),
    }
    let v: Value = serde_json::from_str(body).map_err(|e| format!("strange answer: {e}"))?;
    let a = &v["data"]["attributes"];
    let n = |k: &str| a["last_analysis_stats"][k].as_u64().unwrap_or(0);
    let (bad, odd) = (n("malicious"), n("suspicious"));
    let all = bad + odd + n("undetected") + n("harmless");
    if all == 0 {
        return Ok(vec!["VirusTotal knows this file, but no scanner has a result for it.".into()]);
    }
    let mut out = vec![format!("{bad} of {all} scanners call it malware{}", if odd > 0 { format!(", {odd} find it suspicious") } else { String::new() })];
    if let Some(s) = a["popular_threat_classification"]["suggested_threat_label"].as_str() {
        out.push(format!("type       {}", printable(s)));
    }
    if let Some(s) = a["meaningful_name"].as_str() {
        out.push(format!("known as   {}", printable(s)));
    }
    if let Some(t) = a["last_analysis_date"].as_u64() {
        out.push(format!("examined   {}", local_time(t)));
    }
    out.push(
        match bad {
            0 => "Nobody calls it malware. A good sign, not a proof: a new virus is unknown at first.",
            1..=3 => "Only a few say so. That is often a false alarm, but be careful.",
            _ => "Many agree: treat it as malware.",
        }
        .into(),
    );
    Ok(out)
}

/// As it has to be typed: a name with a blank needs quotes.
pub fn typed(s: &str) -> String {
    match s.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-+#=:,@%".contains(&b)) && !s.starts_with('#') {
        true => s.to_string(),
        false => format!("'{}'", s.replace('\'', "'\\''")),
    }
}

/// Prints what is known about this content. `again`: the command to repeat.
pub fn ask(sha256: &str, again: &str) -> i32 {
    let sum = sha256.to_ascii_lowercase();
    println!("  SHA-256    {sum}");
    println!("  page       {PAGE}{sum}");
    let Some(key) = key() else {
        println!("\n  Open the page in the browser to see what about 70 scanners say.");
        // SAFETY: geteuid never fails.
        if unsafe { libc::geteuid() } == 0 {
            println!("  To see it here, put a free API key into {KEY} (README).");
        } else {
            println!("  With an API key (README) it can appear here: sudo SPINE ASK {}", typed(again));
        }
        return 0;
    };
    let answer = request(&format!("{API}{sum}"), "=https", &key).map_err(|e| e.to_string());
    println!();
    match answer.and_then(|(code, body)| explain(code, &body)) {
        Ok(lines) => {
            lines.iter().for_each(|l| println!("  {l}"));
            0
        }
        Err(e) => {
            eprintln!("spine: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    fn body(bad: u32, odd: u32, fine: u32) -> String {
        serde_json::json!({"data": {"attributes": {
            "last_analysis_stats": {"malicious": bad, "suspicious": odd, "undetected": fine, "harmless": 0,
                "timeout": 3, "type-unsupported": 9},
            "last_analysis_date": 1_797_955_722, "meaningful_name": "a\u{1b}[2J.exe",
            "popular_threat_classification": {"suggested_threat_label": "trojan.mirai/x"}}}})
        .to_string()
    }

    #[test]
    fn explains_the_answer() {
        let e = explain(200, &body(34, 2, 36)).unwrap();
        assert_eq!(e[0], "34 of 72 scanners call it malware, 2 find it suspicious");
        assert!(e.contains(&"type       trojan.mirai/x".to_string()) && e.contains(&"known as   a?[2J.exe".to_string()));
        assert!(e.last().unwrap().starts_with("Many agree"));
        assert!(explain(200, &body(1, 0, 70)).unwrap().last().unwrap().starts_with("Only a few"));
        assert!(explain(200, &body(0, 0, 70)).unwrap().last().unwrap().starts_with("Nobody"));
        assert_eq!(explain(200, "{}").unwrap().len(), 1);
        assert!(explain(404, "").unwrap()[0].contains("never seen"));
        for code in [0, 401, 403, 429, 500] {
            assert!(explain(code, "").is_err(), "{code}");
        }
        assert!(explain(200, "<html>").is_err());
    }

    #[test]
    fn sends_the_key_in_the_header_and_nothing_else() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/files/abc", l.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope").unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        assert_eq!(request(&url, "=http", "KEY123").unwrap(), (404, "nope".into()));
        let asked = server.join().unwrap();
        assert!(asked.starts_with("GET /files/abc HTTP/1.1\r\n") && asked.contains("x-apikey: KEY123\r\n"), "{asked}");
        assert!(request(&url, "=https", "KEY123").is_err(), "only the allowed protocol");
    }

    #[test]
    fn quotes_what_the_shell_would_split() {
        assert_eq!(typed("Documents/a-b.pdf"), "Documents/a-b.pdf");
        assert_eq!(typed("Insurance policy.pdf"), "'Insurance policy.pdf'");
        assert_eq!(typed("it's $x"), "'it'\\''s $x'");
        assert_eq!(typed("#12"), "'#12'"); // a comment for the shell
    }

    #[test]
    fn knows_a_sha256() {
        assert!(is_sha256(&"aB".repeat(32)));
        assert!(!is_sha256("abc") && !is_sha256(&"g".repeat(64)));
    }
}
