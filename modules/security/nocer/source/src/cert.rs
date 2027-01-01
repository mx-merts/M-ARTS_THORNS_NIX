//! One certificate: what it says about itself, read with openssl.

use std::fs;
use std::io::{self, ErrorKind::InvalidData, ErrorKind::InvalidInput};
use std::path::Path;
use std::process::{Command, Stdio};

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

#[derive(Clone, Default, Debug)]
pub struct Info {
    /// Whoever holds the key of a CA can read what is encrypted with it.
    pub owner: String,
    pub issuer: String,
    /// "2031-05-12 00:00:00Z"
    pub ends: String,
    pub finger: String,
    pub ca: bool,
}

/// The base64 text of every certificate in a PEM file, without line breaks: the same
/// certificate is the same text, however it was wrapped.
pub fn bodies(pem: &str) -> Vec<String> {
    let one = |part: &str| part.split_once(END).map(|(b, _)| b.split_whitespace().collect::<String>());
    pem.split(BEGIN).skip(1).filter_map(one).collect()
}

pub fn pem(body: &str) -> String {
    let lines: Vec<&str> = (0..body.len()).step_by(64).map(|i| &body[i..body.len().min(i + 64)]).collect();
    format!("{BEGIN}\n{}\n{END}\n", lines.join("\n"))
}

/// Names come from somebody else: nothing in them may steer the terminal.
pub fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect::<String>().trim().to_string()
}

fn parse(out: &str) -> Info {
    let (mut i, mut part) = (Info::default(), "");
    let (mut subject, mut issuer) = ((String::new(), String::new()), (String::new(), String::new()));
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("notAfter=") {
            i.ends = clean(v);
        } else if line.starts_with("sha256 Fingerprint=") {
            i.finger = line.rsplit('=').next().unwrap_or("").to_string();
        } else if !line.starts_with(' ') {
            part = line;
        } else if part.contains("Basic Constraints") {
            i.ca |= line.contains("CA:TRUE");
        } else if let Some((k, v)) = line.split_once(" = ") {
            let who = if part.starts_with("subject") { &mut subject } else { &mut issuer };
            match k.trim() {
                "commonName" => who.0 = clean(v),
                "organizationName" => who.1 = clean(v),
                _ => {}
            }
        }
    }
    // The organisation says more than the name of the certificate, if there is one.
    let name = |(cn, org): (String, String)| if org.is_empty() { cn } else { org };
    (i.owner, i.issuer) = (name(subject), name(issuer));
    i
}

pub fn info(file: &Path) -> Option<Info> {
    let out = Command::new("openssl")
        .args(["x509", "-noout", "-subject", "-issuer", "-enddate", "-dateopt", "iso_8601", "-nameopt", "multiline,utf8,-esc_msb"])
        .args(["-fingerprint", "-sha256", "-ext", "basicConstraints", "-in"])
        .arg(file)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let i = parse(&String::from_utf8_lossy(&out.stdout));
    (!i.finger.is_empty()).then_some(i)
}

/// Writes the ONE certificate of a file (PEM or DER) as clean PEM. A link, or a file with
/// several certificates, is refused: the list would show one and trust all of them.
/// What openssl writes is the certificate only, no key and no other text.
pub fn normalize(src: &Path, dest: &Path) -> io::Result<()> {
    let bad = |k, what: &str| Err(io::Error::new(k, what.to_string()));
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return bad(InvalidInput, "a link, give the file itself");
    }
    if !meta.is_file() || meta.len() > 1 << 20 {
        return bad(InvalidInput, "not a certificate file");
    }
    let n = String::from_utf8_lossy(&fs::read(src)?).matches(BEGIN).count();
    if n > 1 {
        return bad(InvalidData, &format!("holds {n} certificates, add them one by one"));
    }
    let ok = Command::new("openssl")
        .args(["x509", "-inform", if n == 1 { "PEM" } else { "DER" }, "-outform", "PEM", "-in"])
        .arg(src)
        .arg("-out")
        .arg(dest)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success();
    if !ok {
        let _ = fs::remove_file(dest);
        return bad(InvalidData, "not a valid certificate");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_certificate_is_the_same_text() {
        let a = format!("junk\n{BEGIN}\nAAAA\nBBBB\n{END}\nkey\n{BEGIN}\r\nCC\r\n{END}\n");
        assert_eq!(bodies(&a), ["AAAABBBB", "CC"]);
        let long = "x".repeat(130);
        assert_eq!(bodies(&pem(&long)), [long]);
        assert!(bodies("nothing").is_empty());
    }

    #[test]
    fn reads_what_openssl_says() {
        let i = parse("subject=\n    countryName               = TR\n    organizationName          = MEB\n    commonName                = Root\nissuer=\n    commonName                = Other\x1b[2J\nnotAfter=2031-05-12 00:00:00Z\nsha256 Fingerprint=AB:CD\nX509v3 Basic Constraints: critical\n    CA:TRUE\n");
        assert_eq!((i.owner.as_str(), i.issuer.as_str(), i.ends.as_str(), i.finger.as_str(), i.ca), ("MEB", "Other?[2J", "2031-05-12 00:00:00Z", "AB:CD", true));
    }
}
