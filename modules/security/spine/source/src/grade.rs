//! How serious is it? Every event has one grade; a virus is graded by what it
//! does, read from the signature name ("Win.Trojan.Agent-123", "PUA.Win.Adware").
//! Names are only a hint, so anything not recognised is "high", never "low".

/// From harmless to worst.
pub const GRADES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

/// Canonical grade name. The names used until 0.2 (notice, warn, crit) still
/// appear in old log lines and in other tools (thorns-aide).
pub fn normal(s: &str) -> Option<&'static str> {
    Some(match s.to_ascii_lowercase().as_str() {
        "info" => "info",
        "low" | "notice" => "low",
        "medium" | "warn" => "medium",
        "high" => "high",
        "critical" | "crit" => "critical",
        _ => return None,
    })
}

pub fn rank(s: &str) -> usize {
    normal(s).and_then(|n| GRADES.iter().position(|g| *g == n)).unwrap_or(0)
}

/// One step worse: two independent witnesses agree.
pub fn raise(s: &str) -> &'static str {
    GRADES[(rank(s) + 1).min(GRADES.len() - 1)]
}

/// One step milder, but never below "low": somebody did call it malware.
pub fn lower(s: &str) -> &'static str {
    GRADES[rank(s).saturating_sub(1).max(1)]
}

/// Lists made for e-mail: words and addresses of fraudsters.
pub const PHISHING: &str = "phishing or scam";

/// (grade, plain-words kind) for a signature name.
pub fn of_signature(name: &str) -> (&'static str, &'static str) {
    let n = name.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| n.contains(w));
    if has(&["eicar", "test-signature", "test.file"]) {
        return ("low", "harmless test file");
    }
    // These lists do not know a virus, only names that malware likes to use.
    if has(&["foxhole"]) {
        return ("medium", "suspicious file name in an archive");
    }
    if has(&["ransom", "filecoder", "cryptolocker"]) {
        return ("high", "ransomware");
    }
    // "PUA" = possibly unwanted application: ClamAV itself does not call it malware.
    let unwanted = n.starts_with("pua.") || n.contains(".pua.");
    if has(&["coinminer", "cryptominer", "xmrig", "bitcoinminer", ".miner"]) {
        return ("medium", "crypto miner");
    }
    if unwanted || has(&["adware", "toolbar"]) {
        return ("low", "unwanted program");
    }
    if has(&["stealer", "infostealer", ".psw", ".spy", "spyware", "keylog", "banker", "redline", "lumma"]) {
        return ("high", "password or data stealer");
    }
    if has(&["rootkit", "bootkit"]) {
        return ("high", "rootkit");
    }
    if has(&["backdoor", "remoteadmin", ".rat.", ".rat-", "njrat", "asyncrat", "remcos"]) {
        return ("high", "remote control");
    }
    if has(&["webshell"]) {
        return ("high", "web shell (remote control)");
    }
    if has(&["hktl", "hacktool"]) {
        return ("high", "hacking tool");
    }
    if n.starts_with("mal_") || has(&["_mal_", "trojan", "downloader", "dropper", "loader", "worm", "virus", "malware", "exploit", "botnet", "mirai"]) {
        return ("high", "trojan or similar malware");
    }
    if has(&["phish", "scam", "fraud", "spam", "junk"]) {
        return ("medium", PHISHING);
    }
    if n.starts_with("heuristics.") {
        return ("low", "suspicious structure");
    }
    ("high", "type not recognised")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_names_still_work() {
        assert_eq!(normal("crit"), Some("critical"));
        assert_eq!(normal("WARN"), Some("medium"));
        assert_eq!(normal("notice"), Some("low"));
        assert_eq!(normal("nope"), None);
        assert!(rank("crit") > rank("high") && rank("high") > rank("warn"));
        assert_eq!(raise("medium"), "high");
        assert_eq!(raise("critical"), "critical");
        assert_eq!((lower("high"), lower("low"), lower("critical")), ("medium", "low", "high"));
    }

    #[test]
    fn grades_signatures_by_type() {
        for (name, grade) in [
            ("Eicar-Test-Signature", "low"),
            ("Win.Test.EICAR_HDB-1", "low"),
            ("Win.Ransomware.WannaCry-9", "high"),
            ("PUA.Win.Adware.Toolbar-3", "low"),
            ("PUA.Win.Trojan.Generic-1", "low"),
            ("Unix.Coinminer.Generic-7", "medium"),
            ("Win.Infostealer.Lumma-1", "high"),
            ("Unix.Trojan.Mirai-5607483-0", "high"),
            ("Heuristics.Phishing.Email.SpoofedDomain", "medium"),
            ("Sanesecurity.Phishing.Fake.123.UNOFFICIAL", "medium"),
            ("Heuristics.Encrypted.Zip", "low"),
            ("Sanesecurity.Foxhole.Zip_SFN1.UNOFFICIAL", "medium"),
            ("SIGNATURE_BASE_HKTL_Mimikatz", "high"),
            ("DITEKSHEN_MALWARE_Win_Asyncrat", "high"),
            ("Porcupine.Something.4711.UNOFFICIAL", "high"), // unknown = high
        ] {
            assert_eq!(of_signature(name).0, grade, "{name}");
        }
    }
}
