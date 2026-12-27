//! What the user typed ("https://www.example.org/page?x=1") and the site that is meant.

/// `name`: the site in the book, with everything below it (cdn.example.org too).
/// `host`: what is opened to try it.
#[derive(Clone, Debug, PartialEq)]
pub struct Site {
    pub name: String,
    pub host: String,
}

/// The name goes into the arguments of nfqws2 and into a shell script (blockcheck2), so only
/// what a name of a site can consist of gets through.
pub fn is_host(h: &str) -> bool {
    let label = |l: &str| !l.is_empty() && l.len() < 64 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let last = h.rsplit('.').next().unwrap_or("");
    // The last part of an address (1.2.3.4) is a number, the last part of a name never.
    h.len() < 254 && h.contains('.') && h.split('.').all(label) && !last.bytes().all(|b| b.is_ascii_digit())
}

pub fn parse(link: &str) -> Result<Site, String> {
    let rest = link.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, r)| r);
    let rest = rest.split(['/', '?', '#']).next().unwrap_or("");
    let rest = rest.rsplit('@').next().unwrap_or("");
    let host = rest.split(':').next().unwrap_or("").trim_end_matches('.').to_lowercase();
    if !host.is_ascii() {
        return Err("WRITE THE NAME THE WAY THE BROWSER SENDS IT (xn--...)".into());
    }
    if !is_host(&host) {
        return Err("NOT A SITE, LIKE THIS: ZAP FIND https://example.org".into());
    }
    let name = host.strip_prefix("www.").filter(|n| is_host(n)).unwrap_or(&host).to_string();
    Ok(Site { name, host })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_becomes_a_site() {
        let is = |link: &str, name: &str, host: &str| assert_eq!(parse(link), Ok(Site { name: name.into(), host: host.into() }), "{link}");
        is("https://www.Example.org/page?x=1#y", "example.org", "www.example.org");
        is("example.org", "example.org", "example.org");
        is(" http://me:secret@cdn.example.org:8443/ ", "cdn.example.org", "cdn.example.org");
        is("example.org.", "example.org", "example.org");
        is("www.com", "www.com", "www.com");
        is("https://xn--bcher-kva.example/", "xn--bcher-kva.example", "xn--bcher-kva.example");
    }

    #[test]
    fn nothing_else_gets_through() {
        for bad in ["", "https://", "localhost", "1.2.3.4", "https://[2001:db8::1]/", "a b.org", "a;id.org", "$(id).org", "-x.org", "a..org", "a,b.org", "b\u{fc}cher.example", "a\n.org", "--lua-init=x.y"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
