//! Links exchanged with AlterNet, the sister peer-to-peer site browser.
//!
//! The two applications share nothing but operating-system URL schemes:
//!
//! - `alter://<host>[/path]`: an AlterNet site. Validated here so that only
//!   well-formed, self-certifying addresses are shown as links or opened.
//! - `alterchat://share?text=<percent-encoded UTF-8>`: text another
//!   application asks the user to share in a conversation.
//! - `alterchat://connect?...`: an invite, see [`crate::connect_uri`].
//!
//! Everything parsed here is untrusted input. Nothing in this module touches
//! the network. The contract is documented in `docs/ALTERNET.md`.

use crate::connect_uri::{format_connect_uri, parse_connect_uri, percent_decode, percent_encode};
use ed25519_dalek::VerifyingKey;

/// Scheme prefix of AlterNet site links.
pub const ALTER_PREFIX: &str = "alter://";

/// Hard cap on the length of an `alter://` link, in bytes.
pub const MAX_ALTERNET_LINK_BYTES: usize = 2048;

/// Maximum length of shared text, in Unicode scalar values.
pub const MAX_SHARE_TEXT_CHARS: usize = 2000;

/// Hard cap on a share URI: every character may take four percent-encoded bytes.
pub const MAX_SHARE_URI_BYTES: usize = MAX_SHARE_TEXT_CHARS * 4 * 3 + 256;

/// Characters the message view drops from the end of a link. Keep in sync with
/// `trimPunctuation` in `alterchat-ui/src/components/MessageText.tsx`.
const TRAILING_PUNCTUATION: &[char] = &[
    '.', ',', ';', ':', '!', '?', ')', ']', '}', '\'', '…', '»', '”', '’',
];

const HOST_CHARS: usize = 56;
const HOST_BYTES: usize = 35;
const ADDRESS_VERSION: u8 = 1;
const CHECKSUM_CONTEXT: &str = "alternet address checksum v1";

/// A validated `alter://` link.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AlterNetLink {
    /// Normalised link: the only form that may be handed to the OS.
    pub uri: String,
    /// 56-character self-certifying host.
    pub host: String,
    /// Decoded path for display, empty or starting with `/`.
    pub path: String,
}

/// A validated link received from the operating system.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum IncomingLink {
    /// Normalised `alterchat://connect?...` invite.
    Connect { uri: String },
    /// Text to place in a composer the user picks.
    Share { text: String },
}

/// Parse and validate `alter://<host>[/path]`.
///
/// Petname hosts are rejected: they only have a meaning on the device that
/// assigned them. So are queries, fragments, `.`/`..` segments, encoded
/// slashes, and control or invisible characters.
pub fn parse_alternet_link(input: &str) -> Result<AlterNetLink, String> {
    if input.len() > MAX_ALTERNET_LINK_BYTES {
        return Err(format!(
            "Link exceeds maximum length of {MAX_ALTERNET_LINK_BYTES} bytes"
        ));
    }
    let rest = input
        .strip_prefix(ALTER_PREFIX)
        .ok_or_else(|| "Link must start with alter://".to_string())?;
    let (host, raw_path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    validate_host(host)?;
    let path = decode_path(raw_path)?;

    let mut uri = format!("{ALTER_PREFIX}{host}");
    if !path.is_empty() {
        let encoded: Vec<String> = path.split('/').map(percent_encode).collect();
        uri.push_str(&encoded.join("/"));
    }
    if uri.len() > MAX_ALTERNET_LINK_BYTES {
        return Err(format!(
            "Link exceeds maximum length of {MAX_ALTERNET_LINK_BYTES} bytes"
        ));
    }
    Ok(AlterNetLink {
        uri,
        host: host.to_string(),
        path,
    })
}

/// Build `alterchat://share?text=...`, applying the same limits as the parser.
pub fn format_share_uri(text: &str) -> Result<String, String> {
    validate_share_text(text)?;
    Ok(format!("alterchat://share?text={}", percent_encode(text)))
}

/// Parse and validate `alterchat://share?text=...` and return the text.
///
/// A raw `+` is read as a space, so form-style encoders work too; a literal
/// plus sign is `%2B`. Unknown parameters are ignored. Punctuation at the end of
/// a line that is an AlterNet link is percent-encoded, see [`seal_link_end`].
pub fn parse_share_uri(input: &str) -> Result<String, String> {
    if input.len() > MAX_SHARE_URI_BYTES {
        return Err(format!(
            "Share URI exceeds maximum length of {MAX_SHARE_URI_BYTES} bytes"
        ));
    }
    let query = strip_action(input, "share")
        .ok_or_else(|| "URI must start with alterchat://share?".to_string())?;
    let mut text = None;
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix("text=") {
            if text.is_some() {
                return Err("Share URI has more than one 'text' parameter".to_string());
            }
            text = Some(percent_decode(value)?);
        }
    }
    let text = text.ok_or_else(|| "Share URI is missing 'text'".to_string())?;
    validate_share_text(&text)?;
    let lines: Vec<String> = text.split('\n').map(seal_link_end).collect();
    Ok(lines.join("\n"))
}

/// Message rendering treats punctuation after a link as part of the sentence.
/// On a line that holds nothing but a link it belongs to the path, so encode it
/// before the text is joined with other text.
fn seal_link_end(line: &str) -> String {
    use std::fmt::Write;
    if parse_alternet_link(line).is_err() {
        return line.to_string();
    }
    let kept = line.trim_end_matches(TRAILING_PUNCTUATION);
    let mut out = kept.to_string();
    for byte in line[kept.len()..].bytes() {
        // Not `percent_encode`: that leaves a full stop as it is.
        let _ = write!(out, "%{byte:02X}");
    }
    out
}

/// Validate a URL delivered by the operating system. Only `connect` and
/// `share` are accepted; everything else is an error and must be dropped.
pub fn parse_incoming_link(input: &str) -> Result<IncomingLink, String> {
    if let Some(query) = strip_action(input, "connect") {
        let parsed = parse_connect_uri(&format!("alterchat://connect?{query}"))?;
        return Ok(IncomingLink::Connect {
            uri: format_connect_uri(
                &parsed.peer_id,
                parsed.offline_pubkey.as_deref(),
                &parsed.addrs,
            ),
        });
    }
    parse_share_uri(input).map(|text| IncomingLink::Share { text })
}

/// Query part of `alterchat://<action>?...`. Some launchers insert a `/`
/// before the query, so `alterchat://<action>/?...` is accepted as well.
fn strip_action<'a>(input: &'a str, action: &str) -> Option<&'a str> {
    let rest = input.strip_prefix("alterchat://")?.strip_prefix(action)?;
    rest.strip_prefix('/').unwrap_or(rest).strip_prefix('?')
}

fn validate_share_text(text: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err("Shared text is empty".to_string());
    }
    if text.chars().count() > MAX_SHARE_TEXT_CHARS {
        return Err(format!(
            "Shared text is longer than {MAX_SHARE_TEXT_CHARS} characters"
        ));
    }
    if text.chars().any(|c| c.is_control() && c != '\n') {
        return Err("Shared text contains control characters".to_string());
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<(), String> {
    let raw = decode_host(host).ok_or_else(|| {
        format!("AlterNet address must be {HOST_CHARS} lowercase base32 characters")
    })?;
    if raw[0] != ADDRESS_VERSION {
        return Err("Unsupported AlterNet address version".to_string());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw[1..33]);
    if raw[33..] != address_checksum(&key) {
        return Err("AlterNet address checksum does not match".to_string());
    }
    VerifyingKey::from_bytes(&key)
        .map(|_| ())
        .map_err(|_| "AlterNet address is not a valid public key".to_string())
}

fn address_checksum(key: &[u8; 32]) -> [u8; 2] {
    let hash = blake3::Hasher::new_derive_key(CHECKSUM_CONTEXT)
        .update(&[ADDRESS_VERSION])
        .update(key)
        .finalize();
    [hash.as_bytes()[0], hash.as_bytes()[1]]
}

/// RFC 4648 base32, lowercase and unpadded. 56 characters are exactly 35 bytes,
/// so there are no trailing bits to check.
fn decode_host(host: &str) -> Option<[u8; HOST_BYTES]> {
    if host.len() != HOST_CHARS {
        return None;
    }
    let mut out = [0u8; HOST_BYTES];
    for (chunk, block) in host.as_bytes().chunks(8).zip(out.chunks_mut(5)) {
        let mut acc = 0u64;
        for &c in chunk {
            let value = match c {
                b'a'..=b'z' => c - b'a',
                b'2'..=b'7' => c - b'2' + 26,
                _ => return None,
            };
            acc = (acc << 5) | u64::from(value);
        }
        block.copy_from_slice(&acc.to_be_bytes()[3..]);
    }
    Some(out)
}

fn decode_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw == "/" {
        return Ok(String::new());
    }
    if raw.contains(['?', '#']) {
        return Err("AlterNet links have no query or fragment".to_string());
    }
    let mut segments = Vec::new();
    for segment in raw.split('/') {
        // A raw `+` is an ordinary character in a path.
        let decoded = percent_decode(&segment.replace('+', "%2B"))?;
        if decoded == "." || decoded == ".." {
            return Err("Relative path segments are not allowed".to_string());
        }
        if decoded
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control() || is_invisible(c))
        {
            return Err("Path contains characters that are not allowed".to_string());
        }
        segments.push(decoded);
    }
    Ok(segments.join("/"))
}

/// Characters that hide or reorder text, so a displayed path could differ
/// from the real one.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
        | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
        | '\u{E0000}'..='\u{E007F}')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Address of the RFC 8032 test-1 public key.
    const HOST: &str = "ahlvvgabqkyqvn6vjp7nhslea45a5yls6pnkmizfv4bbu2hxa5irvzej";

    fn encode_host(raw: &[u8; HOST_BYTES]) -> String {
        const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
        raw.chunks(5)
            .flat_map(|block| {
                let acc = block.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
                (0..8)
                    .rev()
                    .map(move |i| ALPHABET[((acc >> (i * 5)) & 31) as usize] as char)
            })
            .collect()
    }

    fn address(version: u8, key: &[u8; 32]) -> String {
        let mut raw = [0u8; HOST_BYTES];
        raw[0] = version;
        raw[1..33].copy_from_slice(key);
        raw[33..].copy_from_slice(&address_checksum(key));
        encode_host(&raw)
    }

    fn rfc8032_key() -> [u8; 32] {
        [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ]
    }

    #[test]
    fn known_address_is_stable() {
        assert_eq!(address(ADDRESS_VERSION, &rfc8032_key()), HOST);
    }

    #[test]
    fn accepts_host_with_and_without_path() {
        let bare = parse_alternet_link(&format!("alter://{HOST}")).unwrap();
        assert_eq!(bare.uri, format!("alter://{HOST}"));
        assert_eq!(bare.host, HOST);
        assert_eq!(bare.path, "");
        assert_eq!(
            parse_alternet_link(&format!("alter://{HOST}/")).unwrap(),
            bare
        );

        let deep = parse_alternet_link(&format!("alter://{HOST}/blog/a+b.html")).unwrap();
        assert_eq!(deep.path, "/blog/a+b.html");
        assert_eq!(deep.uri, format!("alter://{HOST}/blog/a%2Bb.html"));
    }

    #[test]
    fn normalisation_is_idempotent_and_shell_safe() {
        let raw = format!("alter://{HOST}/günlük/%7e\"&$(x)'%25PATH%25;`y`|z");
        let link = parse_alternet_link(&raw).unwrap();
        assert_eq!(link.path, "/günlük/~\"&$(x)'%PATH%;`y`|z");
        assert!(
            link.uri
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":/%-_.~".contains(&b))
        );
        assert_eq!(parse_alternet_link(&link.uri).unwrap(), link);
    }

    #[test]
    fn rejects_bad_hosts() {
        let mut wrong_checksum = HOST.to_string();
        wrong_checksum.replace_range(55.., if HOST.ends_with('a') { "b" } else { "a" });
        let mut wrong_key = HOST.to_string();
        wrong_key.replace_range(20..21, if &HOST[20..21] == "a" { "b" } else { "a" });
        // y = 2 is not the y-coordinate of any curve point.
        let mut off_curve = [0u8; 32];
        off_curve[0] = 2;
        for host in [
            "",
            "alice",
            &HOST[..55],
            &format!("{HOST}a"),
            &HOST.to_uppercase(),
            &HOST.replace(&HOST[10..11], "1"),
            &format!("{HOST}:80"),
            &format!("user@{HOST}"),
            &"ş".repeat(28),
            &wrong_checksum,
            &wrong_key,
            &address(2, &rfc8032_key()),
            &address(ADDRESS_VERSION, &off_curve),
        ] {
            assert!(
                parse_alternet_link(&format!("alter://{host}/x")).is_err(),
                "{host}"
            );
        }
        for link in [
            HOST.to_string(),
            format!("https://{HOST}"),
            format!("ALTER://{HOST}"),
            format!(" alter://{HOST}"),
        ] {
            assert!(parse_alternet_link(&link).is_err(), "{link}");
        }
    }

    #[test]
    fn rejects_bad_paths() {
        for path in [
            "/a?b",
            "/a#b",
            "/../x",
            "/a/./b",
            "/%2e%2e/x",
            "/a%2Fb",
            "/a\\b",
            "/a%5Cb",
            "/a%00",
            "/a%0Ab",
            "/a\tb",
            "/a%",
            "/a%zz",
            "/a%ff",
            "/a%E2%80%AEb",
            "/a\u{200b}b",
        ] {
            assert!(
                parse_alternet_link(&format!("alter://{HOST}{path}")).is_err(),
                "{path}"
            );
        }
        let long = format!("alter://{HOST}/{}", "a".repeat(MAX_ALTERNET_LINK_BYTES));
        assert!(parse_alternet_link(&long).is_err());
        // Fits before normalisation, not after it.
        let grows = format!("alter://{HOST}/{}", "ş".repeat(900));
        assert!(parse_alternet_link(&grows).is_err());
    }

    #[test]
    fn share_uri_roundtrip() {
        let text = format!("Şuna bak & söyle: 50% + 1\nalter://{HOST}/blog 🦀");
        let uri = format_share_uri(&text).unwrap();
        assert_eq!(parse_share_uri(&uri).unwrap(), text);
        assert_eq!(
            parse_share_uri("alterchat://share?text=a+b").unwrap(),
            "a b"
        );
        assert_eq!(
            parse_share_uri("alterchat://share/?x=1&text=ok").unwrap(),
            "ok"
        );
    }

    #[test]
    fn share_uri_limits() {
        let max = "🦀".repeat(MAX_SHARE_TEXT_CHARS);
        assert_eq!(
            parse_share_uri(&format_share_uri(&max).unwrap()).unwrap(),
            max
        );
        assert!(format_share_uri(&format!("{max}a")).is_err());
        let over = "a".repeat(MAX_SHARE_TEXT_CHARS + 1);
        for uri in [
            format!("alterchat://share?text={over}"),
            format!(
                "alterchat://share?x={}&text=a",
                "x".repeat(MAX_SHARE_URI_BYTES)
            ),
            "alterchat://share".to_string(),
            "alterchat://share?".to_string(),
            "alterchat://share?text=".to_string(),
            "alterchat://share?text=%20%0A".to_string(),
            "alterchat://share?text=a&text=b".to_string(),
            "alterchat://share?text=a%00b".to_string(),
            "alterchat://share?text=a%1B%5B31m".to_string(),
            "alterchat://share?text=a%0Db".to_string(),
            "alterchat://share?text=%C2%85".to_string(),
            "alterchat://share?text=%FF".to_string(),
            "alterchat://share?text=%4".to_string(),
            "alterchat://shared?text=a".to_string(),
            "alterchat://share//?text=a".to_string(),
        ] {
            assert!(parse_share_uri(&uri).is_err(), "{uri:.80}");
        }
    }

    #[test]
    fn shared_links_keep_punctuation_at_the_end() {
        for (path, sealed) in [
            ("/wow!", "/wow%21"),
            ("/x'", "/x%27"),
            ("/v1.", "/v1%2E"),
            ("/a...", "/a%2E%2E%2E"),
            ("/foo_(bar)", "/foo_(bar%29"),
            ("/so…", "/so%E2%80%A6"),
            ("/a.b/", "/a.b/"),
            ("", ""),
        ] {
            let link = format!("alter://{HOST}{path}");
            let uri = format_share_uri(&format!("Hello!\n{link}")).unwrap();
            let text = parse_share_uri(&uri).unwrap();
            assert_eq!(text, format!("Hello!\nalter://{HOST}{sealed}"));
            // Still the same page.
            let shared = text.lines().last().unwrap();
            assert_eq!(
                parse_alternet_link(shared).unwrap(),
                parse_alternet_link(&link).unwrap()
            );
        }
        // Inside a sentence, or without a valid address, nothing changes.
        for text in [
            format!("See alter://{HOST}/wow!"),
            "alter://alice/wow!".to_string(),
        ] {
            let uri = format_share_uri(&text).unwrap();
            assert_eq!(parse_share_uri(&uri).unwrap(), text);
        }
    }

    #[test]
    fn incoming_links_accept_only_known_actions() {
        let peer = libp2p::PeerId::from(libp2p::identity::Keypair::generate_ed25519().public());
        let connect = format!("alterchat://connect?peer={peer}");
        for input in [
            connect.clone(),
            format!("alterchat://connect/?peer={peer}&z=1"),
        ] {
            assert_eq!(
                parse_incoming_link(&input).unwrap(),
                IncomingLink::Connect {
                    uri: connect.clone()
                }
            );
        }
        let share = parse_incoming_link("alterchat://share?text=hi").unwrap();
        assert_eq!(
            serde_json::to_string(&share).unwrap(),
            r#"{"kind":"share","text":"hi"}"#
        );
        for bad in [
            "",
            "alterchat://",
            "alterchat://connect",
            "alterchat://connect?peer=x",
            "alterchat://wipe?text=a",
            "alterchat:share?text=a",
            "https://share?text=a",
            "file:///etc/passwd",
        ] {
            assert!(parse_incoming_link(bad).is_err(), "{bad}");
        }
    }
}
