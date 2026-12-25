//! Shareable `alterchat://connect?...` invite URIs with peer identity pinning
//! and fail-closed privacy filtering.
//!
//! Format:
//! `alterchat://connect?peer=<PEER_ID>[&pk=<X25519_HEX>][&addr=<URL_ENCODED_MULTIADDR>...]`
//!
//! Privacy rule:
//! Shareable invite links carry only privacy-preserving rendezvous addresses
//! (such as the profile's `.onion` hidden service or a circuit relay address),
//! never raw LAN or home IP addresses.

use crate::network::ProxyMode;
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};

/// Hard cap on invite URI length to prevent memory abuse from untrusted pastes.
pub const MAX_CONNECT_URI_BYTES: usize = 2048;

/// Maximum number of dialable addresses accepted from a single invite URI.
pub const MAX_CONNECT_ADDRS: usize = 4;

/// Parsed and validated representation of an `alterchat://connect?...` URI.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConnectUri {
    pub peer_id: String,
    pub offline_pubkey: Option<String>,
    /// Validated multiaddrs bound to `peer_id` (ending with `/p2p/<peer_id>`).
    pub addrs: Vec<String>,
}

/// Build an `alterchat://connect?...` URI from identity fields and optional
/// multiaddrs. Duplicate addresses are dropped and at most [`MAX_CONNECT_ADDRS`]
/// entries are included.
#[must_use]
pub fn format_connect_uri(peer_id: &str, offline_pubkey: Option<&str>, addrs: &[String]) -> String {
    let mut uri = format!("alterchat://connect?peer={}", percent_encode(peer_id));
    if let Some(pk) = offline_pubkey.map(str::trim).filter(|s| !s.is_empty()) {
        uri.push_str("&pk=");
        uri.push_str(&percent_encode(pk));
    }
    let mut seen: Vec<&str> = Vec::new();
    for raw in addrs {
        let trimmed = raw.trim();
        if trimmed.is_empty() || seen.contains(&trimmed) {
            continue;
        }
        seen.push(trimmed);
        uri.push_str("&addr=");
        uri.push_str(&percent_encode(trimmed));
        if seen.len() >= MAX_CONNECT_ADDRS {
            break;
        }
    }
    uri
}

/// Parse and cryptographically validate an `alterchat://connect?...` URI.
///
/// Every address included in the URI is verified to contain only supported
/// transport protocols and is pinned to the URI's `peer` identity (`/p2p/<peer>`);
/// an address carrying a different `/p2p/<other>` target is rejected.
pub fn parse_connect_uri(input: &str) -> Result<ConnectUri, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Connect URI is empty".to_string());
    }
    if trimmed.len() > MAX_CONNECT_URI_BYTES {
        return Err(format!(
            "Connect URI exceeds maximum length of {MAX_CONNECT_URI_BYTES} bytes"
        ));
    }

    let query = trimmed
        .strip_prefix("alterchat://connect?")
        .ok_or_else(|| "URI must start with alterchat://connect?".to_string())?;

    let mut peer_raw: Option<String> = None;
    let mut pk_raw: Option<String> = None;
    let mut raw_addrs: Vec<String> = Vec::new();

    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (key, val) = pair
            .split_once('=')
            .ok_or_else(|| format!("Malformed query parameter: {pair}"))?;
        let decoded = percent_decode(val)?;
        match key {
            "peer" => peer_raw = Some(decoded),
            "pk" => {
                if !decoded.is_empty() {
                    pk_raw = Some(decoded);
                }
            }
            "addr" => {
                if !decoded.is_empty() {
                    if raw_addrs.len() >= MAX_CONNECT_ADDRS {
                        return Err(format!(
                            "Connect URI has more than {MAX_CONNECT_ADDRS} addresses"
                        ));
                    }
                    raw_addrs.push(decoded);
                }
            }
            "onion" if !decoded.is_empty() => {
                if !libp2p_community_tor::is_onion_domain(&decoded) {
                    return Err("Invalid .onion hostname in URI".to_string());
                }
                if raw_addrs.len() >= MAX_CONNECT_ADDRS {
                    return Err(format!(
                        "Connect URI has more than {MAX_CONNECT_ADDRS} addresses"
                    ));
                }
                raw_addrs.push(format!(
                    "/dns/{}/tcp/{}",
                    decoded.to_ascii_lowercase(),
                    libp2p_community_tor::DEFAULT_ONION_PORT
                ));
            }
            _ => {}
        }
    }

    let peer_str = peer_raw
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Connect URI is missing required 'peer' parameter".to_string())?;
    let expected_peer: PeerId = peer_str
        .parse()
        .map_err(|_| "Invalid PeerId in connect URI".to_string())?;

    let offline_pubkey = match pk_raw {
        Some(pk) => {
            if pk.len() != 64 || !pk.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("Invalid offline public key (expected 64 hex characters)".to_string());
            }
            Some(pk.to_ascii_lowercase())
        }
        None => None,
    };

    let mut addrs = Vec::new();
    for raw in raw_addrs {
        let parsed: Multiaddr = raw
            .parse()
            .map_err(|_| format!("Invalid multiaddr in connect URI: {raw}"))?;
        let bound = validate_and_bind_multiaddr(parsed, expected_peer)?;
        let s = bound.to_string();
        if !addrs.contains(&s) {
            addrs.push(s);
        }
    }

    Ok(ConnectUri {
        peer_id: expected_peer.to_string(),
        offline_pubkey,
        addrs,
    })
}

/// Validates that `addr` uses only allowed transport protocols and binds/verifies
/// its target `PeerId` to `expected_peer` (preventing address redirection).
pub fn validate_and_bind_multiaddr(
    addr: Multiaddr,
    expected_peer: PeerId,
) -> Result<Multiaddr, String> {
    let mut has_transport = false;
    let mut saw_circuit = false;
    let mut target_p2p: Option<PeerId> = None;

    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(_)
            | Protocol::Ip6(_)
            | Protocol::Dns(_)
            | Protocol::Dns4(_)
            | Protocol::Dns6(_)
            | Protocol::Onion3(_) => {
                has_transport = true;
            }
            Protocol::Tcp(port) | Protocol::Udp(port) if port > 0 => {}
            Protocol::QuicV1 => {}
            Protocol::P2pCircuit => {
                if saw_circuit {
                    return Err("Nested p2p-circuit addresses are not allowed".to_string());
                }
                saw_circuit = true;
                target_p2p = None;
            }
            Protocol::P2p(p) => {
                if !saw_circuit && target_p2p.is_some() {
                    return Err("Duplicate /p2p segment in address".to_string());
                }
                target_p2p = Some(p);
            }
            other => {
                return Err(format!("Unsupported protocol in connect address: {other}"));
            }
        }
    }

    if !has_transport {
        return Err("Connect address has no dialable transport prefix".to_string());
    }

    match target_p2p {
        Some(p) if p != expected_peer => {
            Err("Connect address /p2p peer ID does not match URI peer ID".to_string())
        }
        Some(_) => Ok(addr),
        None => {
            let mut bound = addr;
            bound.push(Protocol::P2p(expected_peer));
            Ok(bound)
        }
    }
}

/// Returns `true` when `addr` is safe to embed inside a user-shareable invite
/// link without leaking the user's LAN or home IP address (`.onion` hidden
/// service addresses and circuit relay addresses).
#[must_use]
pub fn is_shareable_privacy_addr(addr: &Multiaddr) -> bool {
    libp2p_community_tor::is_onion_multiaddr(addr)
        || addr.iter().any(|p| matches!(p, Protocol::P2pCircuit))
}

/// Filters candidate multiaddrs according to the active [`ProxyMode`] so
/// anonymised modes remain strictly fail-closed (never dialing clearnet IPs in
/// Tor mode or non-`.i2p` hosts in I2P mode).
#[must_use]
pub fn filter_dialable_addrs(addrs: &[String], mode: &ProxyMode) -> Vec<Multiaddr> {
    addrs
        .iter()
        .filter_map(|raw| raw.parse::<Multiaddr>().ok())
        .filter(|addr| addr_allowed_in_mode(addr, mode))
        .collect()
}

/// Checks whether a parsed multiaddr is permitted under `mode`.
#[must_use]
pub fn addr_allowed_in_mode(addr: &Multiaddr, mode: &ProxyMode) -> bool {
    match mode {
        ProxyMode::Direct => true,
        ProxyMode::Tor => {
            // Tor mode dials only hostnames (.onion / /dns*) and relay circuits
            // rooted at a hostname; never clearnet raw IPv4/IPv6 addresses.
            matches!(
                addr.iter().next(),
                Some(
                    Protocol::Onion3(_) | Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_)
                )
            )
        }
        ProxyMode::I2p => match addr.iter().next() {
            Some(Protocol::Dns(h) | Protocol::Dns4(h) | Protocol::Dns6(h)) => {
                let host = h.as_ref().trim_end_matches('.');
                host.len() > 4 && host[host.len() - 4..].eq_ignore_ascii_case(".i2p")
            }
            _ => false,
        },
        ProxyMode::Socks5 => {
            // SOCKS5 transport is TCP-only (no UDP/QUIC).
            !addr
                .iter()
                .any(|p| matches!(p, Protocol::Udp(_) | Protocol::QuicV1))
        }
    }
}

pub(crate) fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

pub(crate) fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("Truncated percent-encoding in URI".to_string());
                }
                let hi = hex_val(bytes[i + 1])?;
                let lo = hex_val(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "Invalid UTF-8 in URI".to_string())
}

fn hex_val(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("Invalid hex escape in URI".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;

    fn sample_peer() -> PeerId {
        PeerId::from(Keypair::generate_ed25519().public())
    }

    #[test]
    fn roundtrip_with_onion_address() {
        let peer = sample_peer();
        let pk = "a".repeat(64);
        let onion = format!(
            "/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/4001/p2p/{peer}"
        );
        let uri = format_connect_uri(&peer.to_string(), Some(&pk), std::slice::from_ref(&onion));
        let parsed = parse_connect_uri(&uri).expect("valid URI must parse");
        assert_eq!(parsed.peer_id, peer.to_string());
        assert_eq!(parsed.offline_pubkey.as_deref(), Some(pk.as_str()));
        assert_eq!(parsed.addrs, vec![onion]);
    }

    #[test]
    fn parses_legacy_uri_without_addr_and_shorthand_onion() {
        let peer = sample_peer();
        let pk = "0123456789abcdef".repeat(4);

        let legacy = format!("alterchat://connect?peer={peer}&pk={pk}");
        let parsed = parse_connect_uri(&legacy).expect("legacy URI must parse");
        assert_eq!(parsed.peer_id, peer.to_string());
        assert_eq!(parsed.offline_pubkey.as_deref(), Some(pk.as_str()));
        assert!(parsed.addrs.is_empty());

        let shorthand = format!(
            "alterchat://connect?peer={peer}&onion=vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion"
        );
        let parsed = parse_connect_uri(&shorthand).expect("shorthand onion must parse");
        assert_eq!(
            parsed.addrs,
            vec![format!(
                "/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/4001/p2p/{peer}"
            )]
        );
    }

    #[test]
    fn rejects_peer_id_spoofing_in_addr() {
        let peer = sample_peer();
        let attacker = sample_peer();
        let spoofed = format!(
            "/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/4001/p2p/{attacker}"
        );
        let uri = format_connect_uri(&peer.to_string(), None, &[spoofed]);
        let err = parse_connect_uri(&uri).expect_err("mismatched /p2p must fail");
        assert!(err.contains("does not match"), "{err}");
    }

    #[test]
    fn pins_missing_p2p_suffix_and_validates_relay_circuits() {
        let peer = sample_peer();
        let relay = sample_peer();
        let raw_onion =
            "/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/4001"
                .to_string();
        let relay_circuit = format!("/dns4/relay.example.org/tcp/4001/p2p/{relay}/p2p-circuit");
        let uri = format_connect_uri(&peer.to_string(), None, &[raw_onion.clone(), relay_circuit]);
        let parsed = parse_connect_uri(&uri).expect("should append /p2p/<peer>");
        assert_eq!(parsed.addrs[0], format!("{raw_onion}/p2p/{peer}"));
        assert_eq!(
            parsed.addrs[1],
            format!("/dns4/relay.example.org/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{peer}")
        );
    }

    #[test]
    fn rejects_invalid_inputs() {
        let peer = sample_peer();
        assert!(parse_connect_uri("").is_err());
        assert!(parse_connect_uri("https://example.com").is_err());
        assert!(parse_connect_uri("alterchat://connect?peer=not-a-peer").is_err());
        assert!(parse_connect_uri(&format!("alterchat://connect?peer={peer}&pk=short")).is_err());
        assert!(
            parse_connect_uri(&format!("alterchat://connect?peer={peer}&onion=evil.com")).is_err()
        );
        let huge = format!("alterchat://connect?peer={peer}&x={}", "a".repeat(3000));
        assert!(parse_connect_uri(&huge).is_err());
    }

    #[test]
    fn privacy_filtering_enforces_fail_closed_modes() {
        let peer = sample_peer();
        let onion = format!(
            "/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/4001/p2p/{peer}"
        );
        let clear_ip = format!("/ip4/203.0.113.10/tcp/4001/p2p/{peer}");
        let clear_quic = format!("/ip4/203.0.113.10/udp/4001/quic-v1/p2p/{peer}");
        let i2p = format!("/dns/example.b32.i2p/tcp/4001/p2p/{peer}");
        let all = vec![
            onion.clone(),
            clear_ip.clone(),
            clear_quic.clone(),
            i2p.clone(),
        ];

        let tor_allowed: Vec<String> = filter_dialable_addrs(&all, &ProxyMode::Tor)
            .into_iter()
            .map(|a| a.to_string())
            .collect();
        assert!(tor_allowed.contains(&onion));
        assert!(!tor_allowed.contains(&clear_ip));
        assert!(!tor_allowed.contains(&clear_quic));

        let i2p_allowed: Vec<String> = filter_dialable_addrs(&all, &ProxyMode::I2p)
            .into_iter()
            .map(|a| a.to_string())
            .collect();
        assert_eq!(i2p_allowed, vec![i2p]);

        let socks_allowed: Vec<String> = filter_dialable_addrs(&all, &ProxyMode::Socks5)
            .into_iter()
            .map(|a| a.to_string())
            .collect();
        assert!(socks_allowed.contains(&onion));
        assert!(socks_allowed.contains(&clear_ip));
        assert!(!socks_allowed.contains(&clear_quic));

        let direct_allowed = filter_dialable_addrs(&all, &ProxyMode::Direct);
        assert_eq!(direct_allowed.len(), 4);

        // Shareable invite addresses never leak LAN or home IPs.
        assert!(is_shareable_privacy_addr(&onion.parse().unwrap()));
        assert!(!is_shareable_privacy_addr(&clear_ip.parse().unwrap()));
        assert!(!is_shareable_privacy_addr(
            &"/ip4/192.168.1.50/tcp/4001".parse().unwrap()
        ));
    }
}
