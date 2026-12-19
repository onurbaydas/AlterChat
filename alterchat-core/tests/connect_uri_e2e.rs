//! End-to-end integration tests for zero-bootstrap peer connection via
//! `alterchat://connect?...` invite codes, identity pinning, and fail-closed
//! privacy mode filtering.

use alterchat_core::{
    connect_uri::{
        filter_dialable_addrs, format_connect_uri, is_shareable_privacy_addr, parse_connect_uri,
    },
    file_transfer::{P2pRequest, P2pResponse},
    network::{AlterChatBehaviourEvent, NetworkPrivacyConfig, ProxyMode, create_swarm},
};
use libp2p::{
    Multiaddr, PeerId, futures::StreamExt, identity::Keypair, request_response, swarm::SwarmEvent,
};
use std::time::Duration;

fn zero_bootstrap_direct_config() -> NetworkPrivacyConfig {
    NetworkPrivacyConfig {
        proxy_mode: ProxyMode::Direct,
        bootstrap_addrs: Vec::new(),
        mdns_enabled: false,
        dht_server_mode: false,
        relay_enabled: false,
        relay_fallback_enabled: false,
        onion_service_enabled: false,
        tor_data_dir: None,
        ..NetworkPrivacyConfig::default()
    }
}

#[tokio::test]
async fn two_peers_connect_and_exchange_message_via_connect_uri_without_bootstrap() {
    let key_a = Keypair::generate_ed25519();
    let peer_a = PeerId::from(key_a.public());
    let key_b = Keypair::generate_ed25519();
    let peer_b = PeerId::from(key_b.public());

    let mut swarm_a = create_swarm(key_a, zero_bootstrap_direct_config())
        .await
        .expect("swarm A");
    let mut swarm_b = create_swarm(key_b, zero_bootstrap_direct_config())
        .await
        .expect("swarm B");

    // Peer A listens on loopback TCP with zero bootstrap nodes and mDNS off.
    swarm_a
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .expect("listen A");
    let listen_addr_a: Multiaddr = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm_a.select_next_some().await {
                break address;
            }
        }
    })
    .await
    .expect("peer A listen addr");

    // Peer A formats its connect URI; Peer B parses, validates, and dials directly.
    let pk_a = "ab".repeat(32);
    let uri = format_connect_uri(
        &peer_a.to_string(),
        Some(&pk_a),
        &[listen_addr_a.to_string()],
    );
    let parsed = parse_connect_uri(&uri).expect("peer B must parse valid URI");
    assert_eq!(parsed.peer_id, peer_a.to_string());
    assert_eq!(parsed.offline_pubkey.as_deref(), Some(pk_a.as_str()));

    let dialable = filter_dialable_addrs(&parsed.addrs, &ProxyMode::Direct);
    assert_eq!(dialable.len(), 1);
    swarm_b.dial(dialable[0].clone()).expect("dial peer A");

    let mut b_connected = false;
    let mut a_got_request = false;
    let mut b_got_response = false;

    tokio::time::timeout(Duration::from_secs(15), async {
        while !(a_got_request && b_got_response) {
            tokio::select! {
                ev = swarm_a.select_next_some() => {
                    if let SwarmEvent::Behaviour(AlterChatBehaviourEvent::RequestResponse(
                        request_response::Event::Message {
                            peer,
                            message: request_response::Message::Request { request: P2pRequest::GetPrekeyBundle, channel, .. },
                            ..
                        },
                    )) = ev {
                        assert_eq!(peer, peer_b);
                        a_got_request = true;
                        let _ = swarm_a
                            .behaviour_mut()
                            .request_response
                            .send_response(channel, P2pResponse::PrekeyBundle { bundle: Some(b"ok-bundle".to_vec()) });
                    }
                }
                ev = swarm_b.select_next_some() => match ev {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == peer_a && !b_connected => {
                        b_connected = true;
                        swarm_b
                            .behaviour_mut()
                            .request_response
                            .send_request(&peer_a, P2pRequest::GetPrekeyBundle);
                    }
                    SwarmEvent::Behaviour(AlterChatBehaviourEvent::RequestResponse(
                        request_response::Event::Message {
                            peer,
                            message: request_response::Message::Response {
                                response: P2pResponse::PrekeyBundle { bundle },
                                ..
                            },
                            ..
                        },
                    )) if peer == peer_a => {
                        assert_eq!(bundle.as_deref(), Some(b"ok-bundle".as_slice()));
                        b_got_response = true;
                    }
                    SwarmEvent::OutgoingConnectionError { error, .. } => {
                        panic!("dial failed unexpectedly: {error}");
                    }
                    _ => {}
                }
            }
        }
    })
    .await
    .expect("zero-bootstrap connect URI handshake + request-response must succeed");
}

#[test]
fn connect_uri_enforces_privacy_and_anti_spoofing_invariants() {
    let victim = PeerId::from(Keypair::generate_ed25519().public());
    let attacker = PeerId::from(Keypair::generate_ed25519().public());

    let onion =
        "/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/4001".to_string();
    let lan_ip = "/ip4/192.168.1.42/tcp/4001".to_string();
    let home_ip = "/ip4/203.0.113.55/tcp/4001".to_string();

    // Shareable invite links must allow .onion and never raw LAN/home IPs.
    assert!(is_shareable_privacy_addr(&onion.parse().unwrap()));
    assert!(!is_shareable_privacy_addr(&lan_ip.parse().unwrap()));
    assert!(!is_shareable_privacy_addr(&home_ip.parse().unwrap()));

    // Mixed URI parsed and filtered under Tor mode must strip clearnet IPs.
    let mixed = format_connect_uri(&victim.to_string(), None, &[onion.clone(), home_ip]);
    let parsed = parse_connect_uri(&mixed).expect("mixed URI parses");
    let tor_addrs = filter_dialable_addrs(&parsed.addrs, &ProxyMode::Tor);
    assert_eq!(tor_addrs.len(), 1);
    assert_eq!(tor_addrs[0].to_string(), format!("{onion}/p2p/{victim}"));

    // Spoofed /p2p/<attacker> target under victim's URI must be rejected outright.
    let spoofed = format_connect_uri(
        &victim.to_string(),
        None,
        &[format!("{onion}/p2p/{attacker}")],
    );
    assert!(parse_connect_uri(&spoofed).is_err());
}

#[test]
fn adversarial_malformed_wire_inputs_never_panic() {
    use alterchat_core::{
        crypto::{SealedMessage, generate_static_secret, sealed_receive},
        dm::decode_bounded,
        file_transfer::P2pRequest,
        governance::decode_revocation_bounded,
        onion::{MAX_ONION_BYTES, OnionPacket, peel_onion},
    };

    let secret = generate_static_secret();
    // Crafted length-prefix OOM payloads (1 GiB declared length in 16 bytes) must be rejected without allocation.
    let crafted_oom = vec![0xFFu8; 32];
    assert!(decode_bounded::<P2pRequest>(&crafted_oom, 64 * 1024).is_none());
    assert!(decode_bounded::<OnionPacket>(&crafted_oom, MAX_ONION_BYTES).is_none());
    assert!(decode_revocation_bounded(&crafted_oom).is_none());

    let garbage_sealed = SealedMessage {
        outer: alterchat_core::crypto::EncryptedPayload {
            ephemeral_pubkey: [7u8; 32],
            nonce: [9u8; 12],
            ciphertext: vec![1, 2, 3, 4],
        },
    };
    assert!(sealed_receive(&secret, &garbage_sealed).is_err());

    let garbage_onion = OnionPacket {
        layer: garbage_sealed.outer.clone(),
        route_len: 3,
    };
    assert!(peel_onion(&secret, &garbage_onion).is_err());
}
