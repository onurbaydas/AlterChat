// Legacy DM request variants are deprecated but still handled for
// compatibility with older peers.
#![allow(deprecated)]

pub mod db;
pub mod dm_runtime;
pub mod file_xfer;
pub mod profile;
#[macro_use]
pub mod commands;
use alterchat_core::{crdt, governance, libp2p, network, plugin, storage};
use libp2p::{futures::StreamExt, gossipsub, mdns, swarm::SwarmEvent, PeerId};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use tauri::{Emitter, Manager};
use tokio::sync::mpsc;

#[derive(Clone, serde::Serialize)]
struct ChatMessage {
    peer_id: String,
    sender: String,
    text: String,
    timestamp: i64,
    ttl: Option<i64>,
    /// Author signature checked and peer_id bound to the signing key.
    verified: bool,
}

fn room_history(room: &crdt::Room) -> Option<Vec<ChatMessage>> {
    room.get_messages().ok().map(|msgs| {
        msgs.into_iter()
            .map(|msg| ChatMessage {
                peer_id: msg.peer_id,
                sender: msg.sender,
                text: msg.text,
                timestamp: msg.timestamp,
                ttl: msg.ttl,
                verified: msg.verified,
            })
            .collect()
    })
}

/// Ask `peer` for room changes we are missing (incremental CRDT catch-up).
fn request_room_sync(
    swarm: &mut libp2p::Swarm<network::AlterChatBehaviour>,
    room: &mut crdt::Room,
    peer: &PeerId,
) {
    let mut heads = room.heads();
    heads.truncate(crdt::MAX_SYNC_HEADS);
    let _ = swarm.behaviour_mut().request_response.send_request(
        peer,
        alterchat_core::file_transfer::P2pRequest::RoomSyncRequest {
            room_tag: room.sync_tag(),
            heads,
        },
    );
}

/// Merge a padded, encrypted change bundle; persists and refreshes the UI
/// only when something new became visible.
fn apply_room_payload(
    conn: &rusqlite::Connection,
    app_handle: &tauri::AppHandle,
    room: &mut crdt::Room,
    room_name: &str,
    padded: &[u8],
) -> Option<crdt::ApplyOutcome> {
    let payload = alterchat_core::traffic::unpad_message(padded)?;
    let outcome = room.apply_remote(&payload).ok()?;
    if outcome.changed {
        if let Ok(merged) = room.save() {
            let _ = db::save_room(conn, room_name, &merged);
        }
        if let Some(history) = room_history(room) {
            let _ = app_handle.emit("chat-history", history);
        }
    }
    Some(outcome)
}

#[derive(Clone)]
pub enum AppCommand {
    SendMessage {
        text: String,
        nick: String,
        ttl: Option<i64>,
    },
    JoinChannel {
        name: String,
        password: Option<String>,
    },
    /// Prepared (already encrypted) outgoing file; see `file_xfer`.
    SendFile {
        peer_id: String,
        offer: alterchat_core::transfer::FileOffer,
        chunks: std::sync::Arc<Vec<storage::EncryptedChunk>>,
    },
    /// User answered a `file-offer` (or cancelled a transfer when `accept` is false).
    FileDecision {
        transfer_id: String,
        accept: bool,
    },
    /// Reassembly of an incoming file finished (off the event loop).
    FileFinalized {
        transfer_id: String,
        peer: PeerId,
        filename: String,
        size: u64,
        result: Result<PathBuf, String>,
    },
    SendWebRtcSignal {
        peer_id: String,
        signal: String,
    },
    SetBootstrap {
        addr: String,
    },
    SaveSettings {
        config: FullConfig,
    },
    AddFriend {
        peer_id: String,
        nickname: String,
        offline_pubkey: Option<String>,
        connect_addrs: Vec<String>,
    },
    RemoveFriend {
        peer_id: String,
    },
    SendPrivateMessage {
        peer_id: String,
        text: String,
        sender_nick: String,
        ttl: Option<i64>,
        use_onion: bool,
    },
    SaveGroup {
        channel_name: String,
        password: Option<String>,
    },
    RemoveGroup {
        channel_name: String,
    },
    StartSession {
        db_path: String,
        db_key: String,
        keypair: libp2p::identity::Keypair,
    },
    // #4 Dağıtık revokasyon
    RevokeInviteGlobal {
        invite_id: String,
    },
    // #11 Anonim kanal: kalıcısız, tek kullanımlık oda
    JoinAnonymousChannel {
        display_name: String,
    },
    // #15 Oda revokasyon listesini DHT'e yayınla
    PublishRoomRevocations {
        room_id: String,
    },
}

pub struct AppState {
    tx: mpsc::Sender<AppCommand>,
    db_path: tokio::sync::Mutex<Option<String>>,
    db_key: tokio::sync::Mutex<Option<String>>,
    keypair: tokio::sync::Mutex<Option<libp2p::identity::Keypair>>,
    pub peer_id: tokio::sync::Mutex<Option<String>>,
    pub offline_pubkey: tokio::sync::Mutex<Option<String>>,
    /// Profile's live Arti v3 `.onion` multiaddr (`/dns/<hsid>.onion/tcp/4001/p2p/<peer_id>`).
    pub onion_addr: tokio::sync::Mutex<Option<String>>,
    /// transfer_id -> path of files received this session (for opening).
    pub received_files: std::sync::Mutex<HashMap<String, PathBuf>>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct FullConfig {
    nick: String,
    offline_pubkey: Option<String>,
    bootstrap_ip: String,
    bootstrap_addrs: Vec<String>,
    tor_enabled: bool,
    proxy_mode: String,
    proxy_addr: String,
    mdns_enabled: bool,
    dht_server_mode: bool,
    relay_enabled: bool,
    transport_preference: String,
    relay_fallback_enabled: bool,
    publish_capabilities: bool,
    cover_traffic: bool,
    msg_delay: bool,
    local_notifications: bool,
    unknown_peer_policy: String,
    min_trust_dm: i64,
    min_trust_file: i64,
    min_trust_invite: i64,
    default_ttl: Option<i64>,
    persistence_enabled: bool,
    invite_only_default: bool,
    proof_of_work_enabled: bool,
    rate_limit_per_minute: i64,
    storage_node_enabled: bool,
    storage_quota_mb: i64,
    storage_retention_days: i64,
    sfu_threshold: i64,
    preferred_sfu_peer: String,
    accept_relay: bool,
    experimental_media_e2ee: bool,
}

impl Default for FullConfig {
    fn default() -> Self {
        Self {
            nick: String::new(),
            offline_pubkey: None,
            bootstrap_ip: String::new(),
            bootstrap_addrs: Vec::new(),
            tor_enabled: false,
            proxy_mode: "none".to_string(),
            proxy_addr: String::new(),
            mdns_enabled: true,
            dht_server_mode: false,
            relay_enabled: false,
            transport_preference: "tcp".to_string(),
            relay_fallback_enabled: true,
            publish_capabilities: true,
            cover_traffic: false,
            msg_delay: true,
            local_notifications: true,
            unknown_peer_policy: "request-only".to_string(),
            min_trust_dm: 0,
            min_trust_file: 0,
            min_trust_invite: 0,
            default_ttl: None,
            persistence_enabled: true,
            invite_only_default: false,
            proof_of_work_enabled: false,
            rate_limit_per_minute: 30,
            storage_node_enabled: false,
            storage_quota_mb: 512,
            storage_retention_days: 7,
            sfu_threshold: 6,
            preferred_sfu_peer: String::new(),
            accept_relay: false,
            experimental_media_e2ee: false,
        }
    }
}

fn setting_bool(conn: &rusqlite::Connection, key: &str, default: bool) -> bool {
    db::load_setting(conn, key)
        .unwrap_or(None)
        .map(|v| v == "true")
        .unwrap_or(default)
}

fn setting_i64(conn: &rusqlite::Connection, key: &str, default: i64) -> i64 {
    db::load_setting(conn, key)
        .unwrap_or(None)
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(default)
}

fn setting_opt_i64(conn: &rusqlite::Connection, key: &str) -> Option<i64> {
    db::load_setting(conn, key).unwrap_or(None).and_then(|v| {
        if v.is_empty() {
            None
        } else {
            v.parse::<i64>().ok()
        }
    })
}

fn load_full_config(conn: &rusqlite::Connection) -> FullConfig {
    let mut config = FullConfig::default();
    config.nick = db::load_setting(conn, "nick")
        .unwrap_or(None)
        .unwrap_or_default();
    config.bootstrap_ip = db::load_setting(conn, "bootstrap_ip")
        .unwrap_or(None)
        .unwrap_or_default();
    config.bootstrap_addrs = db::load_setting(conn, "bootstrap_addrs")
        .unwrap_or(None)
        .and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok())
        .unwrap_or_else(|| {
            if config.bootstrap_ip.trim().is_empty() {
                Vec::new()
            } else {
                vec![config.bootstrap_ip.clone()]
            }
        });
    config.tor_enabled = setting_bool(conn, "tor_enabled", false);
    config.proxy_mode = db::load_setting(conn, "proxy_mode")
        .unwrap_or(None)
        .unwrap_or_else(|| "none".to_string());
    config.proxy_addr = db::load_setting(conn, "proxy_addr")
        .unwrap_or(None)
        .unwrap_or_default();
    config.mdns_enabled = setting_bool(conn, "mdns_enabled", true);
    config.dht_server_mode = setting_bool(conn, "dht_server_mode", false);
    config.relay_enabled = setting_bool(conn, "relay_enabled", false);
    config.transport_preference = db::load_setting(conn, "transport_preference")
        .unwrap_or(None)
        .unwrap_or_else(|| "tcp".to_string());
    // Default on: without a relay circuit, users behind NAT or a proxy are unreachable.
    config.relay_fallback_enabled = setting_bool(conn, "relay_fallback_enabled", true);
    config.publish_capabilities = setting_bool(conn, "publish_capabilities", true);
    config.cover_traffic = setting_bool(conn, "cover_traffic", false);
    config.msg_delay = setting_bool(conn, "msg_delay", true);
    config.local_notifications = setting_bool(conn, "local_notifications", true);
    config.unknown_peer_policy = db::load_setting(conn, "unknown_peer_policy")
        .unwrap_or(None)
        .unwrap_or_else(|| "request-only".to_string());
    config.min_trust_dm = setting_i64(conn, "min_trust_dm", 0);
    config.min_trust_file = setting_i64(conn, "min_trust_file", 0);
    config.min_trust_invite = setting_i64(conn, "min_trust_invite", 0);
    config.default_ttl = setting_opt_i64(conn, "default_ttl");
    config.persistence_enabled = setting_bool(conn, "persistence_enabled", true);
    config.invite_only_default = setting_bool(conn, "invite_only_default", false);
    config.proof_of_work_enabled = setting_bool(conn, "proof_of_work_enabled", false);
    config.rate_limit_per_minute = setting_i64(conn, "rate_limit_per_minute", 30);
    if let Ok(storage) = db::get_storage_settings(conn) {
        config.storage_node_enabled = storage.storage_node_enabled;
        config.storage_quota_mb = storage.quota_mb;
        config.storage_retention_days = storage.retention_days;
    }
    config.sfu_threshold = setting_i64(conn, "sfu_threshold", 6);
    config.preferred_sfu_peer = db::load_setting(conn, "preferred_sfu_peer")
        .unwrap_or(None)
        .unwrap_or_default();
    config.accept_relay = setting_bool(conn, "accept_relay", false);
    config.experimental_media_e2ee = setting_bool(conn, "experimental_media_e2ee", false);
    config
}

fn save_full_config_to_db(conn: &rusqlite::Connection, config: &FullConfig) -> Result<(), String> {
    db::save_setting(conn, "nick", &config.nick).map_err(|e| e.to_string())?;
    db::save_setting(conn, "bootstrap_ip", &config.bootstrap_ip).map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "bootstrap_addrs",
        &serde_json::to_string(&config.bootstrap_addrs).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "tor_enabled",
        if config.tor_enabled { "true" } else { "false" },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(conn, "proxy_mode", &config.proxy_mode).map_err(|e| e.to_string())?;
    db::save_setting(conn, "proxy_addr", &config.proxy_addr).map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "mdns_enabled",
        if config.mdns_enabled { "true" } else { "false" },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "dht_server_mode",
        if config.dht_server_mode {
            "true"
        } else {
            "false"
        },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "relay_enabled",
        if config.relay_enabled {
            "true"
        } else {
            "false"
        },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(conn, "transport_preference", &config.transport_preference)
        .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "relay_fallback_enabled",
        if config.relay_fallback_enabled {
            "true"
        } else {
            "false"
        },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "publish_capabilities",
        if config.publish_capabilities {
            "true"
        } else {
            "false"
        },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "cover_traffic",
        if config.cover_traffic {
            "true"
        } else {
            "false"
        },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "msg_delay",
        if config.msg_delay { "true" } else { "false" },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "local_notifications",
        if config.local_notifications {
            "true"
        } else {
            "false"
        },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(conn, "unknown_peer_policy", &config.unknown_peer_policy)
        .map_err(|e| e.to_string())?;
    db::save_setting(conn, "min_trust_dm", &config.min_trust_dm.to_string())
        .map_err(|e| e.to_string())?;
    db::save_setting(conn, "min_trust_file", &config.min_trust_file.to_string())
        .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "min_trust_invite",
        &config.min_trust_invite.to_string(),
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "default_ttl",
        &config
            .default_ttl
            .map(|v| v.to_string())
            .unwrap_or_default(),
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "persistence_enabled",
        if config.persistence_enabled {
            "true"
        } else {
            "false"
        },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "invite_only_default",
        if config.invite_only_default {
            "true"
        } else {
            "false"
        },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "proof_of_work_enabled",
        if config.proof_of_work_enabled {
            "true"
        } else {
            "false"
        },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "rate_limit_per_minute",
        &config.rate_limit_per_minute.to_string(),
    )
    .map_err(|e| e.to_string())?;
    db::save_storage_settings(
        conn,
        &db::StorageSettings {
            storage_node_enabled: config.storage_node_enabled,
            quota_mb: config.storage_quota_mb,
            retention_days: config.storage_retention_days,
        },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(conn, "sfu_threshold", &config.sfu_threshold.to_string())
        .map_err(|e| e.to_string())?;
    db::save_setting(conn, "preferred_sfu_peer", &config.preferred_sfu_peer)
        .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "accept_relay",
        if config.accept_relay { "true" } else { "false" },
    )
    .map_err(|e| e.to_string())?;
    db::save_setting(
        conn,
        "experimental_media_e2ee",
        if config.experimental_media_e2ee {
            "true"
        } else {
            "false"
        },
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn decode_x25519_hex(hex_key: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_key).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn load_or_init_ratchet_state(
    conn: &rusqlite::Connection,
    peer_id: &str,
    my_peer_id: &str,
    my_secret: &[u8; 32],
    peer_pubkey: &[u8; 32],
) -> alterchat_core::crypto::RatchetState {
    if let Ok(Some(blob)) = db::load_ratchet_state(conn, peer_id) {
        if let Ok(state) = bincode::deserialize::<alterchat_core::crypto::RatchetState>(&blob) {
            return state;
        }
    }
    let shared = alterchat_core::crypto::derive_static_shared_secret(my_secret, peer_pubkey);
    alterchat_core::crypto::RatchetState::for_peer_pair(shared, my_peer_id, peer_id)
}

fn save_ratchet_state(
    conn: &rusqlite::Connection,
    peer_id: &str,
    state: &alterchat_core::crypto::RatchetState,
) {
    if let Ok(blob) = bincode::serialize(state) {
        let _ = db::save_ratchet_state(conn, peer_id, &blob);
    }
}

fn current_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn my_capacity_score() -> u32 {
    use sysinfo::System;
    let Ok(mut sys) = System::new_all() else {
        return 0;
    };
    sys.refresh_all();
    let mem_gb = sys.total_memory() / 1024 / 1024;
    let cores = sys.cpus().len() as u64;
    ((mem_gb * 10) + (cores * 50)) as u32
}

/// Files belonging to the active profile. `whole_profile == false` keeps the
/// identity key and only removes the message database and stored chunks.
fn active_profile_paths(db_path: Option<&str>, whole_profile: bool) -> Vec<PathBuf> {
    let Some(db) = db_path else {
        return Vec::new();
    };
    let db = PathBuf::from(db);
    if whole_profile {
        if let Some(dir) = db.parent() {
            return vec![dir.to_path_buf()];
        }
    }
    let mut paths = vec![db.clone()];
    for suffix in ["-shm", "-wal", "-journal"] {
        let mut p = db.clone().into_os_string();
        p.push(suffix);
        paths.push(PathBuf::from(p));
    }
    paths.push(storage_root_for_db(&db.to_string_lossy()));
    paths
}

fn all_profile_paths(root: &Path) -> Vec<PathBuf> {
    vec![root.to_path_buf()]
}

fn wipe_path(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.is_file() {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
                use std::io::Write;
                let mut remaining = meta.len();
                let zeroes = [0u8; 8192];
                while remaining > 0 {
                    let n = remaining.min(zeroes.len() as u64) as usize;
                    if f.write_all(&zeroes[..n]).is_err() {
                        break;
                    }
                    remaining -= n as u64;
                }
                let _ = f.flush();
            }
        }
    }
    if path.is_dir() {
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                wipe_path(&entry.path());
            }
        }
        let _ = std::fs::remove_dir(path);
    } else {
        let _ = std::fs::remove_file(path);
    }
}

/// Accept only `[A-Za-z0-9_-]{1,128}` so a peer-supplied id can never escape
/// the chunk directory (`..`, `/`, `\`, drive letters, ...).
pub(crate) fn is_safe_transfer_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn storage_root_for_db(db_path: &str) -> PathBuf {
    profile::storage_root(db_path)
}

/// Root directory that holds all non-amnesic profiles.
pub(crate) fn profiles_root(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|d| d.join("profiles"))
        .map_err(|e| format!("Cannot resolve app data dir: {e}"))
}

fn ensure_default_room_governance(
    conn: &rusqlite::Connection,
    room_id: &str,
    keypair: &libp2p::identity::Keypair,
    peer_id: &str,
) -> Result<(), String> {
    if db::count_roles(conn, room_id).map_err(|e| e.to_string())? > 0 {
        return Ok(());
    }
    let grant = governance::create_permission_grant(
        keypair,
        room_id.to_string(),
        peer_id.to_string(),
        "owner".to_string(),
        None,
    )?;
    let grant_json = serde_json::to_string(&grant).map_err(|e| e.to_string())?;
    db::seed_default_roles(conn, room_id, Some(&grant_json)).map_err(|e| e.to_string())
}

fn peer_can_contact(conn: &rusqlite::Connection, peer_id: &str, config: &FullConfig) -> bool {
    let settings = db::get_peer_settings(conn, peer_id).ok();
    if settings.as_ref().map(|s| s.blocked).unwrap_or(false) {
        return false;
    }
    let is_known = db::get_friends(conn)
        .map(|friends| friends.iter().any(|friend| friend.peer_id == peer_id))
        .unwrap_or(false);
    match config.unknown_peer_policy.as_str() {
        "allow" => true,
        "block" => is_known,
        _ => is_known,
    }
}

const MAX_RATE_BUCKETS: usize = 2048;
const MAX_WEBRTC_SIGNAL_BYTES: usize = 64 * 1024;
const MAX_PLUGIN_EVENT_BYTES: usize = 64 * 1024;

fn is_persistable_peer_addr(addr: &libp2p::Multiaddr) -> bool {
    if alterchat_core::libp2p_community_tor::is_onion_multiaddr(addr) {
        return true;
    }
    !addr.iter().any(|p| match p {
        libp2p::multiaddr::Protocol::Ip4(ip) => {
            ip.is_loopback() || ip.is_unspecified() || ip.is_link_local()
        }
        libp2p::multiaddr::Protocol::Ip6(ip) => ip.is_loopback() || ip.is_unspecified(),
        _ => false,
    })
}

fn rate_limit_allows(
    buckets: &mut HashMap<String, VecDeque<i64>>,
    peer_id: &str,
    per_minute: i64,
) -> bool {
    let now = current_millis();
    if buckets.len() >= MAX_RATE_BUCKETS && !buckets.contains_key(peer_id) {
        buckets.retain(|_, q| q.back().is_some_and(|ts| now - *ts <= 60_000));
        if buckets.len() >= MAX_RATE_BUCKETS {
            buckets.clear();
        }
    }
    let bucket = buckets.entry(peer_id.to_string()).or_default();
    while bucket.front().map(|ts| now - *ts > 60_000).unwrap_or(false) {
        bucket.pop_front();
    }
    if bucket.len() >= per_minute.max(1) as usize {
        return false;
    }
    bucket.push_back(now);
    true
}

fn load_roles_and_grants(
    conn: &rusqlite::Connection,
    room_id: &str,
) -> (Vec<governance::Role>, Vec<governance::PermissionGrant>) {
    let roles = db::list_roles(conn, room_id)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|json| serde_json::from_str::<governance::Role>(&json).ok())
        .collect();
    let grants = db::list_permission_grants(conn, room_id)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|json| serde_json::from_str::<governance::PermissionGrant>(&json).ok())
        .collect();
    (roles, grants)
}

fn room_action_allowed(
    conn: &rusqlite::Connection,
    room_id: &str,
    peer_id: &str,
    permission: governance::Permission,
) -> bool {
    let role_count = db::count_roles(conn, room_id).unwrap_or(0);
    if role_count == 0 {
        return true;
    }
    let (roles, grants) = load_roles_and_grants(conn, room_id);
    governance::has_permission(&grants, &roles, peer_id, permission, governance::now_ms())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ProfileConfigExport {
    app: FullConfig,
    raw_settings: Vec<(String, String)>,
}

fn legacy_dm_allowed(conn: &rusqlite::Connection) -> bool {
    db::load_setting(conn, "allow_legacy_plaintext_dm")
        .ok()
        .flatten()
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false)
}

fn cleanup_expired_storage(conn: &rusqlite::Connection) {
    if let Ok(expired) = db::expired_stored_chunks(conn) {
        for (chunk_hash, path) in expired {
            let _ = std::fs::remove_file(path);
            let _ = db::delete_stored_chunk(conn, &chunk_hash);
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct PluginRegistryEntry {
    manifest: plugin::PluginManifest,
    enabled: bool,
    granted_capabilities: Vec<plugin::PluginCapability>,
}

fn rejection_for_request(
    request: &alterchat_core::file_transfer::P2pRequest,
) -> alterchat_core::file_transfer::P2pResponse {
    use alterchat_core::file_transfer::{P2pRequest, P2pResponse};
    match request {
        P2pRequest::File { .. } => P2pResponse::FileAck {
            success: false,
            message: "local policy rejected request".to_string(),
        },
        P2pRequest::FileChunk {
            transfer_id, index, ..
        } => P2pResponse::FileChunkAck {
            transfer_id: transfer_id.clone(),
            index: *index,
            success: false,
        },
        P2pRequest::WebRtcSignal { .. } => P2pResponse::WebRtcAck { success: false },
        P2pRequest::PrivateMessage { .. } => P2pResponse::PrivateMessageAck { success: false },
        P2pRequest::RatchetPrivateMessage { .. } => {
            P2pResponse::RatchetPrivateMessageAck { success: false }
        }
        P2pRequest::X3dhDm { .. } => P2pResponse::X3dhDmAck {
            success: false,
            reset_session: false,
        },
        P2pRequest::GetPrekeyBundle => P2pResponse::PrekeyBundle { bundle: None },
        P2pRequest::CapabilityAnnouncement { .. } => P2pResponse::CapabilityAck { success: false },
        P2pRequest::OnionForward { .. } => P2pResponse::OnionAck { success: false },
        P2pRequest::PluginEvent { .. } => P2pResponse::PluginEventAck { success: false },
        P2pRequest::PowChallenge { .. } | P2pRequest::PowSolution { .. } => {
            P2pResponse::PowAck { success: false }
        }
        P2pRequest::FileOffer { offer } => P2pResponse::FileOfferAck {
            transfer_id: offer.transfer_id.clone(),
            success: false,
            message: "local policy rejected request".to_string(),
        },
        P2pRequest::FileChunkRequest { transfer_id, index } => P2pResponse::FileChunkData {
            transfer_id: transfer_id.clone(),
            index: *index,
            chunk: None,
        },
        P2pRequest::FileFinished { .. } => P2pResponse::FileFinishedAck { success: false },
        P2pRequest::RoomSyncRequest { .. } => P2pResponse::RoomSyncResponse {
            payload: Vec::new(),
            more: false,
        },
    }
}

/// Forwards connectivity changes to the UI: `network-status`
/// (`online`/`connecting`/`offline`), `network-reachability`
/// (`direct`/`relayed`/`unreachable`) and throttled proxy failures as
/// `session-error`.
fn emit_nat_notices(app: &tauri::AppHandle, notices: Vec<alterchat_core::nat::NatNotice>) {
    use alterchat_core::nat::NatNotice;
    for notice in notices {
        let _ = match notice {
            NatNotice::Status(s) => app.emit("network-status", s.as_str().to_string()),
            NatNotice::Reachability(r) => app.emit("network-reachability", r.as_str().to_string()),
            NatNotice::ProxyError(msg) => app.emit("session-error", msg),
        };
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let (tx, mut rx) = mpsc::channel(100);

    let builder = tauri::Builder::default();
    // Must be the first plugin: a second launch (for example a link opened by
    // the OS) hands its arguments to the running instance and exits.
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
        commands::links::focus_main_window(app);
    }));

    builder
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .manage(AppState {
            tx,
            db_path: tokio::sync::Mutex::new(None),
            db_key: tokio::sync::Mutex::new(None),
            keypair: tokio::sync::Mutex::new(None),
            peer_id: tokio::sync::Mutex::new(None),
            offline_pubkey: tokio::sync::Mutex::new(None),
            onion_addr: tokio::sync::Mutex::new(None),
            received_files: std::sync::Mutex::new(HashMap::new()),
        })
        .manage(commands::links::PendingLink::default())
        .invoke_handler(tauri::generate_handler![
            commands::social::get_peer_id, commands::messaging::send_message, commands::messaging::join_channel, commands::media::send_file, commands::settings::set_bootstrap_addr, commands::media::send_webrtc_signal,
            commands::settings::get_settings, commands::settings::save_settings, commands::settings::get_full_config, commands::settings::save_full_config, commands::settings::export_profile_config, commands::settings::import_profile_config,
            commands::social::get_friends, commands::social::add_friend, commands::social::remove_friend, commands::social::send_private_message, commands::social::endorse_peer,
            commands::social::get_private_messages, commands::social::get_peer_settings, commands::social::save_peer_settings, commands::room::get_room_settings, commands::room::save_room_settings,
            commands::social::get_saved_groups, commands::social::save_group, commands::social::remove_group, commands::settings::get_capacity_score,
            commands::governance::create_invite, commands::governance::accept_invite, commands::governance::list_invites, commands::governance::revoke_invite,
            commands::governance::save_role, commands::governance::list_roles, commands::governance::create_permission_grant, commands::governance::save_permission_grant, commands::governance::list_permission_grants,
            commands::governance::create_trust_edge, commands::governance::save_trust_edge, commands::governance::list_trust_edges, commands::messaging::search_messages,
            commands::media::prepare_encrypted_file, commands::storage::list_file_manifests, commands::storage::list_stored_chunks, commands::storage::list_peer_capabilities,
            commands::plugin::save_plugin, commands::plugin::list_plugins, commands::plugin::run_plugin, commands::auth::solve_pow_challenge,
            commands::auth::panic_wipe, commands::auth::panic_wipe_all, commands::auth::login_profile,
            // Yeni komutlar (#5 Safety, #6 QR, #9/#14 Vault, #11 Anon, #4 Revoke, #21 System)
            commands::settings::get_safety_number, commands::settings::get_peer_uri,
            commands::settings::parse_connect_uri,
            commands::settings::export_vault_encrypted, commands::settings::import_vault_encrypted,
            commands::settings::revoke_invite_global, commands::settings::join_anonymous_channel,
            commands::system::get_network_status, commands::system::get_crypto_capabilities,
            commands::network_cmds::revoke_invite_network, commands::network_cmds::publish_room_revocations,
            commands::network_cmds::join_anonymous_channel_cmd,
            commands::files::accept_file_offer, commands::files::reject_file_offer,
            commands::files::open_received_file, commands::files::get_file_transfer_settings,
            commands::files::save_file_transfer_settings,
            commands::links::parse_alternet_link, commands::links::open_alternet_link,
            commands::links::take_pending_link
        ])
        .setup(|app| {
            commands::links::setup_deep_links(app);
            let app_handle = app.handle().clone();

            tauri::async_runtime::spawn(async move {
                let mut swarm: Option<libp2p::Swarm<network::AlterChatBehaviour>> = None;
                // Relay reservations, reachability, network status, proxy errors.
                let mut nat: Option<alterchat_core::nat::NatTraversal> = None;
                let mut current_topic_name = "alterchat-global".to_string();
                let mut room = crdt::Room::new(current_topic_name.clone(), None);
                let mut topic = gossipsub::IdentTopic::new(current_topic_name.clone());
                let mut my_peer_id = String::new();
                let mut my_offline_pubkey = String::new();
                let mut offline_secret_bytes = zeroize::Zeroizing::new([0u8; 32]);
                let mut current_keypair: Option<libp2p::identity::Keypair> = None;
                let mut dht_check_interval = tokio::time::interval(std::time::Duration::from_secs(30));
                let mut capability_interval = tokio::time::interval(std::time::Duration::from_secs(45));

                let mut conn_opt: Option<rusqlite::Connection> = None;
                let mut current_db_path: Option<String> = None;
                let mut cover_traffic_enabled = false;
                let mut msg_delay_enabled = true;
                let mut mdns_enabled = true;
                let mut runtime_config = FullConfig::default();
                let mut active_proxy_mode = network::ProxyMode::Direct;
                let mut rate_buckets: HashMap<String, VecDeque<i64>> = HashMap::new();
                // #16 PoW ban listesi: 3 başarısız PoW → peer yasaklanır
                let mut pow_ban = alterchat_core::traffic::PowBanList::new();
                const POW_BAN_THRESHOLD: u32 = 3;
                let mut chaff_interval = tokio::time::interval(std::time::Duration::from_secs(60));
                let mut x3dh_rotation_interval = tokio::time::interval(std::time::Duration::from_secs(3600));
                // X3DH + Double Ratchet DM sessions, outbox and DHT mailbox.
                let mut dm_rt = dm_runtime::DmRuntime::new();
                let mut transfers = file_xfer::FileTransfers::idle();
                let mut file_tick = tokio::time::interval(std::time::Duration::from_secs(5));
                // Heads announcement / catch-up for the active group room.
                let mut room_sync_interval = tokio::time::interval(std::time::Duration::from_secs(30));
                const ROOM_SYNC_FANOUT: usize = 8;
                let mut storage_cleanup_ticks: u64 = 0;

                loop {
                    tokio::select! {
                        _ = dht_check_interval.tick() => {
                            storage_cleanup_ticks = storage_cleanup_ticks.wrapping_add(1);
                            if storage_cleanup_ticks.is_multiple_of(20) {
                                if let Some(conn) = &conn_opt {
                                    cleanup_expired_storage(conn);
                                    if room.prune_expired_messages() > 0 {
                                        if let Ok(snapshot) = room.save() {
                                            if let Err(e) = db::save_room(conn, &current_topic_name, &snapshot) {
                                                tracing::warn!("Failed to persist pruned room snapshot for {current_topic_name}: {e}");
                                            }
                                        }
                                    }
                                }
                            }
                            if let (Some(conn), Some(s)) = (&conn_opt, &mut swarm) {
                                let ctx = dm_runtime::DmCtx { app: &app_handle, offline_secret: &offline_secret_bytes };
                                dm_rt.on_tick(conn, s, &ctx);
                            }
                            if let (Some(n), Some(s)) = (&mut nat, &mut swarm) {
                                let now = std::time::Instant::now();
                                emit_nat_notices(&app_handle, n.tick(s, now));
                                // Find friends' (possibly relayed) addresses in the DHT.
                                if let Some(conn) = &conn_opt {
                                    let unblocked_friends: Vec<db::Friend> = db::get_friends(conn)
                                        .unwrap_or_default()
                                        .into_iter()
                                        .filter(|f| !f.blocked)
                                        .collect();
                                    let friend_pids = unblocked_friends
                                        .iter()
                                        .filter_map(|f| f.peer_id.parse::<PeerId>().ok());
                                    n.lookup_peers(s, friend_pids, now);
                                    // Re-dial disconnected friends' saved addresses (e.g. .onion)
                                    // so zero-bootstrap peers reconnect automatically.
                                    if let Ok(known) = db::load_known_peers(conn) {
                                        for friend in &unblocked_friends {
                                            let Ok(pid) = friend.peer_id.parse::<PeerId>() else {
                                                continue;
                                            };
                                            if s.is_connected(&pid) {
                                                continue;
                                            }
                                            for (kp_id, addr_str) in &known {
                                                if kp_id != &friend.peer_id {
                                                    continue;
                                                }
                                                if let Ok(addr) = addr_str.parse::<libp2p::Multiaddr>() {
                                                    if alterchat_core::connect_uri::addr_allowed_in_mode(
                                                        &addr,
                                                        &active_proxy_mode,
                                                    ) {
                                                        let _ = s.dial(addr);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(ref mut s) = swarm {
                                let my_pubkey_key = alterchat_core::crypto::get_dht_pubkey_key(&my_peer_id);
                                let pubkey_record = libp2p::kad::Record {
                                    key: my_pubkey_key,
                                    value: hex::decode(&my_offline_pubkey).unwrap_or_default(),
                                    publisher: None,
                                    expires: None,
                                };
                                let _ = s.behaviour_mut().kademlia.put_record(pubkey_record, libp2p::kad::Quorum::One);
                            }
                        }
                        _ = x3dh_rotation_interval.tick() => {
                            if let (Some(conn), Some(s)) = (&conn_opt, &mut swarm) {
                                // Rotates the signed prekey when it is older than a week
                                // (secrets are persisted before the bundle is published).
                                dm_rt.maybe_rotate(conn, s, false);
                            }
                        }
                        _ = file_tick.tick() => {
                            if let Some(s) = &mut swarm {
                                let notices = transfers.tick(std::time::Instant::now(), &mut |p, r| s.behaviour_mut().request_response.send_request(&p, r));
                                file_xfer::dispatch(&app_handle, current_db_path.as_deref(), notices);
                            }
                        }
                        _ = room_sync_interval.tick() => {
                            if let Some(ref mut s) = swarm {
                                let peers = s.connected_peers().take(ROOM_SYNC_FANOUT).cloned().collect::<Vec<_>>();
                                for peer in peers {
                                    request_room_sync(s, &mut room, &peer);
                                }
                            }
                        }
                        _ = chaff_interval.tick() => {
                            // Cover Traffic: periyodik sahte mesaj gönder
                            if cover_traffic_enabled {
                                if let Some(ref mut s) = swarm {
                                    let chaff = alterchat_core::traffic::generate_chaff_payload();
                                    let _ = s.behaviour_mut().gossipsub.publish(topic.clone(), chaff);
                                }
                            }
                        }
                        _ = capability_interval.tick() => {
                            if runtime_config.publish_capabilities {
                                if let Some(ref mut s) = swarm {
                                    let peers = s.connected_peers().cloned().collect::<Vec<_>>();
                                    let protocol_versions = vec!["/alterchat/p2p/1.0.0".to_string()];
                                    for peer in peers {
                                        let _ = s.behaviour_mut().request_response.send_request(
                                            &peer,
                                            alterchat_core::file_transfer::P2pRequest::CapabilityAnnouncement {
                                                peer_id: my_peer_id.clone(),
                                                storage_node: runtime_config.storage_node_enabled,
                                                relay_node: runtime_config.relay_enabled,
                                                dht_server: runtime_config.dht_server_mode,
                                                media_relay: runtime_config.accept_relay,
                                                capacity_score: my_capacity_score(),
                                                protocol_versions: protocol_versions.clone(),
                                            },
                                        );
                                    }
                                }
                            }
                        }
                        Some(cmd) = rx.recv() => match cmd {
                            AppCommand::StartSession { db_path, db_key, keypair } => {
                                current_db_path = Some(db_path.clone());
                                transfers = file_xfer::FileTransfers::new(&storage_root_for_db(&db_path));

                                let conn = match db::init_db(&db_path, &db_key) {
                                    Ok(c) => c,
                                    Err(e) => {
                                        let _ = app_handle.emit("session-error", format!("Database open failed: {e}"));
                                        continue;
                                    }
                                };
                                cleanup_expired_storage(&conn);
                                let Ok(ed_keypair) = keypair.clone().try_into_ed25519() else {
                                    let _ = app_handle.emit("session-error", "Identity key is not Ed25519".to_string());
                                    continue;
                                };
                                current_keypair = Some(keypair.clone());
                                my_peer_id = keypair.public().to_peer_id().to_string();
                                offline_secret_bytes.copy_from_slice(ed_keypair.secret().as_ref());
                                my_offline_pubkey = hex::encode(alterchat_core::crypto::get_public_key(&offline_secret_bytes));
                                {
                                    let state = app_handle.state::<AppState>();
                                    *state.peer_id.lock().await = Some(my_peer_id.clone());
                                    *state.offline_pubkey.lock().await = Some(my_offline_pubkey.clone());
                                    *state.onion_addr.lock().await = None;
                                }

                                let full_config = load_full_config(&conn);
                                runtime_config = full_config.clone();
                                cover_traffic_enabled = full_config.cover_traffic;
                                msg_delay_enabled = full_config.msg_delay;
                                mdns_enabled = full_config.mdns_enabled;
                                let proxy_mode = if full_config.tor_enabled || full_config.proxy_mode == "tor" {
                                    network::ProxyMode::Tor
                                } else if full_config.proxy_mode == "socks5" {
                                    network::ProxyMode::Socks5
                                } else if full_config.proxy_mode == "i2p" {
                                    network::ProxyMode::I2p
                                } else {
                                    network::ProxyMode::Direct
                                };
                                let tor_data_dir = PathBuf::from(&db_path)
                                    .parent()
                                    .map(|p| p.join("tor"));
                                active_proxy_mode = proxy_mode.clone();
                                let network_config = network::NetworkPrivacyConfig {
                                    proxy_mode,
                                    transport_preference: match full_config.transport_preference.as_str() {
                                        "quic" => network::TransportPreference::Quic,
                                        "tor" => network::TransportPreference::Tor,
                                        _ => network::TransportPreference::Tcp,
                                    },
                                    proxy_addr: if full_config.proxy_addr.trim().is_empty() { None } else { Some(full_config.proxy_addr.clone()) },
                                    bootstrap_addrs: full_config.bootstrap_addrs.clone(),
                                    mdns_enabled: full_config.mdns_enabled,
                                    dht_server_mode: full_config.dht_server_mode,
                                    relay_enabled: full_config.relay_enabled,
                                    relay_fallback_enabled: full_config.relay_fallback_enabled,
                                    publish_capabilities: full_config.publish_capabilities,
                                    protocol_versions: vec!["/alterchat/p2p/1.0.0".to_string()],
                                    tor_data_dir,
                                    onion_service_enabled: true,
                                    upnp_enabled: true,
                                };
                                swarm = None;
                                nat = None;
                                let _ = app_handle.emit("network-status", "connecting".to_string());
                                let mut new_swarm = match network::create_swarm(keypair.clone(), network_config.clone()).await {
                                    Ok(s) => s,
                                    Err(e) => {
                                        let _ = app_handle.emit("network-status", "offline".to_string());
                                        let _ = app_handle.emit("session-error", format!("Network start failed: {e}"));
                                        continue;
                                    }
                                };
                                let _ = ensure_default_room_governance(&conn, &current_topic_name, &keypair, &my_peer_id);

                                room = match db::load_room(&conn, &current_topic_name) {
                                    Ok(Some(bytes)) => crdt::Room::load(current_topic_name.clone(), &bytes, None).unwrap_or_else(|_| crdt::Room::new(current_topic_name.clone(), None)),
                                    _ => crdt::Room::new(current_topic_name.clone(), None),
                                };

                                // Zero-config: kullanıcı hiçbir şey girmeden ağa girer.
                                // Öncelik sırası: (1) kaydedilmiş peer'lar, (2) user bootstrap, (3) topluluk listesi
                                {
                                    let conn = &conn;
                                    // 7 günden eski peer'ları temizle
                                    let _ = db::cleanup_old_peers(conn, 7 * 24 * 60 * 60 * 1000);
                                    // Önceki oturumdan bilinen peer'lara bağlan (gizlilik moduna uygun olanlar)
                                    if let Ok(known) = db::load_known_peers(conn) {
                                        for (_, addr_str) in known {
                                            if let Ok(addr) = addr_str.parse::<libp2p::Multiaddr>() {
                                                if alterchat_core::connect_uri::addr_allowed_in_mode(
                                                    &addr,
                                                    &network_config.proxy_mode,
                                                ) {
                                                    let _ = new_swarm.dial(addr);
                                                }
                                            }
                                        }
                                    }
                                }
                                // Kullanıcı bootstrap listesi
                                let mut user_addrs = network_config.bootstrap_addrs.clone();
                                // Kullanıcı hiçbir şey girmediyse topluluk listesini kullan
                                if user_addrs.is_empty() {
                                    user_addrs = alterchat_core::network::COMMUNITY_BOOTSTRAP_ADDRS
                                        .iter().map(|s| s.to_string()).collect();
                                }
                                for addr_str in &user_addrs {
                                    if let Ok(addr) = addr_str.parse::<libp2p::Multiaddr>() {
                                        let _ = new_swarm.dial(addr);
                                    }
                                }
                                // Bootstrap nodes double as circuit relays (relay v2). When
                                // `relay_fallback_enabled` is on, a circuit is reserved on up to
                                // two of them so peers behind NAT / Tor / SOCKS5 are reachable.
                                let mut nat_state = alterchat_core::nat::NatTraversal::new(
                                    keypair.clone(),
                                    &network_config,
                                    &network::effective_bootstrap_addrs(&user_addrs),
                                );

                                if let Some(history) = room_history(&room) {
                                    let _ = app_handle.emit("chat-history", history);
                                }

                                if let Err(e) = new_swarm.behaviour_mut().gossipsub.subscribe(&topic) {
                                    tracing::warn!("Failed to subscribe to initial room topic: {e}");
                                }
                                // Revokasyon topic'ini her zaman dinle
                                let revoke_topic = gossipsub::IdentTopic::new(alterchat_core::governance::REVOCATION_TOPIC);
                                let _ = new_swarm.behaviour_mut().gossipsub.subscribe(&revoke_topic);
                                let record_key = libp2p::kad::RecordKey::new(&current_topic_name.as_bytes());
                                let _ = new_swarm.behaviour_mut().kademlia.start_providing(record_key.clone());
                                new_swarm.behaviour_mut().kademlia.get_providers(record_key);

                                // X3DH: load or rotate our signed prekey (secrets persisted in the
                                // encrypted DB), publish the bundle, poll friends' DHT mailboxes.
                                dm_rt.start(&conn, &mut new_swarm, &my_peer_id, &offline_secret_bytes);

                                // Kendi offline pubkey'ini DHT mailbox'a yayınla
                                {
                                    let pubkey_bytes = alterchat_core::crypto::get_public_key(&offline_secret_bytes);
                                    let pubkey_hex = hex::encode(pubkey_bytes);
                                    let pubkey_key = alterchat_core::crypto::get_dht_pubkey_key(&my_peer_id);
                                    let record = libp2p::kad::Record {
                                        key: pubkey_key,
                                        value: pubkey_hex.into_bytes(),
                                        publisher: None,
                                        expires: None,
                                    };
                                    let _ = new_swarm.behaviour_mut().kademlia.put_record(record, libp2p::kad::Quorum::One);
                                }

                                match (&network_config.proxy_mode, &network_config.transport_preference) {
                                    (alterchat_core::network::ProxyMode::Direct, alterchat_core::network::TransportPreference::Tcp) => {
                                        if let Ok(addr) = "/ip4/0.0.0.0/tcp/0".parse() {
                                            let _ = new_swarm.listen_on(addr);
                                        }
                                        if let Ok(addr) = alterchat_core::libp2p_community_tor::ONION_LISTEN_ADDR.parse() {
                                            let _ = new_swarm.listen_on(addr);
                                        }
                                    }
                                    (alterchat_core::network::ProxyMode::Direct, alterchat_core::network::TransportPreference::Quic) => {
                                        if let Ok(addr) = "/ip4/0.0.0.0/udp/0/quic-v1".parse() {
                                            let _ = new_swarm.listen_on(addr);
                                        }
                                        if let Ok(addr) = alterchat_core::libp2p_community_tor::ONION_LISTEN_ADDR.parse() {
                                            let _ = new_swarm.listen_on(addr);
                                        }
                                    }
                                    // Tor mode: never open clearnet TCP/QUIC; host only an Arti v3 onion service.
                                    (alterchat_core::network::ProxyMode::Tor, _) => {
                                        if let Ok(addr) = alterchat_core::libp2p_community_tor::ONION_LISTEN_ADDR.parse() {
                                            let _ = new_swarm.listen_on(addr);
                                        }
                                    }
                                    // SOCKS5 / I2P modes remain strictly outbound-only.
                                    _ => {}
                                }
                                emit_nat_notices(&app_handle, nat_state.start());
                                nat = Some(nat_state);
                                swarm = Some(new_swarm);
                                conn_opt = Some(conn);
                            }
                            AppCommand::SendMessage { text, nick, ttl } => {
                                // Rastgele gecikme (timing obfuscation) — conn borrow öncesinde
                                if msg_delay_enabled {
                                    let delay = alterchat_core::traffic::random_send_delay_ms();
                                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                                }
                                if let Some(conn) = &conn_opt {
                                    if let Some(s) = &mut swarm {
                                        if !room_action_allowed(
                                            conn,
                                            &current_topic_name,
                                            &my_peer_id,
                                            governance::Permission::Write,
                                        ) {
                                            let _ = app_handle.emit("room-action-denied", "write");
                                            continue;
                                        }
                                        let Some(keypair) = &current_keypair else { continue; };
                                        match room.add_message(keypair, &nick, &text, ttl) {
                                          Err(e) => {
                                            let _ = app_handle.emit("room-send-failed", e);
                                          }
                                          Ok(bytes) => {
                                            // Only the new signed change goes on the wire; padded.
                                            let padded = alterchat_core::traffic::pad_message(&bytes);
                                            if let Ok(snapshot) = room.save() {
                                                if let Err(e) = db::save_room(conn, &current_topic_name, &snapshot) {
                                                    tracing::warn!("Failed to persist room snapshot for {current_topic_name}: {e}");
                                                }
                                            }
                                            let timestamp = current_millis();
                                            if let Err(e) = db::index_room_message(
                                                conn,
                                                &current_topic_name,
                                                &nick,
                                                &text,
                                                timestamp,
                                            ) {
                                                tracing::warn!("Failed to index room message in {current_topic_name}: {e}");
                                            }
                                            if let Err(e) = s.behaviour_mut().gossipsub.publish(topic.clone(), padded) {
                                                // e.g. no subscribed peers yet; they catch up via RoomSyncRequest.
                                                eprintln!("[AlterChat] room publish failed: {e:?}");
                                            }
                                            let _ = app_handle.emit("new-message", ChatMessage {
                                                peer_id: my_peer_id.clone(),
                                                sender: nick.clone(),
                                                text: text.clone(),
                                                timestamp,
                                                ttl,
                                                verified: true,
                                            });
                                          }
                                        }
                                    }
                                }
                            }
                            AppCommand::JoinChannel { name, password } => {
                                if let Some(conn) = &conn_opt {
                                    if let Some(s) = &mut swarm {
                                        // Open the stored room first. A wrong password must not
                                        // replace (and later overwrite) the saved history.
                                        let new_room = match db::load_room(conn, &name) {
                                            Ok(Some(bytes)) => match crdt::Room::load(name.clone(), &bytes, password.as_deref()) {
                                                Ok(r) => r,
                                                Err(_) => {
                                                    let _ = app_handle.emit("room-join-failed", name.clone());
                                                    continue;
                                                }
                                            },
                                            _ => crdt::Room::new(name.clone(), password.as_deref()),
                                        };
                                        let _ = s.behaviour_mut().gossipsub.unsubscribe(&topic);
                                        current_topic_name = name.clone();
                                        topic = gossipsub::IdentTopic::new(current_topic_name.clone());
                                        let _ = s.behaviour_mut().gossipsub.subscribe(&topic);
                                        room = new_room;

                                        if let Some(history) = room_history(&room) {
                                            let _ = app_handle.emit("chat-history", history);
                                        }
                                        let peers = s.connected_peers().take(ROOM_SYNC_FANOUT).cloned().collect::<Vec<_>>();
                                        for peer in peers {
                                            request_room_sync(s, &mut room, &peer);
                                        }
                                    }
                                }
                            }
                            AppCommand::SendFile { peer_id, offer, chunks } => {
                                if let Some(conn) = &conn_opt {
                                    if !room_action_allowed(
                                            conn,
                                            &current_topic_name,
                                            &my_peer_id,
                                            governance::Permission::SendFile,
                                        )
                                    {
                                        let _ = app_handle.emit("room-action-denied", "commands::media::send_file");
                                        continue;
                                    }
                                }
                                if let (Some(s), Ok(peer)) = (&mut swarm, peer_id.parse::<PeerId>()) {
                                    let max = conn_opt.as_ref().map(file_xfer::TransferSettings::load).unwrap_or_default().max_concurrent();
                                    let tid = offer.transfer_id.clone();
                                    if let Err(reason) = transfers.start_outgoing(peer, offer, chunks, max, &mut |p, r| s.behaviour_mut().request_response.send_request(&p, r)) {
                                        let _ = app_handle.emit("file-transfer-failed", file_xfer::FailedEvent { transfer_id: tid, peer_id, direction: "send", reason });
                                    }
                                }
                            }
                            AppCommand::FileDecision { transfer_id, accept } => {
                                if let Some(s) = &mut swarm {
                                    let mut send = |p: PeerId, r| s.behaviour_mut().request_response.send_request(&p, r);
                                    let notices = if accept {
                                        transfers.accept(&transfer_id, &mut send)
                                    } else {
                                        transfers.cancel(&transfer_id, "cancelled by user", &mut send)
                                    };
                                    file_xfer::dispatch(&app_handle, current_db_path.as_deref(), notices);
                                }
                            }
                            AppCommand::FileFinalized { transfer_id, peer, filename, size, result } => {
                                let (ok, reason) = match &result {
                                    Ok(path) => {
                                        let state = app_handle.state::<AppState>();
                                        state.received_files.lock().unwrap_or_else(|e| e.into_inner()).insert(transfer_id.clone(), path.clone());
                                        let _ = app_handle.emit("file-received", file_xfer::ReceivedEvent {
                                            transfer_id: transfer_id.clone(),
                                            peer_id: peer.to_string(),
                                            filename,
                                            path: path.to_string_lossy().into_owned(),
                                            size,
                                        });
                                        (true, String::new())
                                    }
                                    Err(e) => {
                                        let _ = app_handle.emit("file-transfer-failed", file_xfer::FailedEvent {
                                            transfer_id: transfer_id.clone(),
                                            peer_id: peer.to_string(),
                                            direction: "receive",
                                            reason: e.clone(),
                                        });
                                        (false, "verification or write failed".to_string())
                                    }
                                };
                                if let Some(s) = &mut swarm {
                                    let _ = s.behaviour_mut().request_response.send_request(
                                        &peer,
                                        alterchat_core::file_transfer::P2pRequest::FileFinished { transfer_id, ok, reason },
                                    );
                                }
                            }
                            AppCommand::SetBootstrap { addr } => {
                                if let Some(conn) = &conn_opt {
                                    if let Ok(multiaddr) = addr.trim().parse::<libp2p::Multiaddr>() {
                                        let _ = db::save_setting(conn, "bootstrap_addr", &multiaddr.to_string());
                                        if let Some(s) = &mut swarm {
                                            if alterchat_core::connect_uri::addr_allowed_in_mode(&multiaddr, &active_proxy_mode) {
                                                let _ = s.dial(multiaddr);
                                            }
                                        }
                                    }
                                }
                            }
                            AppCommand::SaveSettings { config } => {
                                if let Some(conn) = &conn_opt {
                                    let _ = save_full_config_to_db(conn, &config);
                                    // Runtime güncelle
                                    cover_traffic_enabled = config.cover_traffic;
                                    msg_delay_enabled = config.msg_delay;
                                    mdns_enabled = config.mdns_enabled;
                                    runtime_config = config;
                                }
                            }
                            // #4 Dağıtık revokasyon: davetiyeyi iptal et + Gossipsub'a yayınla
                            AppCommand::RevokeInviteGlobal { invite_id } => {
                                if let Some(conn) = &conn_opt {
                                    let _ = db::revoke_invite(conn, &invite_id);
                                    let _ = db::mark_invite_revoked(conn, &invite_id, &my_peer_id);
                                    let ann = current_keypair.as_ref().and_then(|kp| {
                                        alterchat_core::governance::create_revocation(kp, &invite_id, &current_topic_name).ok()
                                    });
                                    if let Some(bytes) = ann.and_then(|a| bincode::serialize(&a).ok()) {
                                        if let Some(s) = &mut swarm {
                                            let revoke_topic = gossipsub::IdentTopic::new(alterchat_core::governance::REVOCATION_TOPIC);
                                            let _ = s.behaviour_mut().gossipsub.publish(revoke_topic, bytes);
                                        }
                                    }
                                    // DHT'e de yayınla (#15)
                                    if let Some(s) = &mut swarm {
                                        if let Ok(ids) = db::list_revoked_invite_ids(conn) {
                                            let rev_key = alterchat_core::crypto::get_dht_revocation_key(&current_topic_name);
                                            if let Ok(ids_json) = serde_json::to_string(&ids) {
                                                let record = libp2p::kad::Record {
                                                    key: rev_key,
                                                    value: ids_json.into_bytes(),
                                                    publisher: None,
                                                    expires: None,
                                                };
                                                let _ = s.behaviour_mut().kademlia.put_record(record, libp2p::kad::Quorum::One);
                                            }
                                        }
                                    }
                                }
                            }
                            // #11 Anonim kanal: kalıcısız, rastgele oda ID
                            AppCommand::JoinAnonymousChannel { display_name } => {
                                use std::collections::hash_map::DefaultHasher;
                                use std::hash::{Hash, Hasher};
                                let mut h = DefaultHasher::new();
                                display_name.hash(&mut h);
                                alterchat_core::governance::now_ms().hash(&mut h);
                                let anon_room_id = format!("anon_{:016x}", h.finish());
                                current_topic_name = anon_room_id.clone();
                                topic = gossipsub::IdentTopic::new(&anon_room_id);
                                // Kalıcı olmayan oda — kayıt yok
                                room = alterchat_core::crdt::Room::new(anon_room_id.clone(), None);
                                if let Some(s) = &mut swarm {
                                    let _ = s.behaviour_mut().gossipsub.subscribe(&topic);
                                }
                                let _ = app_handle.emit("anonymous-channel-joined", anon_room_id);
                            }
                            // #15 Oda revokasyon listesini DHT'e yayınla
                            AppCommand::PublishRoomRevocations { room_id } => {
                                if let (Some(conn), Some(s)) = (&conn_opt, &mut swarm) {
                                    if let Ok(ids) = db::list_revoked_invite_ids(conn) {
                                        let rev_key = alterchat_core::crypto::get_dht_revocation_key(&room_id);
                                        if let Ok(ids_json) = serde_json::to_string(&ids) {
                                            let record = libp2p::kad::Record {
                                                key: rev_key,
                                                value: ids_json.into_bytes(),
                                                publisher: None,
                                                expires: None,
                                            };
                                            let _ = s.behaviour_mut().kademlia.put_record(record, libp2p::kad::Quorum::One);
                                        }
                                    }
                                }
                            }
                            AppCommand::AddFriend { peer_id, nickname, offline_pubkey, connect_addrs } => {
                                if let Some(conn) = &conn_opt {
                                    let _ = db::add_friend(conn, &peer_id, &nickname, offline_pubkey.as_deref());
                                    if let Ok(target_pid) = peer_id.parse::<PeerId>() {
                                        let ts = current_millis();
                                        for raw in connect_addrs {
                                            if let Ok(parsed) = raw.parse::<libp2p::Multiaddr>() {
                                                if let Ok(bound) = alterchat_core::connect_uri::validate_and_bind_multiaddr(parsed, target_pid) {
                                                    let _ = db::save_known_peer(conn, &peer_id, &bound.to_string(), ts);
                                                    if let Some(s) = &mut swarm {
                                                        s.behaviour_mut().kademlia.add_address(&target_pid, bound.clone());
                                                        if alterchat_core::connect_uri::addr_allowed_in_mode(&bound, &active_proxy_mode) {
                                                            let _ = s.dial(bound);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            AppCommand::RemoveFriend { peer_id } => {
                                if let Some(conn) = &conn_opt {
                                    let _ = db::remove_friend(conn, &peer_id);
                                }
                            }
                            AppCommand::SaveGroup { channel_name, password } => {
                                if let Some(conn) = &conn_opt {
                                    let _ = db::save_group(conn, &channel_name, password.as_deref());
                                    if let Some(keypair) = &current_keypair {
                                        let _ = ensure_default_room_governance(conn, &channel_name, keypair, &my_peer_id);
                                    }
                                }
                            }
                            AppCommand::RemoveGroup { channel_name } => {
                                if let Some(conn) = &conn_opt {
                                    let _ = db::remove_group(conn, &channel_name);
                                }
                            }
                            AppCommand::SendPrivateMessage { peer_id, text, sender_nick, ttl, use_onion } => {
                                // #17 Zaman-kör mesaj iletimi: sabit pencere içinde rastgele gecikme
                                if msg_delay_enabled {
                                    let delay = alterchat_core::traffic::time_blind_delay_ms();
                                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                                }
                                if let Some(conn) = &conn_opt {
                                    if let Some(s) = &mut swarm {
                                        if peer_id.parse::<PeerId>().is_ok() {
                                            let peer_settings = db::get_peer_settings(conn, &peer_id).ok();
                                            if peer_settings.as_ref().map(|p| p.blocked).unwrap_or(false) {
                                                let _ = app_handle.emit("private-message-blocked", peer_id.clone());
                                                continue;
                                            }
                                            if peer_settings.as_ref().map(|p| p.trust_level).unwrap_or(0) < runtime_config.min_trust_dm {
                                                let _ = app_handle.emit("private-message-blocked", peer_id.clone());
                                                continue;
                                            }
                                            let timestamp = current_millis();
                                            let friend_ok = db::get_friends(conn)
                                                .unwrap_or_default()
                                                .iter()
                                                .any(|f| f.peer_id == peer_id && !f.blocked);
                                            if !friend_ok || alterchat_core::dm::ed25519_public_from_peer_id(&peer_id).is_none() {
                                                // Not a (non-blocked) friend or not an Ed25519 peer id: no session possible.
                                                let _ = app_handle.emit("dm-requires-pubkey", peer_id.clone());
                                                continue;
                                            }
                                            let plaintext = alterchat_core::dm::DmPlaintext {
                                                sender_nick,
                                                text: text.clone(),
                                                timestamp,
                                                ttl,
                                                control: false,
                                            };
                                            // Queued in the encrypted outbox first; delivered directly, via
                                            // onion relays or the signed DHT mailbox (see dm_runtime.rs).
                                            let ctx = dm_runtime::DmCtx { app: &app_handle, offline_secret: &offline_secret_bytes };
                                            if dm_rt.send(conn, s, &ctx, &peer_id, plaintext, use_onion) {
                                                if let Err(e) = db::save_private_message(conn, &peer_id, true, &text, timestamp, ttl) {
                                                    tracing::warn!("Failed to persist outgoing private message for {peer_id}: {e}");
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            AppCommand::SendWebRtcSignal { peer_id, signal } => {
                                if let Some(conn) = &conn_opt {
                                    if !room_action_allowed(
                                        conn,
                                        &current_topic_name,
                                        &my_peer_id,
                                        governance::Permission::StartCall,
                                    ) {
                                        let _ = app_handle.emit("room-action-denied", "start_call");
                                        continue;
                                    }
                                }
                                if let Some(s) = &mut swarm {
                                    if let Ok(peer) = peer_id.parse::<PeerId>() {
                                        let _ = s.behaviour_mut().request_response.send_request(
                                            &peer,
                                            alterchat_core::file_transfer::P2pRequest::WebRtcSignal { signal },
                                        );
                                    }
                                }
                            }
                        },
                        Some(event) = (async {
                            if let Some(s) = &mut swarm {
                                Some(s.select_next_some().await)
                            } else {
                                libp2p::futures::future::pending().await
                            }
                        }) => {
                            if let (Some(n), Some(s)) = (&mut nat, &mut swarm) {
                                emit_nat_notices(&app_handle, n.on_swarm_event(s, &event, std::time::Instant::now()));
                            }
                            match event {
                            SwarmEvent::Behaviour(network::AlterChatBehaviourEvent::Gossipsub(gossipsub::Event::Message { propagation_source, message_id: _, message })) => {
                                if let Some(conn) = &conn_opt {
                                    // Revokasyon topic'i mi?
                                    let topic_str = message.topic.to_string();
                                    if topic_str == alterchat_core::governance::REVOCATION_TOPIC {
                                        if let Some(ann) = alterchat_core::governance::decode_revocation_bounded(&message.data) {
                                            // Only the signed issuer of a known invite may revoke it.
                                            let issuer_ok = db::get_invite_issuer(conn, &ann.invite_id)
                                                .ok()
                                                .flatten()
                                                .map(|issuer| issuer == ann.revoked_by)
                                                .unwrap_or(false);
                                            if !alterchat_core::governance::verify_revocation(&ann) || !issuer_ok {
                                                continue;
                                            }
                                            let _ = db::mark_invite_revoked(conn, &ann.invite_id, &ann.revoked_by);
                                            let _ = db::revoke_invite(conn, &ann.invite_id);
                                            let _ = app_handle.emit("invite-revoked-global", ann.invite_id.clone());
                                        }
                                    } else {
                                        let outcome = apply_room_payload(conn, &app_handle, &mut room, &current_topic_name, &message.data);
                                        // Out-of-order/missed changes: ask the forwarder for the gap.
                                        if outcome.is_some_and(|o| o.missing_deps) {
                                            if let Some(s) = &mut swarm {
                                                request_room_sync(s, &mut room, &propagation_source);
                                            }
                                        }
                                    }
                                }
                            }
                            SwarmEvent::Behaviour(network::AlterChatBehaviourEvent::RequestResponse(libp2p::request_response::Event::Message { peer, message, .. })) => {
                                match message {
                                    libp2p::request_response::Message::Request { request, channel, .. } => {
                                        if let Some(s) = &mut swarm {
                                            if let Some(conn) = &conn_opt {
                                                let peer_str = peer.to_string();
                                                let settings = db::get_peer_settings(conn, &peer_str).ok();
                                                if settings.as_ref().map(|p| p.blocked).unwrap_or(false)
                                                    || !peer_can_contact(conn, &peer_str, &runtime_config)
                                                {
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        rejection_for_request(&request),
                                                    );
                                                    continue;
                                                }
                                                let per_minute = settings
                                                    .as_ref()
                                                    .map(|p| p.rate_limit_per_minute)
                                                    .unwrap_or(runtime_config.rate_limit_per_minute);
                                                // Chunk pulls for our own offers are paced by the
                                                // recipient's window, not the request rate limit.
                                                let file_pull = matches!(&request, alterchat_core::file_transfer::P2pRequest::FileChunkRequest { transfer_id, .. } if transfers.is_outgoing_to(transfer_id, &peer));
                                                if !file_pull && !rate_limit_allows(&mut rate_buckets, &peer_str, per_minute) {
                                                    let _ = app_handle.emit("peer-rate-limited", peer_str);
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        rejection_for_request(&request),
                                                    );
                                                    continue;
                                                }
                                            }
                                            match request {
                                                alterchat_core::file_transfer::P2pRequest::File { .. } => {
                                                    // Whole-file requests cannot carry real files (1 MiB
                                                    // request limit) and bypass the accept prompt.
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::FileAck { success: false, message: "unsupported: use FileOffer".to_string() }
                                                    );
                                                }
                                                alterchat_core::file_transfer::P2pRequest::FileOffer { offer } => {
                                                    let tid = offer.transfer_id.clone();
                                                    let result = match &conn_opt {
                                                        Some(conn) => {
                                                            let settings = db::get_peer_settings(conn, &peer.to_string()).ok();
                                                            let storage = db::get_storage_settings(conn).ok();
                                                            let policy = file_xfer::OfferPolicy {
                                                                blocked: settings.as_ref().map(|p| p.blocked).unwrap_or(false),
                                                                trust_level: settings.as_ref().map(|p| p.trust_level).unwrap_or(0),
                                                                min_trust_file: runtime_config.min_trust_file,
                                                                quota_bytes: storage.map(|st| st.quota_mb.max(1)).unwrap_or(512).saturating_mul(1024 * 1024),
                                                                used_bytes: db::stored_chunk_bytes(conn).unwrap_or(0),
                                                                limits: file_xfer::TransferSettings::load(conn),
                                                            };
                                                            transfers.handle_offer(peer, offer, &offline_secret_bytes, &policy)
                                                        }
                                                        None => Err("not ready".to_string()),
                                                    };
                                                    let (success, message) = match result {
                                                        Ok(event) => {
                                                            let _ = app_handle.emit("file-offer", event);
                                                            (true, "awaiting user decision".to_string())
                                                        }
                                                        Err(reason) => {
                                                            tracing::info!("Rejected file offer from {peer}: {reason}");
                                                            (false, reason)
                                                        }
                                                    };
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::FileOfferAck { transfer_id: tid, success, message }
                                                    );
                                                }
                                                alterchat_core::file_transfer::P2pRequest::FileChunkRequest { transfer_id, index } => {
                                                    let (response, notice) = transfers.serve_chunk(peer, transfer_id, index);
                                                    let _ = s.behaviour_mut().request_response.send_response(channel, response);
                                                    file_xfer::dispatch(&app_handle, current_db_path.as_deref(), notice.into_iter().collect());
                                                }
                                                alterchat_core::file_transfer::P2pRequest::FileFinished { transfer_id, ok, reason } => {
                                                    let notices = transfers.handle_finished(peer, &transfer_id, ok, &reason);
                                                    file_xfer::dispatch(&app_handle, current_db_path.as_deref(), notices);
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::FileFinishedAck { success: true }
                                                    );
                                                }
                                                alterchat_core::file_transfer::P2pRequest::FileChunk { transfer_id, index, total: _, content_hash, data } => {
                                                    let mut allowed = true;
                                                    if let Some(conn) = &conn_opt {
                                                        if let Ok(settings) = db::get_peer_settings(conn, &peer.to_string()) {
                                                            if settings.blocked || settings.trust_level < db::load_setting(conn, "min_trust_file").ok().flatten().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0) {
                                                                allowed = false;
                                                            }
                                                        }
                                                    }
                                                    if !allowed {
                                                        let _ = s.behaviour_mut().request_response.send_response(
                                                            channel,
                                                            alterchat_core::file_transfer::P2pResponse::FileChunkAck { transfer_id: transfer_id.clone(), index, success: false }
                                                        );
                                                        continue;
                                                    }
                                                    let mut success = false;
                                                    // transfer_id comes from the remote peer and is used in a file
                                                    // name: only allow a strict charset to prevent path traversal.
                                                    if is_safe_transfer_id(&transfer_id) && storage::content_hash(&data) == content_hash {
                                                        if let Some(conn) = &conn_opt {
                                                            if let Ok(settings) = db::get_storage_settings(conn) {
                                                                let current = db::stored_chunk_bytes(conn).unwrap_or(0);
                                                                let quota = settings.quota_mb.max(1) * 1024 * 1024;
                                                                if current + data.len() as i64 <= quota {
                                                                    if let Some(db_path) = &current_db_path {
                                                                        let root = storage_root_for_db(db_path);
                                                                        let _ = std::fs::create_dir_all(&root);
                                                                        let chunk_path = root.join(format!("{}-{}.chunk", transfer_id, index));
                                                                        if std::fs::write(&chunk_path, &data).is_ok() {
                                                                            let expires_at = Some(current_millis() + settings.retention_days.max(1) * 24 * 60 * 60 * 1000);
                                                                            success = db::save_stored_chunk(
                                                                                conn,
                                                                                &content_hash,
                                                                                &transfer_id,
                                                                                index,
                                                                                &chunk_path.to_string_lossy(),
                                                                                data.len(),
                                                                                expires_at,
                                                                            ).is_ok();
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    let _ = app_handle.emit("file-chunk-received", (transfer_id.clone(), index, data.len()));
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::FileChunkAck { transfer_id, index, success }
                                                    );
                                                }
                                                alterchat_core::file_transfer::P2pRequest::WebRtcSignal { signal } => {
                                                    let ok = signal.len() <= MAX_WEBRTC_SIGNAL_BYTES;
                                                    if ok {
                                                        #[derive(serde::Serialize, Clone)]
                                                        struct SignalPayload {
                                                            peer_id: String,
                                                            signal: String,
                                                        }
                                                        let _ = app_handle.emit("webrtc-signal", SignalPayload {
                                                            peer_id: peer.to_string(),
                                                            signal,
                                                        });
                                                    }
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::WebRtcAck { success: ok }
                                                    );
                                                }
                                                alterchat_core::file_transfer::P2pRequest::PrivateMessage { text, sender_nick, timestamp, ttl, pow_token } => {
                                                    if !conn_opt.as_ref().map(legacy_dm_allowed).unwrap_or(false) {
                                                        tracing::warn!("Rejected legacy plaintext DM from peer {peer} (opt-in disabled)");
                                                        let _ = s.behaviour_mut().request_response.send_response(
                                                            channel,
                                                            alterchat_core::file_transfer::P2pResponse::PrivateMessageAck { success: false }
                                                        );
                                                        continue;
                                                    }
                                                    tracing::warn!("Received legacy plaintext DM from peer {peer}; this path is deprecated.");
                                                    if let Some(conn) = &conn_opt {
                                                        let friends = db::get_friends(conn).unwrap_or_default();
                                                        let is_friend = friends.iter().any(|f| f.peer_id == peer.to_string());
                                                        if !is_friend {
                                                            let valid_pow = pow_token.map(|t| t.verify(&my_peer_id, 16, 300)).unwrap_or(false);
                                                            if !valid_pow {
                                                                // #16 PoW ban: başarısız PoW sayacı artır
                                                                let should_ban = pow_ban.record_failure(&peer.to_string(), POW_BAN_THRESHOLD);
                                                                let _ = app_handle.emit("peer-blocked-pow", peer.to_string());
                                                                if should_ban {
                                                                    // Kademlia'dan peer'ı çıkar (ağ seviyesi ban)
                                                                    s.behaviour_mut().kademlia.remove_peer(&peer);
                                                                    let _ = app_handle.emit("peer-network-banned", peer.to_string());
                                                                }
                                                                let _ = s.behaviour_mut().request_response.send_response(
                                                                    channel,
                                                                    alterchat_core::file_transfer::P2pResponse::PrivateMessageAck { success: false }
                                                                );
                                                                continue;
                                                            }
                                                        }

                                                        if let Ok(settings) = db::get_peer_settings(conn, &peer.to_string()) {
                                                            if settings.blocked || settings.trust_level < db::load_setting(conn, "min_trust_dm").ok().flatten().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0) {
                                                                let _ = app_handle.emit("private-message-blocked", peer.to_string());
                                                                let _ = s.behaviour_mut().request_response.send_response(
                                                                    channel,
                                                                    alterchat_core::file_transfer::P2pResponse::PrivateMessageAck { success: false }
                                                                );
                                                                continue;
                                                            }
                                                        }
                                                        let _ = db::save_private_message(conn, &peer.to_string(), false, &text, timestamp, ttl);

                                                        #[derive(serde::Serialize, Clone)]
                                                        struct PmPayload {
                                                            peer_id: String,
                                                            sender_nick: String,
                                                            text: String,
                                                            timestamp: i64,
                                                            ttl: Option<i64>,
                                                        }
                                                        let _ = app_handle.emit("new-private-message", PmPayload {
                                                            peer_id: peer.to_string(),
                                                            sender_nick,
                                                            text,
                                                            timestamp,
                                                            ttl,
                                                        });
                                                    }

                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::PrivateMessageAck { success: true }
                                                    );
                                                }
                                                alterchat_core::file_transfer::P2pRequest::RatchetPrivateMessage { envelope, sender_nick, timestamp, ttl } => {
                                                    if !conn_opt.as_ref().map(legacy_dm_allowed).unwrap_or(false) {
                                                        tracing::warn!("Rejected legacy RatchetPrivateMessage from peer {peer} (opt-in disabled)");
                                                        let _ = s.behaviour_mut().request_response.send_response(
                                                            channel,
                                                            alterchat_core::file_transfer::P2pResponse::RatchetPrivateMessageAck { success: false }
                                                        );
                                                        continue;
                                                    }
                                                    let mut success = false;
                                                    if let Some(conn) = &conn_opt {
                                                        let peer_id = peer.to_string();
                                                        let friends = db::get_friends(conn).unwrap_or_default();
                                                        if let Some(friend) = friends.iter().find(|f| f.peer_id == peer_id && !f.blocked) {
                                                            if let Some(pubkey_hex) = &friend.offline_pubkey {
                                                                if let Some(pk) = decode_x25519_hex(pubkey_hex) {
                                                                    if let Some(envelope) = alterchat_core::dm::decode_bounded::<alterchat_core::crypto::RatchetEnvelope>(&envelope, alterchat_core::dm::MAX_DM_WIRE_BYTES) {
                                                                        let mut ratchet_state = load_or_init_ratchet_state(
                                                                            conn,
                                                                            &peer_id,
                                                                            &my_peer_id,
                                                                            &offline_secret_bytes,
                                                                            &pk,
                                                                        );
                                                                        if let Ok(plaintext) = alterchat_core::crypto::ratchet_decrypt(&mut ratchet_state, &envelope) {
                                                                            if let Ok(text) = String::from_utf8(plaintext) {
                                                                                let _ = db::save_private_message(conn, &peer_id, false, &text, timestamp, ttl);
                                                                                save_ratchet_state(conn, &peer_id, &ratchet_state);

                                                                                #[derive(serde::Serialize, Clone)]
                                                                                struct PmPayload {
                                                                                    peer_id: String,
                                                                                    sender_nick: String,
                                                                                    text: String,
                                                                                    timestamp: i64,
                                                                                    ttl: Option<i64>,
                                                                                }
                                                                                let _ = app_handle.emit("new-private-message", PmPayload {
                                                                                    peer_id,
                                                                                    sender_nick,
                                                                                    text,
                                                                                    timestamp,
                                                                                    ttl,
                                                                                });
                                                                                success = true;
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }

                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::RatchetPrivateMessageAck { success }
                                                    );
                                                }
                                                alterchat_core::file_transfer::P2pRequest::X3dhDm { message } => {
                                                    let peer_str = peer.to_string();
                                                    match &conn_opt {
                                                        Some(conn) => {
                                                            let ctx = dm_runtime::DmCtx { app: &app_handle, offline_secret: &offline_secret_bytes };
                                                            let processed = dm_rt.on_dm_request(conn, &ctx, &peer_str, &message);
                                                            let _ = s.behaviour_mut().request_response.send_response(channel, processed.response());
                                                            if processed.flush {
                                                                dm_rt.flush_peer(conn, s, &ctx, &peer_str, false);
                                                            }
                                                        }
                                                        None => {
                                                            let _ = s.behaviour_mut().request_response.send_response(
                                                                channel,
                                                                alterchat_core::file_transfer::P2pResponse::X3dhDmAck { success: false, reset_session: false },
                                                            );
                                                        }
                                                    }
                                                }
                                                alterchat_core::file_transfer::P2pRequest::GetPrekeyBundle => {
                                                    let response = match &conn_opt {
                                                        Some(conn) => dm_rt.bundle_response(conn),
                                                        None => alterchat_core::file_transfer::P2pResponse::PrekeyBundle { bundle: None },
                                                    };
                                                    let _ = s.behaviour_mut().request_response.send_response(channel, response);
                                                }
                                                alterchat_core::file_transfer::P2pRequest::CapabilityAnnouncement { peer_id, storage_node, relay_node, dht_server, media_relay, capacity_score, protocol_versions } => {
                                                    // Bind capability announcements to the Noise-authenticated sender and bound versions.
                                                    let peer_matches = peer_id == peer.to_string();
                                                    let versions_ok = protocol_versions.len() <= 16
                                                        && protocol_versions.iter().all(|v| v.len() <= 64);
                                                    let accepted = peer_matches && versions_ok;
                                                    if accepted {
                                                        #[derive(serde::Serialize, Clone)]
                                                        struct CapabilityPayload {
                                                            peer_id: String,
                                                            capacity_score: u32,
                                                        }
                                                        if let Some(conn) = &conn_opt {
                                                            let _ = db::save_capability(conn, &peer_id, storage_node, relay_node, dht_server, media_relay, capacity_score, &protocol_versions);
                                                        }
                                                        let _ = app_handle.emit("peer-capability", CapabilityPayload { peer_id, capacity_score });
                                                    }
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::CapabilityAck { success: accepted }
                                                    );
                                                }
                                                alterchat_core::file_transfer::P2pRequest::OnionForward { packet } => {
                                                    let packet_ok = (packet.len() as u64) <= alterchat_core::onion::MAX_ONION_BYTES;
                                                    let _ = app_handle.emit("onion-packet-received", (peer.to_string(), packet.len()));
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::OnionAck { success: packet_ok }
                                                    );

                                                    // Attempt to peel the onion with bounded deserialization
                                                    if let Some(onion_packet) = alterchat_core::dm::decode_bounded::<alterchat_core::onion::OnionPacket>(&packet, alterchat_core::onion::MAX_ONION_BYTES) {
                                                        if let Ok(layer) = alterchat_core::onion::peel_onion(&offline_secret_bytes, &onion_packet) {
                                                            if let Some(next_hop) = layer.next_hop {
                                                                if let Some(inner) = layer.inner_packet {
                                                                    if let Ok(next_peer) = std::str::FromStr::from_str(&next_hop) {
                                                                        // Prevent self-loops and immediate ping-pong reflection.
                                                                        let not_self = next_hop != my_peer_id;
                                                                        let not_sender = next_peer != peer;
                                                                        if not_self && not_sender {
                                                                            if let Ok(inner_bytes) = bincode::serialize(&inner) {
                                                                                let _ = app_handle.emit("onion-forwarding", (peer.to_string(), next_hop.clone()));
                                                                                s.behaviour_mut().request_response.send_request(
                                                                                    &next_peer,
                                                                                    alterchat_core::file_transfer::P2pRequest::OnionForward { packet: inner_bytes }
                                                                                );
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            } else if let Some(payload) = layer.payload {
                                                                // It's for us! Bounded decoding of the sealed request.
                                                                if let Ok((sender_pubkey, sender_peer_id, req)) = alterchat_core::onion::open_sealed_request(&offline_secret_bytes, &payload) {
                                                                    {
                                                                        {
                                                                            if let (alterchat_core::file_transfer::P2pRequest::X3dhDm { message }, Some(conn)) = (&req, &conn_opt) {
                                                                                // Same DM path as a direct X3dhDm; the sealed-sender key
                                                                                // must equal the claimed friend's stored offline key.
                                                                                let ctx = dm_runtime::DmCtx { app: &app_handle, offline_secret: &offline_secret_bytes };
                                                                                dm_runtime::onion_final_hop(&mut dm_rt, conn, s, &ctx, sender_pubkey, &sender_peer_id, message);
                                                                            } else if let (alterchat_core::file_transfer::P2pRequest::RatchetPrivateMessage { envelope, sender_nick, timestamp, ttl }, Some(conn)) = (req, &conn_opt) {
                                                                                {
                                                                                    let peer_id = sender_peer_id;
                                                                                    let friends = db::get_friends(conn).unwrap_or_default();
                                                                                    if let Some(friend) = friends.iter().find(|f| f.peer_id == peer_id && !f.blocked) {
                                                                                        if let Some(pubkey_hex) = &friend.offline_pubkey {
                                                                                            // The claimed sender id is inside the envelope: only accept it
                                                                                            // if the envelope was sealed with that friend's stored key.
                                                                                            if let Some(pk) = decode_x25519_hex(pubkey_hex).filter(|pk| *pk == sender_pubkey) {
                                                                                                if let Some(envelope) = alterchat_core::dm::decode_bounded::<alterchat_core::crypto::RatchetEnvelope>(&envelope, alterchat_core::dm::MAX_DM_WIRE_BYTES) {
                                                                                                    let mut ratchet_state = load_or_init_ratchet_state(conn, &peer_id, &my_peer_id, &offline_secret_bytes, &pk);
                                                                                                    if let Ok(plaintext) = alterchat_core::crypto::ratchet_decrypt(&mut ratchet_state, &envelope) {
                                                                                                        if let Ok(text) = String::from_utf8(plaintext) {
                                                                                                            let _ = db::save_private_message(conn, &peer_id, false, &text, timestamp, ttl);
                                                                                                            save_ratchet_state(conn, &peer_id, &ratchet_state);
                                                                                                            #[derive(serde::Serialize, Clone)]
                                                                                                            struct PmPayload { peer_id: String, sender_nick: String, text: String, timestamp: i64, ttl: Option<i64> }
                                                                                                            let _ = app_handle.emit("new-private-message", PmPayload { peer_id, sender_nick, text, timestamp, ttl });
                                                                                                        }
                                                                                                    }
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        } else {
                                                            let _ = app_handle.emit("onion-peel-failed", peer.to_string());
                                                        }
                                                    }
                                                }
                                                alterchat_core::file_transfer::P2pRequest::PluginEvent { plugin_id, event_json } => {
                                                    let ok = plugin_id.len() <= 128 && event_json.len() <= MAX_PLUGIN_EVENT_BYTES;
                                                    if ok {
                                                        let _ = app_handle.emit("plugin-event", (plugin_id, event_json));
                                                    }
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::PluginEventAck { success: ok }
                                                    );
                                                }
                                                alterchat_core::file_transfer::P2pRequest::PowChallenge { challenge_id, difficulty_bits: _, nonce: _ } => {
                                                    let _ = app_handle.emit("pow-challenge", challenge_id);
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::PowAck { success: true }
                                                    );
                                                }
                                                alterchat_core::file_transfer::P2pRequest::PowSolution { challenge_id, solution: _ } => {
                                                    let _ = app_handle.emit("pow-solution", challenge_id);
                                                    let _ = s.behaviour_mut().request_response.send_response(
                                                        channel,
                                                        alterchat_core::file_transfer::P2pResponse::PowAck { success: true }
                                                    );
                                                }
                                                alterchat_core::file_transfer::P2pRequest::RoomSyncRequest { room_tag, heads } => {
                                                    // Unknown room or bad request -> empty response.
                                                    let mut response = alterchat_core::file_transfer::P2pResponse::RoomSyncResponse { payload: Vec::new(), more: false };
                                                    if room_tag.len() == 32 && heads.len() <= crdt::MAX_SYNC_HEADS && room_tag == room.sync_tag() {
                                                        if let Ok(chunk) = room.sync_response(&heads) {
                                                            let payload = if chunk.payload.is_empty() {
                                                                Vec::new()
                                                            } else {
                                                                alterchat_core::traffic::pad_message(&chunk.payload)
                                                            };
                                                            response = alterchat_core::file_transfer::P2pResponse::RoomSyncResponse { payload, more: chunk.more };
                                                            // The requester has changes we lack: pull them too.
                                                            if chunk.requester_ahead {
                                                                request_room_sync(s, &mut room, &peer);
                                                            }
                                                        }
                                                    }
                                                    let _ = s.behaviour_mut().request_response.send_response(channel, response);
                                                }
                                            }
                                        }
                                    }
                                    libp2p::request_response::Message::Response { request_id, response } => {
                                        match response {
                                            alterchat_core::file_transfer::P2pResponse::RoomSyncResponse { payload, more } => {
                                                    // Padded size is bounded by MAX_PAYLOAD_BYTES plus one padding block.
                                                    if !payload.is_empty() && payload.len() <= crdt::MAX_PAYLOAD_BYTES + 1024 {
                                                        if let Some(conn) = &conn_opt {
                                                            let outcome = apply_room_payload(conn, &app_handle, &mut room, &current_topic_name, &payload);
                                                            // Continue chunked catch-up only while making progress.
                                                            if more && outcome.is_some_and(|o| o.changed) {
                                                                if let Some(s) = &mut swarm {
                                                                    request_room_sync(s, &mut room, &peer);
                                                                }
                                                            }
                                                        }
                                                    }
                                            }
                                            dm_resp @ (alterchat_core::file_transfer::P2pResponse::X3dhDmAck { .. }
                                            | alterchat_core::file_transfer::P2pResponse::PrekeyBundle { .. }
                                            | alterchat_core::file_transfer::P2pResponse::OnionAck { .. }) => {
                                                if let (Some(conn), Some(s)) = (&conn_opt, &mut swarm) {
                                                    let ctx = dm_runtime::DmCtx { app: &app_handle, offline_secret: &offline_secret_bytes };
                                                    dm_rt.on_response(conn, s, &ctx, request_id, dm_resp);
                                                }
                                            }
                                            other => {
                                                if let Some(s) = &mut swarm {
                                                    let notices = transfers.on_response(peer, request_id, other, &mut |p, r| s.behaviour_mut().request_response.send_request(&p, r));
                                                    file_xfer::dispatch(&app_handle, current_db_path.as_deref(), notices);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            SwarmEvent::Behaviour(network::AlterChatBehaviourEvent::RequestResponse(libp2p::request_response::Event::OutboundFailure { request_id, .. })) => {
                                if let Some(s) = &mut swarm {
                                    let notices = transfers.on_outbound_failure(request_id, &mut |p, r| s.behaviour_mut().request_response.send_request(&p, r));
                                    file_xfer::dispatch(&app_handle, current_db_path.as_deref(), notices);
                                    if let Some(conn) = &conn_opt {
                                        dm_rt.on_outbound_failure(conn, s, request_id);
                                    }
                                }
                            }
                            SwarmEvent::Behaviour(network::AlterChatBehaviourEvent::Mdns(mdns::Event::Discovered(list))) => {
                                if mdns_enabled {
                                if let Some(s) = &mut swarm {
                                    for (peer_id, _) in list {
                                        s.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
                                        let _ = app_handle.emit("peer-discovered", peer_id.to_string());
                                    }
                                }
                                }
                            }
                            SwarmEvent::Behaviour(network::AlterChatBehaviourEvent::Mdns(mdns::Event::Expired(list))) => {
                                if mdns_enabled {
                                if let Some(s) = &mut swarm {
                                    for (peer_id, _) in list {
                                        s.behaviour_mut().gossipsub.remove_explicit_peer(&peer_id);
                                        let _ = app_handle.emit("peer-expired", peer_id.to_string());
                                    }
                                }
                                }
                            }
                            SwarmEvent::Behaviour(network::AlterChatBehaviourEvent::Identify(libp2p::identify::Event::Received { peer_id, info, .. })) => {
                                if let Some(s) = &mut swarm {
                                    for addr in &info.listen_addrs {
                                        if is_persistable_peer_addr(addr) {
                                            s.behaviour_mut().kademlia.add_address(&peer_id, addr.clone());
                                            // PEX: peer adresini SQLite'a kaydet (gelecek oturumlar için)
                                            if let Some(conn) = &conn_opt {
                                                if let Ok(bound) = alterchat_core::connect_uri::validate_and_bind_multiaddr(addr.clone(), peer_id) {
                                                    let ts = current_millis();
                                                    if let Err(e) = db::save_known_peer(conn, &peer_id.to_string(), &bound.to_string(), ts) {
                                                        tracing::warn!("Failed to persist known peer {peer_id}: {e}");
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    let _ = s.behaviour_mut().kademlia.bootstrap();
                                }
                            }
                            SwarmEvent::Behaviour(network::AlterChatBehaviourEvent::Kademlia(libp2p::kad::Event::OutboundQueryProgressed {
                                id,
                                result: libp2p::kad::QueryResult::GetRecord(Ok(libp2p::kad::GetRecordOk::FoundRecord(peer_record))),
                                ..
                            })) => {
                                // Signed address records of friends (direct + relay circuits).
                                if let (Some(n), Some(s)) = (&mut nat, &mut swarm) {
                                    if n.on_record(s, &peer_record.record) {
                                        continue;
                                    }
                                }
                                // Prekey bundles and signed (recipient, sender) mailbox records;
                                // everything is verified before use (see dm_runtime.rs).
                                if let (Some(conn), Some(s)) = (&conn_opt, &mut swarm) {
                                    let ctx = dm_runtime::DmCtx { app: &app_handle, offline_secret: &offline_secret_bytes };
                                    dm_rt.on_record(conn, s, &ctx, id, &peer_record.record);
                                }
                            }
                            SwarmEvent::Behaviour(network::AlterChatBehaviourEvent::Kademlia(libp2p::kad::Event::InboundRequest { request })) => {
                                // Record filtering is enabled: validate mailbox records before storing.
                                if let Some(s) = &mut swarm {
                                    alterchat_core::mailbox::store_filtered_inbound(&mut s.behaviour_mut().kademlia, request, current_millis() as u64);
                                }
                            }
                            SwarmEvent::NewListenAddr { address, .. } => {
                                if alterchat_core::libp2p_community_tor::is_onion_multiaddr(&address) {
                                    let full_onion = format!("{address}/p2p/{my_peer_id}");
                                    {
                                        let state = app_handle.state::<AppState>();
                                        *state.onion_addr.lock().await = Some(full_onion.clone());
                                    }
                                    let full_uri = alterchat_core::connect_uri::format_connect_uri(
                                        &my_peer_id,
                                        if my_offline_pubkey.is_empty() {
                                            None
                                        } else {
                                            Some(my_offline_pubkey.as_str())
                                        },
                                        &[full_onion],
                                    );
                                    let _ = app_handle.emit("onion-ready", full_uri);
                                }
                            }
                            SwarmEvent::ConnectionEstablished { peer_id, num_established, .. } => {
                                if let (Some(conn), Some(s)) = (&conn_opt, &mut swarm) {
                                    let ctx = dm_runtime::DmCtx { app: &app_handle, offline_secret: &offline_secret_bytes };
                                    dm_rt.on_connected(conn, s, &ctx, &peer_id);
                                }
                                // Room catch-up and revocation sync once per newly connected peer.
                                if num_established.get() == 1 {
                                    if let Some(s) = &mut swarm {
                                        request_room_sync(s, &mut room, &peer_id);
                                        let rev_key = alterchat_core::crypto::get_dht_revocation_key(&current_topic_name);
                                        if let Some(conn) = &conn_opt {
                                            if let Ok(ids) = db::list_revoked_invite_ids(conn) {
                                                if !ids.is_empty() {
                                                    if let Ok(ids_json) = serde_json::to_string(&ids) {
                                                        let record = libp2p::kad::Record {
                                                            key: rev_key.clone(),
                                                            value: ids_json.into_bytes(),
                                                            publisher: None,
                                                            expires: None,
                                                        };
                                                        let _ = s.behaviour_mut().kademlia.put_record(record, libp2p::kad::Quorum::One);
                                                    }
                                                }
                                            }
                                        }
                                        let _ = s.behaviour_mut().kademlia.get_record(rev_key);
                                    }
                                }
                            }
                            SwarmEvent::Behaviour(network::AlterChatBehaviourEvent::Upnp(
                                libp2p::upnp::Event::NewExternalAddr { external_addr, .. },
                            )) => {
                                tracing::info!("UPnP mapped external address: {external_addr}");
                            }
                            _ => {}
                        }
                        }
                    }
                }
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app_handle, event| {
            if matches!(
                event,
                tauri::RunEvent::Exit | tauri::RunEvent::ExitRequested { .. }
            ) {
                if let Some(state) = app_handle.try_state::<AppState>() {
                    if let Ok(mut guard) = state.db_key.try_lock() {
                        if let Some(mut k) = guard.take() {
                            zeroize::Zeroize::zeroize(&mut k);
                        }
                    }
                }
                profile::cleanup_amnesic_dirs();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_profile_paths_handles_whole_and_db_only_wipe() {
        let base = std::env::temp_dir().join(format!("alterchat-wipe-{}", std::process::id()));
        let tor_dir = base.join("tor");
        let storage_dir = base.join("storage");
        std::fs::create_dir_all(&tor_dir).unwrap();
        std::fs::create_dir_all(&storage_dir).unwrap();
        let db = base.join("profile.db");
        let keypair = base.join("keypair.bin");
        let salt = base.join("db.salt");
        std::fs::write(&db, b"dbdata").unwrap();
        std::fs::write(&keypair, b"kpdata").unwrap();
        std::fs::write(&salt, b"saltdata").unwrap();
        std::fs::write(tor_dir.join("hs.key"), b"onion").unwrap();

        let db_str = db.to_string_lossy().into_owned();
        let whole = active_profile_paths(Some(&db_str), true);
        assert_eq!(whole, vec![base.clone()]);

        let msg_only = active_profile_paths(Some(&db_str), false);
        assert!(msg_only.contains(&db));
        assert!(msg_only.contains(&storage_dir));
        assert!(!msg_only.contains(&keypair));
        assert!(!msg_only.contains(&salt));

        for p in msg_only {
            wipe_path(&p);
        }
        assert!(!db.exists());
        assert!(
            keypair.exists(),
            "message_db_only must preserve keypair.bin"
        );
        assert!(salt.exists(), "message_db_only must preserve db.salt");

        wipe_path(&base);
        assert!(!base.exists(), "whole profile wipe must remove tor dir too");
    }

    #[test]
    fn rate_limiter_enforces_limit_and_caps_tracked_peers() {
        let mut buckets: HashMap<String, VecDeque<i64>> = HashMap::new();
        assert!(rate_limit_allows(&mut buckets, "peer-1", 2));
        assert!(rate_limit_allows(&mut buckets, "peer-1", 2));
        assert!(!rate_limit_allows(&mut buckets, "peer-1", 2));

        for i in 0..=MAX_RATE_BUCKETS {
            let _ = rate_limit_allows(&mut buckets, &format!("sybil-{i}"), 5);
        }
        assert!(buckets.len() <= MAX_RATE_BUCKETS);
    }

    #[test]
    fn persistable_peer_addr_skips_loopback_and_keeps_onion_and_public() {
        assert!(is_persistable_peer_addr(
            &"/dns/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion/tcp/4001"
                .parse()
                .unwrap()
        ));
        assert!(is_persistable_peer_addr(
            &"/ip4/203.0.113.10/tcp/4001".parse().unwrap()
        ));
        assert!(!is_persistable_peer_addr(
            &"/ip4/127.0.0.1/tcp/4001".parse().unwrap()
        ));
        assert!(!is_persistable_peer_addr(
            &"/ip4/0.0.0.0/tcp/4001".parse().unwrap()
        ));
        assert!(!is_persistable_peer_addr(
            &"/ip6/::1/tcp/4001".parse().unwrap()
        ));
    }

    #[test]
    fn legacy_dm_disabled_by_default_and_opt_in_enabled() {
        let conn = db::init_db(":memory:", "test-key").unwrap();
        assert!(!legacy_dm_allowed(&conn));
        db::save_setting(&conn, "allow_legacy_plaintext_dm", "false").unwrap();
        assert!(!legacy_dm_allowed(&conn));
        db::save_setting(&conn, "allow_legacy_plaintext_dm", "true").unwrap();
        assert!(legacy_dm_allowed(&conn));
    }
}
