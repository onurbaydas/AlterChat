use crate::*;

#[tauri::command]
pub async fn get_settings(state: tauri::State<'_, AppState>) -> Result<FullConfig, String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;

    let mut config = load_full_config(&conn);
    let pubkey_guard = state.offline_pubkey.lock().await;
    if let Some(pubkey) = pubkey_guard.clone() {
        config.offline_pubkey = Some(pubkey);
    }
    Ok(config)
}

#[tauri::command]
pub async fn get_full_config(state: tauri::State<'_, AppState>) -> Result<FullConfig, String> {
    get_settings(state).await
}

// Tauri maps each field of the settings form to a named command argument.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn save_settings(
    nick: String,
    bootstrap_ip: String,
    bootstrap_addrs: Option<Vec<String>>,
    tor_enabled: bool,
    proxy_mode: String,
    proxy_addr: String,
    mdns_enabled: Option<bool>,
    dht_server_mode: Option<bool>,
    relay_enabled: Option<bool>,
    transport_preference: Option<String>,
    relay_fallback_enabled: Option<bool>,
    publish_capabilities: Option<bool>,
    cover_traffic: bool,
    msg_delay: bool,
    local_notifications: Option<bool>,
    unknown_peer_policy: Option<String>,
    min_trust_dm: Option<i64>,
    min_trust_file: Option<i64>,
    min_trust_invite: Option<i64>,
    default_ttl: Option<i64>,
    persistence_enabled: Option<bool>,
    invite_only_default: Option<bool>,
    proof_of_work_enabled: Option<bool>,
    rate_limit_per_minute: Option<i64>,
    storage_node_enabled: Option<bool>,
    storage_quota_mb: Option<i64>,
    storage_retention_days: Option<i64>,
    sfu_threshold: Option<i64>,
    preferred_sfu_peer: Option<String>,
    accept_relay: Option<bool>,
    experimental_media_e2ee: Option<bool>,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let mut config = FullConfig {
        nick,
        ..Default::default()
    };
    config.bootstrap_ip = bootstrap_ip.clone();
    config.bootstrap_addrs = bootstrap_addrs.unwrap_or_else(|| {
        if bootstrap_ip.trim().is_empty() {
            Vec::new()
        } else {
            vec![bootstrap_ip]
        }
    });
    config.tor_enabled = tor_enabled;
    config.proxy_mode = proxy_mode;
    config.proxy_addr = proxy_addr;
    config.mdns_enabled = mdns_enabled.unwrap_or(true);
    config.dht_server_mode = dht_server_mode.unwrap_or(false);
    config.relay_enabled = relay_enabled.unwrap_or(false);
    config.transport_preference = transport_preference.unwrap_or_else(|| "tcp".to_string());
    config.relay_fallback_enabled = relay_fallback_enabled.unwrap_or(true);
    config.publish_capabilities = publish_capabilities.unwrap_or(true);
    config.cover_traffic = cover_traffic;
    config.msg_delay = msg_delay;
    config.local_notifications = local_notifications.unwrap_or(true);
    config.unknown_peer_policy = unknown_peer_policy.unwrap_or_else(|| "request-only".to_string());
    config.min_trust_dm = min_trust_dm.unwrap_or(0);
    config.min_trust_file = min_trust_file.unwrap_or(0);
    config.min_trust_invite = min_trust_invite.unwrap_or(0);
    config.default_ttl = default_ttl;
    config.persistence_enabled = persistence_enabled.unwrap_or(true);
    config.invite_only_default = invite_only_default.unwrap_or(false);
    config.proof_of_work_enabled = proof_of_work_enabled.unwrap_or(false);
    config.rate_limit_per_minute = rate_limit_per_minute.unwrap_or(30);
    config.storage_node_enabled = storage_node_enabled.unwrap_or(false);
    config.storage_quota_mb = storage_quota_mb.unwrap_or(512);
    config.storage_retention_days = storage_retention_days.unwrap_or(7);
    config.sfu_threshold = sfu_threshold.unwrap_or(6);
    config.preferred_sfu_peer = preferred_sfu_peer.unwrap_or_default();
    config.accept_relay = accept_relay.unwrap_or(false);
    config.experimental_media_e2ee = experimental_media_e2ee.unwrap_or(false);
    state
        .tx
        .send(AppCommand::SaveSettings { config })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub async fn save_full_config(
    config: FullConfig,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    state
        .tx
        .send(AppCommand::SaveSettings { config })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub async fn set_bootstrap_addr(
    addr: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    state
        .tx
        .send(AppCommand::SetBootstrap { addr })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub async fn export_profile_config(state: tauri::State<'_, AppState>) -> Result<String, String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;

    let mut config = load_full_config(&conn);
    let pubkey_guard = state.offline_pubkey.lock().await;
    if let Some(pubkey) = pubkey_guard.clone() {
        config.offline_pubkey = Some(pubkey);
    }

    let export = ProfileConfigExport {
        app: config,
        raw_settings: db::export_settings(&conn).map_err(|e| e.to_string())?,
    };
    serde_json::to_string_pretty(&export).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn import_profile_config(
    json: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let export: ProfileConfigExport = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    save_full_config_to_db(&conn, &export.app)
}

#[tauri::command]
pub async fn get_capacity_score() -> Result<u32, String> {
    use sysinfo::System;
    let mut sys = System::new_all().map_err(|e| e.to_string())?;
    sys.refresh_all();

    // Simple heuristic: Total Memory (GB) * 10 + CPU Cores * 50
    let mem_gb = sys.total_memory() / 1024 / 1024;
    let cores = sys.cpus().len() as u64;

    let score = (mem_gb * 10) + (cores * 50);
    Ok(score as u32)
}

// ─── #5 Safety Numbers ───────────────────────────────────────────────────────

/// İki peer'ın pubkey'lerinden Signal tarzı 60-haneli güvenlik numarası türetir.
/// Her iki tarafta aynı sonuç üretilir; kullanıcı sesli/görüntülü doğrulama yapabilir.
#[tauri::command]
pub async fn get_safety_number(
    peer_pubkey_hex: String,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let my_pubkey_hex = state
        .offline_pubkey
        .lock()
        .await
        .clone()
        .ok_or("Not logged in")?;
    let my_bytes = hex::decode(&my_pubkey_hex).map_err(|e| e.to_string())?;
    let peer_bytes = hex::decode(&peer_pubkey_hex).map_err(|e| e.to_string())?;
    if my_bytes.len() != 32 || peer_bytes.len() != 32 {
        return Err("Invalid pubkey length".to_string());
    }
    let my_arr: [u8; 32] = my_bytes
        .try_into()
        .map_err(|_| "Invalid pubkey length".to_string())?;
    let peer_arr: [u8; 32] = peer_bytes
        .try_into()
        .map_err(|_| "Invalid pubkey length".to_string())?;
    Ok(alterchat_core::crypto::derive_safety_number(
        &my_arr, &peer_arr,
    ))
}

// ─── #6 QR / alterchat:// URI ────────────────────────────────────────────────

/// Peer ID + pubkey + (varsa) profil `.onion` adresinden `alterchat://connect?...` URI'si üretir.
/// Hiçbir zaman kullanıcının yerel LAN veya ev IP'sini içermez.
#[tauri::command]
pub async fn get_peer_uri(state: tauri::State<'_, AppState>) -> Result<String, String> {
    let peer_id = state.peer_id.lock().await.clone().ok_or("Not logged in")?;
    let pubkey = state
        .offline_pubkey
        .lock()
        .await
        .clone()
        .unwrap_or_default();
    let onion = state.onion_addr.lock().await.clone();
    let addrs: Vec<String> = onion.into_iter().collect();
    Ok(alterchat_core::connect_uri::format_connect_uri(
        &peer_id,
        if pubkey.is_empty() {
            None
        } else {
            Some(pubkey.as_str())
        },
        &addrs,
    ))
}

/// Yapıştırılan `alterchat://connect?...` kodunu ayrıştırır ve PeerId eşleşmesini doğrular.
#[tauri::command]
pub async fn parse_connect_uri(
    uri: String,
) -> Result<alterchat_core::connect_uri::ConnectUri, String> {
    alterchat_core::connect_uri::parse_connect_uri(&uri)
}

// ─── #9/#14 Şifreli vault export/import (çoklu cihaz) ───────────────────────

#[derive(serde::Serialize, serde::Deserialize)]
struct VaultFriendRecord {
    peer_id: String,
    nickname: String,
    offline_pubkey: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct VaultGroupRecord {
    channel_name: String,
    password: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct VaultExportPayload {
    #[serde(default)]
    settings: Vec<(String, String)>,
    #[serde(default)]
    friends: Vec<VaultFriendRecord>,
    #[serde(default)]
    groups: Vec<VaultGroupRecord>,
    version: u32,
}

const VAULT_EXPORT_VERSION: u32 = 1;

fn restore_vault_payload(conn: &rusqlite::Connection, payload: &[u8]) -> Result<(), String> {
    let export: VaultExportPayload =
        serde_json::from_slice(payload).map_err(|e| format!("Invalid vault payload: {e}"))?;
    if export.version != VAULT_EXPORT_VERSION {
        return Err(format!(
            "Unsupported vault export version {}",
            export.version
        ));
    }
    for (k, v) in &export.settings {
        if !k.trim().is_empty() {
            db::save_setting(conn, k, v).map_err(|e| e.to_string())?;
        }
    }
    for f in &export.friends {
        if f.peer_id.parse::<PeerId>().is_err() {
            continue;
        }
        let valid_pk = f
            .offline_pubkey
            .as_deref()
            .filter(|pk| pk.len() == 64 && pk.bytes().all(|b| b.is_ascii_hexdigit()));
        db::add_friend(conn, &f.peer_id, &f.nickname, valid_pk).map_err(|e| e.to_string())?;
    }
    for g in &export.groups {
        if !g.channel_name.trim().is_empty() {
            db::save_group(conn, &g.channel_name, g.password.as_deref())
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Tüm ayarları, arkadaş listesini ve kayıtlı grupları AES-256-GCM ile
/// şifrelenmiş JSON olarak export eder.
#[tauri::command]
pub async fn export_vault_encrypted(
    export_password: String,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    if export_password.chars().count() < 8 {
        return Err("Export password must be at least 8 characters".to_string());
    }
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;

    let settings = db::export_settings(&conn).map_err(|e| e.to_string())?;
    let friends = db::get_friends(&conn)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|f| VaultFriendRecord {
            peer_id: f.peer_id,
            nickname: f.nickname,
            offline_pubkey: f.offline_pubkey,
        })
        .collect();
    let groups = db::get_saved_groups(&conn)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|g| VaultGroupRecord {
            channel_name: g.channel_name,
            password: g.password,
        })
        .collect();

    let export = VaultExportPayload {
        settings,
        friends,
        groups,
        version: VAULT_EXPORT_VERSION,
    };
    let plaintext = serde_json::to_vec(&export).map_err(|e| e.to_string())?;

    // AES-256-GCM ile şifrele: Hardened Argon2id profili (64 MiB / 4 iterasyon) ile anahtar türet
    let encrypted = alterchat_core::secure_storage::encrypt_file_data_with_profile(
        &export_password,
        &plaintext,
        alterchat_core::secure_storage::KdfProfile::Hardened,
    );
    Ok(hex::encode(encrypted))
}

/// `export_vault_encrypted` çıktısını şifreyle çözüp ayarları, arkadaşları ve
/// grupları bu oturuma yükler.
#[tauri::command]
pub async fn import_vault_encrypted(
    encrypted_hex: String,
    import_password: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;

    let bytes = hex::decode(encrypted_hex.trim()).map_err(|e| e.to_string())?;
    let plaintext = alterchat_core::secure_storage::decrypt_file_data(&import_password, &bytes)
        .map_err(|e| e.to_string())?;

    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    restore_vault_payload(&conn, &plaintext)
}

// ─── #4 Dağıtık revokasyon Tauri komutu ─────────────────────────────────────

#[tauri::command]
pub async fn revoke_invite_global(
    invite_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    state
        .tx
        .send(AppCommand::RevokeInviteGlobal { invite_id })
        .await
        .map_err(|e| e.to_string())
}

// ─── #11 Anonim kanal ────────────────────────────────────────────────────────

#[tauri::command]
pub async fn join_anonymous_channel(
    display_name: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    state
        .tx
        .send(AppCommand::JoinAnonymousChannel { display_name })
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_roundtrip_restores_settings_friends_and_groups() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::run_migrations(&conn).unwrap();

        let peer = PeerId::from(libp2p::identity::Keypair::generate_ed25519().public()).to_string();
        let pk = "ab".repeat(32);
        let payload = VaultExportPayload {
            settings: vec![("nick".to_string(), "Alice".to_string())],
            friends: vec![
                VaultFriendRecord {
                    peer_id: peer.clone(),
                    nickname: "Bob".to_string(),
                    offline_pubkey: Some(pk.clone()),
                },
                VaultFriendRecord {
                    peer_id: "not-a-peer".to_string(),
                    nickname: "Ignored".to_string(),
                    offline_pubkey: None,
                },
            ],
            groups: vec![VaultGroupRecord {
                channel_name: "vault-room".to_string(),
                password: Some("room-secret".to_string()),
            }],
            version: VAULT_EXPORT_VERSION,
        };
        let bytes = serde_json::to_vec(&payload).unwrap();
        let pass = format!("vault-pass-{}", std::process::id());
        let wrong_pass = format!("wrong-pass-{}", std::process::id());
        let encrypted = alterchat_core::secure_storage::encrypt_file_data_with_profile(
            &pass,
            &bytes,
            alterchat_core::secure_storage::KdfProfile::Hardened,
        );
        assert!(
            alterchat_core::secure_storage::decrypt_file_data(&wrong_pass, &encrypted).is_err()
        );
        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(alterchat_core::secure_storage::decrypt_file_data(&pass, &tampered).is_err());
        let plain = alterchat_core::secure_storage::decrypt_file_data(&pass, &encrypted).unwrap();

        restore_vault_payload(&conn, &plain).unwrap();
        assert_eq!(
            db::load_setting(&conn, "nick").unwrap().as_deref(),
            Some("Alice")
        );
        let friends = db::get_friends(&conn).unwrap();
        assert_eq!(friends.len(), 1);
        assert_eq!(friends[0].peer_id, peer);
        assert_eq!(friends[0].offline_pubkey.as_deref(), Some(pk.as_str()));
        let groups = db::get_saved_groups(&conn).unwrap();
        assert!(groups.iter().any(|g| g.channel_name == "vault-room"));

        // Unsupported version must be rejected cleanly.
        let future = serde_json::to_vec(&VaultExportPayload {
            settings: vec![],
            friends: vec![],
            groups: vec![],
            version: 99,
        })
        .unwrap();
        assert!(restore_vault_payload(&conn, &future).is_err());
    }
}
