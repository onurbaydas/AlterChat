use crate::*;

#[tauri::command]
pub async fn create_invite(
    room_id: String,
    room_password: Option<String>,
    expires_in_seconds: Option<i64>,
    max_uses: Option<u32>,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    let keypair = state.keypair.lock().await.clone().ok_or("Not logged in")?;
    let my_peer_id = libp2p::PeerId::from(keypair.public()).to_string();
    if !room_action_allowed(
        &conn,
        &room_id,
        &my_peer_id,
        alterchat_core::governance::Permission::Invite,
    ) {
        return Err("Invite permission denied".to_string());
    }
    let expires_at =
        expires_in_seconds.map(|seconds| alterchat_core::governance::now_ms() + seconds * 1000);
    let token = alterchat_core::governance::create_invite(
        &keypair,
        room_id.clone(),
        room_password,
        None,
        expires_at,
        max_uses,
        vec![
            alterchat_core::governance::Permission::Read,
            alterchat_core::governance::Permission::Write,
            alterchat_core::governance::Permission::SendFile,
            alterchat_core::governance::Permission::StartCall,
        ],
    )?;
    let invite_id = alterchat_core::governance::invite_id(&token);
    let token_json = serde_json::to_string(&token).map_err(|e| e.to_string())?;
    db::save_invite(&conn, &invite_id, &room_id, &token_json).map_err(|e| e.to_string())?;
    Ok(token_json)
}

fn check_invite_issuer_trust(
    conn: &rusqlite::Connection,
    issuer_peer_id: &str,
) -> Result<(), String> {
    let min_trust_invite = db::load_setting(conn, "min_trust_invite")
        .ok()
        .flatten()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    if let Ok(settings) = db::get_peer_settings(conn, issuer_peer_id) {
        if settings.blocked || settings.trust_level < min_trust_invite {
            return Err("Invite issuer is blocked or below trust threshold".to_string());
        }
    } else if min_trust_invite > 0 {
        return Err("Invite issuer does not meet trust threshold".to_string());
    }
    Ok(())
}

#[tauri::command]
pub async fn accept_invite(
    token_json: String,
    state: tauri::State<'_, AppState>,
) -> Result<(String, Option<String>), String> {
    let token: alterchat_core::governance::InviteToken =
        serde_json::from_str(&token_json).map_err(|e| e.to_string())?;
    alterchat_core::governance::verify_invite(&token)?;
    if alterchat_core::governance::is_invite_expired(&token, alterchat_core::governance::now_ms()) {
        return Err("Invite expired".to_string());
    }
    if let Some(expected_subject) = &token.subject_peer_id {
        let my_peer_id = state.peer_id.lock().await.clone().ok_or("Not logged in")?;
        if expected_subject != &my_peer_id {
            return Err("Invite is bound to a different peer".to_string());
        }
    }
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;

    check_invite_issuer_trust(&conn, &token.issuer_peer_id)?;

    let invite_id = alterchat_core::governance::invite_id(&token);
    if db::is_invite_globally_revoked(&conn, &invite_id).unwrap_or(false) {
        return Err("Invite revoked".to_string());
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| e.to_string())?;
    let res = (|| {
        if let Some((revoked, uses)) =
            db::get_invite_state(&conn, &invite_id).map_err(|e| e.to_string())?
        {
            if revoked {
                return Err("Invite revoked".to_string());
            }
            if token
                .max_uses
                .map(|max| uses >= max as i64)
                .unwrap_or(false)
            {
                return Err("Invite use limit reached".to_string());
            }
            db::increment_invite_use(&conn, &invite_id).map_err(|e| e.to_string())?;
        }
        db::save_group(&conn, &token.room_id, token.room_password.as_deref())
            .map_err(|e| e.to_string())?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok((token.room_id, token.room_password))
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

#[tauri::command]
pub async fn list_invites(
    room_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<(String, String)>, String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    db::list_invites(&conn, &room_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn revoke_invite(
    invite_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    db::revoke_invite(&conn, &invite_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn save_role(
    role: alterchat_core::governance::Role,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let keypair = state.keypair.lock().await.clone().ok_or("Not logged in")?;
    let my_peer_id = libp2p::PeerId::from(keypair.public()).to_string();
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    if !room_action_allowed(
        &conn,
        &role.room_id,
        &my_peer_id,
        alterchat_core::governance::Permission::ManageRoles,
    ) {
        return Err("Manage roles permission denied".to_string());
    }
    let role_json = serde_json::to_string(&role).map_err(|e| e.to_string())?;
    db::save_role(&conn, &role.room_id, &role.role_id, &role_json).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_roles(
    room_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<alterchat_core::governance::Role>, String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    db::list_roles(&conn, &room_id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|json| serde_json::from_str(&json).map_err(|e| e.to_string()))
        .collect()
}

#[tauri::command]
pub async fn save_trust_edge(
    edge: alterchat_core::governance::TrustEdge,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    alterchat_core::governance::verify_trust_edge(&edge)?;
    let edge_json = serde_json::to_string(&edge).map_err(|e| e.to_string())?;
    db::save_trust_edge(&conn, &edge.from_peer_id, &edge.to_peer_id, &edge_json)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn create_trust_edge(
    to_peer_id: String,
    score: i32,
    reason: String,
    state: tauri::State<'_, AppState>,
) -> Result<alterchat_core::governance::TrustEdge, String> {
    let keypair = state.keypair.lock().await.clone().ok_or("Not logged in")?;
    let edge = alterchat_core::governance::create_trust_edge(&keypair, to_peer_id, score, reason)?;
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    let edge_json = serde_json::to_string(&edge).map_err(|e| e.to_string())?;
    db::save_trust_edge(&conn, &edge.from_peer_id, &edge.to_peer_id, &edge_json)
        .map_err(|e| e.to_string())?;
    Ok(edge)
}

#[tauri::command]
pub async fn list_trust_edges(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<alterchat_core::governance::TrustEdge>, String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    db::list_trust_edges(&conn)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|json| serde_json::from_str(&json).map_err(|e| e.to_string()))
        .collect()
}

#[tauri::command]
pub async fn save_permission_grant(
    grant: alterchat_core::governance::PermissionGrant,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    alterchat_core::governance::verify_permission_grant(&grant)?;
    let grant_json = serde_json::to_string(&grant).map_err(|e| e.to_string())?;
    db::save_permission_grant(
        &conn,
        &grant.room_id,
        &grant.subject_peer_id,
        &grant.role_id,
        &grant_json,
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn create_permission_grant(
    room_id: String,
    subject_peer_id: String,
    role_id: String,
    expires_at: Option<i64>,
    state: tauri::State<'_, AppState>,
) -> Result<alterchat_core::governance::PermissionGrant, String> {
    let keypair = state.keypair.lock().await.clone().ok_or("Not logged in")?;
    let issuer_peer = libp2p::PeerId::from(keypair.public()).to_string();
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    if !room_action_allowed(
        &conn,
        &room_id,
        &issuer_peer,
        alterchat_core::governance::Permission::ManageRoles,
    ) {
        return Err("Manage roles permission denied".to_string());
    }
    let grant = alterchat_core::governance::create_permission_grant(
        &keypair,
        room_id.clone(),
        subject_peer_id,
        role_id,
        expires_at,
    )?;
    let grant_json = serde_json::to_string(&grant).map_err(|e| e.to_string())?;
    db::save_permission_grant(
        &conn,
        &grant.room_id,
        &grant.subject_peer_id,
        &grant.role_id,
        &grant_json,
    )
    .map_err(|e| e.to_string())?;
    Ok(grant)
}

#[tauri::command]
pub async fn list_permission_grants(
    room_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<alterchat_core::governance::PermissionGrant>, String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    db::list_permission_grants(&conn, &room_id)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|json| serde_json::from_str(&json).map_err(|e| e.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_trust_invite_enforced_with_and_without_peer_row() {
        let conn = db::init_db(":memory:", "test-key").unwrap();
        let issuer = "12D3KooWUnknownIssuer";

        // Default min_trust_invite is 0 -> unknown issuer allowed.
        assert!(check_invite_issuer_trust(&conn, issuer).is_ok());

        // Raising threshold to 1 -> unknown issuer without peer_settings row rejected.
        db::save_setting(&conn, "min_trust_invite", "1").unwrap();
        assert!(check_invite_issuer_trust(&conn, issuer).is_err());

        // Explicit row meeting threshold is allowed; blocked or below threshold rejected.
        db::save_peer_settings(
            &conn,
            &db::PeerSettings {
                peer_id: issuer.to_string(),
                trust_level: 2,
                blocked: false,
                muted: false,
                rate_limit_per_minute: 30,
                proof_of_work_required: false,
            },
        )
        .unwrap();
        assert!(check_invite_issuer_trust(&conn, issuer).is_ok());

        db::save_peer_settings(
            &conn,
            &db::PeerSettings {
                peer_id: issuer.to_string(),
                trust_level: 0,
                blocked: false,
                muted: false,
                rate_limit_per_minute: 30,
                proof_of_work_required: false,
            },
        )
        .unwrap();
        assert!(check_invite_issuer_trust(&conn, issuer).is_err());

        db::save_peer_settings(
            &conn,
            &db::PeerSettings {
                peer_id: issuer.to_string(),
                trust_level: 5,
                blocked: true,
                muted: false,
                rate_limit_per_minute: 30,
                proof_of_work_required: false,
            },
        )
        .unwrap();
        assert!(check_invite_issuer_trust(&conn, issuer).is_err());
    }
}
