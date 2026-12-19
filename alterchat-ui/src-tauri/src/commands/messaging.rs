use crate::*;

const MAX_DISPLAY_NAME_LEN: usize = 64;

pub fn sanitize_display_name(input: &str, max_len: usize) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(max_len)
        .collect()
}

#[tauri::command]
pub async fn send_message(
    text: String,
    nick: String,
    ttl: Option<i64>,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let nick = {
        let s = sanitize_display_name(&nick, MAX_DISPLAY_NAME_LEN);
        if s.is_empty() {
            "anon".to_string()
        } else {
            s
        }
    };
    state
        .tx
        .send(AppCommand::SendMessage { text, nick, ttl })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub async fn join_channel(
    name: String,
    password: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    let name = sanitize_display_name(&name, MAX_DISPLAY_NAME_LEN);
    if name.is_empty() {
        return Err("Channel name cannot be empty".to_string());
    }
    state
        .tx
        .send(AppCommand::JoinChannel { name, password })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub async fn search_messages(
    query: String,
    limit: Option<i64>,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<(String, String, String, i64)>, String> {
    let path_guard = state.db_path.lock().await;
    let path = path_guard.as_ref().ok_or("Not logged in")?;
    let key_guard = state.db_key.lock().await;
    let key = key_guard.as_ref().ok_or("Not logged in")?;
    let conn = db::init_db(path, key).map_err(|e| e.to_string())?;
    db::search_messages(&conn, &query, limit.unwrap_or(25)).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_display_name_strips_controls_and_truncates() {
        assert_eq!(sanitize_display_name("  alice\0\n\r\x1b  ", 64), "alice");
        assert_eq!(sanitize_display_name("\0\n\r", 64), "");
        let long = "a".repeat(120);
        assert_eq!(sanitize_display_name(&long, 64).chars().count(), 64);
    }
}
