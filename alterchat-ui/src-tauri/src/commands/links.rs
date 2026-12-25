//! Links to and from other applications: AlterNet (`alter://`) and the
//! `alterchat://` scheme. See `docs/ALTERNET.md` for the contract.

use crate::*;
use alterchat_core::alternet_link::{self, AlterNetLink, IncomingLink};
use tauri_plugin_deep_link::DeepLinkExt;
use tauri_plugin_opener::OpenerExt;

/// Error returned by [`open_alternet_link`] when nothing handles `alter://`.
const NO_HANDLER: &str = "no-handler";

/// The most recent valid link from the OS that the UI has not taken yet.
/// Only one is kept, so opening many links cannot pile up dialogs.
#[derive(Default)]
pub struct PendingLink(std::sync::Mutex<Option<IncomingLink>>);

impl PendingLink {
    fn replace(&self, link: IncomingLink) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(link);
    }

    fn take(&self) -> Option<IncomingLink> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// Registers the URL handler and picks up a link the app was started with.
pub(crate) fn setup_deep_links(app: &tauri::App) {
    let handle = app.handle().clone();
    app.deep_link().on_open_url(move |event| {
        for url in event.urls() {
            receive_link(&handle, url.as_str());
        }
    });
    if let Ok(Some(urls)) = app.deep_link().get_current() {
        for url in urls {
            receive_link(app.handle(), url.as_str());
        }
    }

    // Installers register the scheme. An AppImage has no installer, and
    // development builds are not installed, so those register themselves.
    #[cfg(any(target_os = "linux", all(debug_assertions, windows)))]
    if cfg!(debug_assertions) || std::env::var_os("APPIMAGE").is_some() {
        let handle = app.handle().clone();
        // Runs desktop database tools on Linux: keep it off the main thread.
        std::thread::spawn(move || {
            if let Err(e) = handle.deep_link().register_all() {
                tracing::warn!("Could not register the alterchat:// scheme: {e}");
            }
        });
    }
}

/// Validates a URL from the OS. Valid links are stored until the UI takes
/// them; anything else is dropped. The URL itself is never logged.
fn receive_link(app: &tauri::AppHandle, url: &str) {
    match alternet_link::parse_incoming_link(url) {
        Ok(link) => {
            app.state::<PendingLink>().replace(link);
            // No payload: the UI fetches the link once a profile is unlocked.
            let _ = app.emit("incoming-link", ());
            focus_main_window(app);
        }
        Err(e) => tracing::warn!("Ignored an incoming link: {e}"),
    }
}

pub(crate) fn focus_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Hands the pending link to the UI, once. Returns nothing while the profile
/// is locked, so the link stays stored until after unlock.
#[tauri::command]
pub async fn take_pending_link(
    state: tauri::State<'_, AppState>,
    pending: tauri::State<'_, PendingLink>,
) -> Result<Option<IncomingLink>, String> {
    if state.db_path.lock().await.is_none() {
        return Ok(None);
    }
    Ok(pending.take())
}

/// Validates an `alter://` link found in a message. No network access.
#[tauri::command]
pub async fn parse_alternet_link(uri: String) -> Result<AlterNetLink, String> {
    alternet_link::parse_alternet_link(&uri)
}

/// Opens an `alter://` link with the application registered for it. The input
/// is validated again and only its normalised form reaches the OS.
#[tauri::command]
pub async fn open_alternet_link(uri: String, app: tauri::AppHandle) -> Result<(), String> {
    let link = alternet_link::parse_alternet_link(&uri)?;
    tokio::task::spawn_blocking(move || {
        if !alter_handler_available() {
            return Err(NO_HANDLER.to_string());
        }
        app.opener()
            .open_url(link.uri, None::<&str>)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Without a handler, `xdg-open` falls back to a web browser, which could pass
/// the address on to a search engine. Ask first. When `xdg-mime` itself is
/// missing the answer is unknown and the open attempt decides.
#[cfg(target_os = "linux")]
fn alter_handler_available() -> bool {
    match std::process::Command::new("xdg-mime")
        .args(["query", "default", "x-scheme-handler/alter"])
        .output()
    {
        Ok(out) => !out.stdout.trim_ascii().is_empty(),
        Err(_) => true,
    }
}

/// Windows and macOS report a missing handler themselves.
#[cfg(not(target_os = "linux"))]
fn alter_handler_available() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_link_keeps_only_the_latest_and_is_taken_once() {
        let pending = PendingLink::default();
        assert_eq!(pending.take(), None);
        for text in ["first", "second"] {
            pending.replace(IncomingLink::Share { text: text.into() });
        }
        assert_eq!(
            pending.take(),
            Some(IncomingLink::Share {
                text: "second".into()
            })
        );
        assert_eq!(pending.take(), None);
    }
}
