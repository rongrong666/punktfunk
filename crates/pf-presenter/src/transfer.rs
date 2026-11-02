//! Stream-menu file transfer: upload to the host's desktop, or pull the host's
//! outgoing directory back. Runs on a background thread with a small current_thread
//! runtime; progress is reported to the run loop as [`TransferNotice`] custom events
//! (empty text = back to the normal streaming view).

use std::path::PathBuf;

use sdl3::event::EventSender;
use yunhuan_core::quic::filestream as fs;

/// A transfer progress/completion note for the run loop. `text` empty = restore.
pub struct TransferNotice;

static PENDING: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn notice(events: &EventSender, text: String) {
    *PENDING.lock().unwrap() = Some(text);
    let _ = events.push_custom_event(TransferNotice);
}

/// The run loop drains the latest notice (if any).
pub fn take_notice() -> Option<String> {
    PENDING.lock().unwrap().take()
}

/// The client's incoming directory: `%USERPROFILE%\Desktop\yunhuan-incoming`.
fn incoming_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_else(|| "C:\\".into()))
        .join("Desktop")
        .join("yunhuan-incoming")
}

/// Upload every picked file (each a fresh stream). Oversized files are skipped with a
/// note; the rest continue. Final notice names the count actually sent.
pub fn spawn_upload(conn: quinn::Connection, files: Vec<PathBuf>, events: EventSender) {
    if files.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("transfer runtime");
        let total = files.len();
        let mut sent = 0usize;
        for (i, path) in files.iter().enumerate() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            notice(&events, format!("正在发送文件 ({}/{})：{}", i + 1, total, name));
            match rt.block_on(pf_client_core::file_transfer::upload_file(&conn, path)) {
                Ok(fs::STATUS_OK) => sent += 1,
                Ok(fs::STATUS_TOO_LARGE) => {
                    tracing::warn!(file = %path.display(), "upload skipped: over the 2 GiB cap");
                }
                Ok(status) => {
                    tracing::warn!(file = %path.display(), status, "upload refused by the host");
                }
                Err(e) => {
                    tracing::warn!(file = %path.display(), error = %e, "upload failed");
                }
            }
        }
        notice(&events, format!("已发送 {sent}/{total} 个文件到云电脑桌面"));
        std::thread::sleep(std::time::Duration::from_secs(3));
        notice(&events, String::new());
    });
}

/// Pull everything in the host's outgoing dir into `<桌面>\yunhuan-incoming`.
pub fn spawn_fetch(conn: quinn::Connection, events: EventSender) {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("transfer runtime");
        let rows = match rt.block_on(pf_client_core::file_transfer::list_outgoing(&conn)) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "list outgoing failed");
                notice(&events, "读取云电脑共享目录失败".to_string());
                std::thread::sleep(std::time::Duration::from_secs(3));
                notice(&events, String::new());
                return;
            }
        };
        if rows.is_empty() {
            notice(
                &events,
                "云电脑共享目录为空——把要取回的文件放进 桌面\\yunhuan-outgoing".to_string(),
            );
            std::thread::sleep(std::time::Duration::from_secs(4));
            notice(&events, String::new());
            return;
        }
        let total = rows.len();
        let dest = incoming_dir();
        let mut got = 0usize;
        for (i, (name, _size)) in rows.iter().enumerate() {
            notice(&events, format!("正在取回文件 ({}/{})：{}", i + 1, total, name));
            match rt.block_on(pf_client_core::file_transfer::download_file(&conn, name, &dest)) {
                Ok(_) => got += 1,
                Err(e) => tracing::warn!(file = %name, error = %e, "download failed"),
            }
        }
        notice(&events, format!("已取回 {got}/{total} 个文件到 桌面\\yunhuan-incoming"));
        std::thread::sleep(std::time::Duration::from_secs(3));
        notice(&events, String::new());
    });
}
