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

#[cfg(windows)]
fn windows_desktop() -> Option<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_Desktop, SHGetKnownFolderPath};

    let mut raw = std::ptr::null_mut();
    // SAFETY: `raw` is a valid out-param; a successful result is a NUL-terminated
    // UTF-16 allocation owned by the caller and freed exactly once below.
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_Desktop, 0, std::ptr::null_mut(), &mut raw) };
    if hr < 0 || raw.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: the successful API result is readable through its NUL terminator.
    while unsafe { *raw.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `raw` points to `len` live UTF-16 units, excluding the terminator.
    let path = PathBuf::from(String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(raw, len)
    }));
    // SAFETY: `raw` came from SHGetKnownFolderPath and has not been freed.
    unsafe { CoTaskMemFree(raw.cast()) };
    Some(path)
}

fn incoming_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(desktop) = windows_desktop() {
        return desktop.join("dianman-incoming");
    }
    PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_else(|| "C:\\".into()))
        .join("Desktop")
        .join("dianman-incoming")
}

/// Open the picker without stalling the presenter's render loop.
pub fn spawn_upload_with_picker(conn: quinn::Connection, events: EventSender) {
    std::thread::spawn(move || {
        let files = crate::file_picker::pick_files();
        spawn_upload(conn, files, events);
    });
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
            let mut last_report = std::time::Instant::now() - std::time::Duration::from_millis(200);
            let mut last_percent = 0u64;
            let result = rt.block_on(pf_client_core::file_transfer::upload_file(
                &conn,
                path,
                |written, size| {
                    let percent = if size == 0 {
                        100
                    } else {
                        written.saturating_mul(100) / size
                    };
                    if written == size
                        || (percent != last_percent
                            && last_report.elapsed() >= std::time::Duration::from_millis(100))
                    {
                        notice(
                            &events,
                            format!(
                                "正在发送文件 ({}/{})：{}  {}%（{:.1}/{:.1} MB）",
                                i + 1,
                                total,
                                name,
                                percent,
                                written as f64 / 1_048_576.0,
                                size as f64 / 1_048_576.0
                            ),
                        );
                        last_report = std::time::Instant::now();
                        last_percent = percent;
                    }
                },
            ));
            match result {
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

/// Pull everything in the host's outgoing dir into `<桌面>\dianman-incoming`.
pub fn spawn_fetch(conn: quinn::Connection, events: EventSender) {
    std::thread::spawn(move || {
        let dest = incoming_dir();
        if let Err(e) = std::fs::create_dir_all(&dest) {
            tracing::warn!(path = %dest.display(), error = %e, "create incoming dir failed");
            notice(&events, format!("无法创建本地保存目录：{}", dest.display()));
            std::thread::sleep(std::time::Duration::from_secs(4));
            notice(&events, String::new());
            return;
        }
        tracing::info!(path = %dest.display(), "fetch destination");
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
                "云电脑共享目录为空——把要取回的文件放进 桌面\\dianman-outgoing".to_string(),
            );
            std::thread::sleep(std::time::Duration::from_secs(4));
            notice(&events, String::new());
            return;
        }
        let total = rows.len();
        let mut got = 0usize;
        for (i, (name, _size)) in rows.iter().enumerate() {
            let mut last_report = std::time::Instant::now() - std::time::Duration::from_millis(200);
            let mut last_percent = 0u64;
            let result = rt.block_on(pf_client_core::file_transfer::download_file(
                &conn,
                name,
                &dest,
                |received, size| {
                    let percent = if size == 0 {
                        100
                    } else {
                        received.saturating_mul(100) / size
                    };
                    if received == size
                        || (percent != last_percent
                            && last_report.elapsed() >= std::time::Duration::from_millis(100))
                    {
                        notice(
                            &events,
                            format!(
                                "正在取回文件 ({}/{})：{}  {}%（{:.1}/{:.1} MB）",
                                i + 1,
                                total,
                                name,
                                percent,
                                received as f64 / 1_048_576.0,
                                size as f64 / 1_048_576.0
                            ),
                        );
                        last_report = std::time::Instant::now();
                        last_percent = percent;
                    }
                },
            ));
            match result {
                Ok(_) => got += 1,
                Err(e) => tracing::warn!(file = %name, error = %e, "download failed"),
            }
        }
        notice(
            &events,
            format!("已取回 {got}/{total} 个文件到 {}", dest.display()),
        );
        #[cfg(windows)]
        if got > 0 {
            if let Err(e) = std::process::Command::new("explorer.exe").arg(&dest).spawn() {
                tracing::warn!(path = %dest.display(), error = %e, "open incoming dir failed");
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
        notice(&events, String::new());
    });
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn incoming_dir_uses_the_shell_desktop_location() {
        let desktop = super::windows_desktop().expect("Windows desktop known folder");
        assert!(desktop.is_absolute());
        assert_eq!(super::incoming_dir(), desktop.join("dianman-incoming"));
    }
}
