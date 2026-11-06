//! Host-side bulk file transfer: the accept loop routes kind-0x02 streams here
//! (`pf-clipboard::host::session`). Uploads land on the interactive user's Desktop;
//! downloads/listings are served only from `<Desktop>\dianman-outgoing` (never the
//! wider filesystem — no traversal, no symlinks, bare basenames only).

use std::path::PathBuf;

use yunhuan_core::quic::clipstream;
use yunhuan_core::quic::filestream as fs;

/// The interactive user's desktop. The host runs as LocalSystem, so this is resolved
/// through the active console session's username; Public\Desktop is the fallback for
/// the no-logged-on-user case.
#[cfg(windows)]
pub(crate) fn desktop_dir() -> PathBuf {
    // Test/ops override: the transfer root is relocatable without touching a real desktop.
    if let Some(home) = std::env::var_os("YUNHUAN_TRANSFER_HOME") {
        return PathBuf::from(home);
    }
    use windows::Win32::System::RemoteDesktop::{
        WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSUserName,
        WTS_CURRENT_SERVER_HANDLE,
    };
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session != 0xFFFF_FFFF {
        let mut buf: *mut u16 = std::ptr::null_mut();
        let mut bytes = 0u32;
        // SAFETY: `buf` is a live out-param the API fills with an allocated, NUL-terminated
        // UTF-16 string; it is freed below with WTSFreeMemory exactly once.
        let ok = unsafe {
            WTSQuerySessionInformationW(
                Some(WTS_CURRENT_SERVER_HANDLE),
                session,
                WTSUserName,
                &mut buf as *mut _ as *mut _,
                &mut bytes,
            )
        };
        if ok.is_ok() && !buf.is_null() {
            let mut len = 0usize;
            // SAFETY: the API's returned buffer is NUL-terminated and readable to its terminator.
            while unsafe { *buf.add(len) } != 0 {
                len += 1;
            }
            // SAFETY: `buf` is readable for `len` UTF-16 units, just scanned above.
            let name = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(buf, len)) };
            // SAFETY: `buf` is the buffer WTSQuerySessionInformationW allocated.
            unsafe { WTSFreeMemory(buf as *mut core::ffi::c_void) };
            if !name.is_empty() {
                return PathBuf::from(format!(r"C:\Users\{}\Desktop", name));
            }
        }
    }
    PathBuf::from(r"C:\Users\Public\Desktop")
}

#[cfg(not(windows))]
pub(crate) fn desktop_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into())).join("Desktop")
}

/// The only directory downloads/listings may touch.
fn outgoing_dir() -> PathBuf {
    desktop_dir().join("dianman-outgoing")
}

/// The one place uploads may land. `dir` is computed per call — a session user who
/// logged on after the host service started is picked up correctly.
fn upload_dest(name: &str) -> Option<PathBuf> {
    let clean = fs::sanitize_name(name)?;
    let dir = desktop_dir();
    // 目录可能不存在（云电脑首次登录/还没进过桌面）：先建，别 File::create 失败。
    if let Err(e) = std::fs::create_dir_all(&dir) {
        tracing::warn!(dir = %dir.display(), error = %e, "upload: cannot create the desktop dir");
        return None;
    }
    let path = dir.join(&clean);
    // Never overwrite: `name (1).ext`, `name (2).ext`, …
    if !path.exists() {
        return Some(path);
    }
    let (stem, ext) = match clean.rfind('.') {
        Some(i) => (&clean[..i], &clean[i..]),
        None => (&clean[..], ""),
    };
    for n in 1..=99u32 {
        let p = dir.join(format!("{stem} ({n}){ext}"));
        if !p.exists() {
            return Some(p);
        }
    }
    None
}

/// Route one accepted file-transfer stream. Called from the clipboard session's accept
/// loop after the kind byte was already consumed by `read_stream_header` — only the op
/// byte remains on the wire.
pub async fn handle_stream(mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
    let mut op = [0u8; 1];
    match recv.read_exact(&mut op).await {
        Ok(()) => {}
        Err(_) => return,
    }
    match op[0] {
        fs::OP_LIST => list(send).await,
        fs::OP_UPLOAD => upload(send, recv).await,
        fs::OP_DOWNLOAD => download(send, recv).await,
        _ => {
            let _ = send.reset(clipstream::cancelled_code());
        }
    }
}

/// `OP_LIST`: the outgoing directory's regular files as `(name, size)` rows.
async fn list(mut send: quinn::SendStream) {
    let dir = outgoing_dir();
    let _ = std::fs::create_dir_all(&dir);
    let mut rows: Vec<(String, u64)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for ent in rd.flatten() {
            // Regular files only: directories and symlinks never leave this host.
            let md = ent.metadata().ok();
            let ft = ent.file_type().ok();
            match (ft, md) {
                (Some(t), Some(m)) if t.is_file() && !t.is_symlink() => {
                    rows.push((ent.file_name().to_string_lossy().into_owned(), m.len()));
                }
                _ => {}
            }
        }
    }
    let _ = fs::write_u32(&mut send, rows.len() as u32).await;
    for (name, size) in rows {
        let _ = fs::write_name(&mut send, &name).await;
        let _ = fs::write_u64(&mut send, size).await;
    }
    let _ = send.finish();
}

/// `OP_UPLOAD`: header (name, size) + body → a deduped file on the desktop. The status
/// byte goes back on the same bi-stream. A partial file is deleted on any failure.
async fn upload(mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
    let status = match upload_inner(&mut recv).await {
        Ok(()) => fs::STATUS_OK,
        Err(code) => code,
    };
    let _ = fs::write_status(&mut send, status).await;
    let _ = send.finish();
}

async fn upload_inner(recv: &mut quinn::RecvStream) -> Result<(), u8> {
    use std::io::Write as _;
    let name = fs::read_name(recv)
        .await
        .map_err(|_| fs::STATUS_FORBIDDEN)?;
    let size = fs::read_u64(recv).await.map_err(|_| fs::STATUS_IO)?;
    if size > fs::MAX_FILE_BYTES {
        return Err(fs::STATUS_TOO_LARGE);
    }
    let Some(dest) = upload_dest(&name) else {
        return Err(fs::STATUS_FORBIDDEN);
    };
    let mut file = match std::fs::File::create(&dest) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(path = %dest.display(), error = %e, "upload: create failed");
            return Err(fs::STATUS_IO);
        }
    };
    let mut left = size;
    let mut buf = vec![0u8; fs::CHUNK];
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        let n = match recv.read(&mut buf[..want]).await {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(path = %dest.display(), error = %e, "upload: read body failed (connection dropped)");
                let _ = std::fs::remove_file(&dest);
                return Err(fs::STATUS_IO);
            }
        };
        let Some(n) = n else {
            // Requester went away mid-body: drop the partial file, never leave it behind.
            tracing::warn!(path = %dest.display(), left, "upload: stream ended before the body was complete");
            let _ = std::fs::remove_file(&dest);
            return Err(fs::STATUS_IO);
        };
        if n == 0 {
            let _ = std::fs::remove_file(&dest);
            return Err(fs::STATUS_IO);
        }
        file.write_all(&buf[..n]).map_err(|_| fs::STATUS_IO)?;
        left -= n as u64;
    }
    file.sync_all().map_err(|_| fs::STATUS_IO)?;
    tracing::info!(path = %dest.display(), bytes = size, "file uploaded to the desktop");
    Ok(())
}

/// `OP_DOWNLOAD`: (status, size) + body, or a failure status and no body. Only regular
/// files directly inside the outgoing dir are served.
async fn download(mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
    let name = match fs::read_name(&mut recv).await {
        Ok(n) => n,
        Err(_) => return,
    };
    let Some(clean) = fs::sanitize_name(&name) else {
        let _ = fs::write_status(&mut send, fs::STATUS_FORBIDDEN).await;
        return;
    };
    let base = outgoing_dir();
    let path = base.join(&clean);
    // Canonicalize BOTH sides: a symlink inside the outgoing dir must not lead a
    // download out of it.
    let canon_base = base.canonicalize().unwrap_or_else(|_| base.clone());
    let canon = path.canonicalize().unwrap_or_else(|_| path.clone());
    let md = std::fs::symlink_metadata(&path).ok();
    let servable = canon.starts_with(&canon_base)
        && md
            .as_ref()
            .is_some_and(|m| m.file_type().is_file() && !m.file_type().is_symlink());
    if !servable {
        let _ = fs::write_status(&mut send, fs::STATUS_NO_SUCH_FILE).await;
        return;
    }
    let Some(md) = md else { return };
    let size = md.len();
    if size > fs::MAX_FILE_BYTES {
        let _ = fs::write_status(&mut send, fs::STATUS_TOO_LARGE).await;
        return;
    }
    let mut file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(_) => {
            let _ = fs::write_status(&mut send, fs::STATUS_IO).await;
            return;
        }
    };
    let _ = fs::write_status(&mut send, fs::STATUS_OK).await;
    let _ = fs::write_u64(&mut send, size).await;
    use std::io::Read as _;
    let mut buf = vec![0u8; fs::CHUNK];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if send.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let _ = send.finish();
    tracing::info!(path = %path.display(), bytes = size, "file downloaded by the client");
}
