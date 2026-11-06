//! Client-side bulk file transfer (`yunhuan_core::quic::filestream` over the live
//! session connection): list the host's outgoing dir, upload files to the host's
//! desktop, download from it. Each call is one bi-stream; large bodies are chunked.

use std::io;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use yunhuan_core::quic::filestream as fs;

/// Files currently in the host's outgoing directory (`<桌面>\dianman-outgoing`).
pub async fn list_outgoing(conn: &quinn::Connection) -> io::Result<Vec<(String, u64)>> {
    // 10 s ceiling: a host that never answers (old build / backend not live) must not
    // hang the menu action silently.
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        list_outgoing_inner(conn),
    )
    .await
    .map_err(|_| io::Error::other("list outgoing timed out"))?
}

async fn list_outgoing_inner(conn: &quinn::Connection) -> io::Result<Vec<(String, u64)>> {
    let (mut send, mut recv) = fs::open_op(conn, fs::OP_LIST).await?;
    let _ = send.finish();
    let mut count = [0u8; 4];
    recv.read_exact(&mut count)
        .await
        .map_err(io::Error::other)?;
    let count = u32::from_le_bytes(count) as usize;
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        let name = fs::read_name(&mut recv).await?;
        let size = fs::read_u64(&mut recv).await?;
        rows.push((name, size));
    }
    Ok(rows)
}

/// Upload one local file to the host's desktop (deduped there by the host). Reports
/// bytes written to the stream and total file size. Returns the host's status byte.
pub async fn upload_file(
    conn: &quinn::Connection,
    path: &Path,
    mut progress: impl FnMut(u64, u64),
) -> io::Result<u8> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| io::Error::other("not a file name"))?;
    let Some(name) = fs::sanitize_name(&name) else {
        return Err(io::Error::other("bad file name"));
    };
    let mut file = tokio::fs::File::open(path).await?;
    let size = file.metadata().await?.len();
    if size > fs::MAX_FILE_BYTES {
        return Ok(fs::STATUS_TOO_LARGE);
    }
    let (mut send, mut recv) = fs::open_op(conn, fs::OP_UPLOAD).await?;
    fs::write_name(&mut send, &name).await?;
    fs::write_u64(&mut send, size).await?;
    progress(0, size);
    let mut written = 0u64;
    let mut buf = vec![0u8; fs::CHUNK];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        send.write_all(&buf[..n]).await.map_err(io::Error::other)?;
        written += n as u64;
        progress(written, size);
    }
    let _ = send.finish();
    fs::read_status(&mut recv).await
}

/// Download one file from the host's outgoing directory into `dest_dir` (created).
/// Returns the written path. The host dedups nothing here — local renames use the
/// same `name (n).ext` pattern if the target exists.
pub async fn download_file(
    conn: &quinn::Connection,
    name: &str,
    dest_dir: &Path,
    mut progress: impl FnMut(u64, u64),
) -> io::Result<PathBuf> {
    let Some(clean) = fs::sanitize_name(name) else {
        return Err(io::Error::other("bad file name"));
    };
    let (mut send, mut recv) = fs::open_op(conn, fs::OP_DOWNLOAD).await?;
    fs::write_name(&mut send, &clean).await?;
    let _ = send.finish();
    let status = fs::read_status(&mut recv).await?;
    if status != fs::STATUS_OK {
        return Err(io::Error::other(format!("host status {status}")));
    }
    let size = fs::read_u64(&mut recv).await?;
    tokio::fs::create_dir_all(dest_dir).await?;
    let dest = dedup(dest_dir, &clean);
    let mut file = tokio::fs::File::create(&dest).await?;
    progress(0, size);
    let mut received = 0u64;
    let mut left = size;
    let mut buf = vec![0u8; fs::CHUNK];
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        let n = recv
            .read(&mut buf[..want])
            .await
            .map_err(io::Error::other)?;
        let Some(n) = n else {
            return Err(io::Error::other("short body"));
        };
        if n == 0 {
            return Err(io::Error::other("short body"));
        }
        file.write_all(&buf[..n]).await?;
        received += n as u64;
        left -= n as u64;
        progress(received, size);
    }
    Ok(dest)
}

fn dedup(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    if !path.exists() {
        return path;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) => (&name[..i], &name[i..]),
        None => (&name[..], ""),
    };
    for n in 1..=99u32 {
        let p = dir.join(format!("{stem} ({n}){ext}"));
        if !p.exists() {
            return p;
        }
    }
    path
}
