//! Bulk file-transfer streams (client ↔ host desktop), muxed under clipstream's
//! [`STREAM_MAGIC`] with [`FILE_STREAM_KIND`]. One QUIC bi-stream per operation; the
//! first byte after the 5-byte stream header is the op:
//!
//! - `OP_LIST`: no payload; the holder answers with a `u32` count and that many
//!   `(u16 name-len, name, u64 size)` entries — the outgoing directory's files.
//! - `OP_UPLOAD`: requester sends `(u16 name-len, name, u64 size)` + exactly `size`
//!   bytes; the holder answers with a 1-byte status ([`STATUS_OK`] or a reason).
//! - `OP_DOWNLOAD`: requester sends `(u16 name-len, name)`; the holder answers with
//!   `(u8 status, u64 size)` + the content when the status is [`STATUS_OK`].
//!
//! All multi-byte integers are little-endian. File names are always bare basenames —
//! [`sanitize_name`] is the single rule both ends apply (no paths, no traversal).

use std::io;

use super::clipstream;

/// Stream-kind byte for file transfer (clipboard fetch is 0x01).
pub const FILE_STREAM_KIND: u8 = 0x02;

pub const OP_LIST: u8 = 1;
pub const OP_UPLOAD: u8 = 2;
pub const OP_DOWNLOAD: u8 = 3;

pub const STATUS_OK: u8 = 0;
pub const STATUS_NO_SUCH_FILE: u8 = 1;
pub const STATUS_FORBIDDEN: u8 = 2;
pub const STATUS_IO: u8 = 3;
pub const STATUS_TOO_LARGE: u8 = 4;

/// A bare file name is at most this many UTF-8 bytes (also the wire cap).
pub const MAX_NAME_BYTES: usize = 255;
/// Per-file transfer cap (2 GiB) — a bounded stream the receiver can always plan for.
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// I/O chunk for the content body.
pub const CHUNK: usize = 64 * 1024;

/// Bare-basename rule: path separators, traversal, drive letters, control characters
/// and dot/space-padded names are all rejected — what remains is safe to join onto the
/// host's transfer directory. Empty is not a name.
pub fn sanitize_name(raw: &str) -> Option<String> {
    let name = raw.trim();
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', ':'])
        || name.chars().any(|c| c.is_control())
        || name.starts_with('.')
        || name.ends_with([' ', '.'])
    {
        return None;
    }
    Some(name.to_string())
}

/// Opener: open a bi-stream, write magic + kind + op. Deprioritized like clipboard
/// fetches so a big transfer never starves control/input/audio.
pub async fn open_op(
    conn: &quinn::Connection,
    op: u8,
) -> io::Result<(quinn::SendStream, quinn::RecvStream)> {
    let (mut send, recv) = conn.open_bi().await.map_err(io::Error::other)?;
    let _ = send.set_priority(-1);
    let mut hdr = Vec::with_capacity(6);
    hdr.extend_from_slice(clipstream::STREAM_MAGIC);
    hdr.push(FILE_STREAM_KIND);
    hdr.push(op);
    send.write_all(&hdr).await.map_err(io::Error::other)?;
    Ok((send, recv))
}

pub async fn write_name(send: &mut quinn::SendStream, name: &str) -> io::Result<()> {
    let b = name.as_bytes();
    if b.len() > MAX_NAME_BYTES {
        return Err(io::Error::other("file name too long"));
    }
    send.write_all(&(b.len() as u16).to_le_bytes())
        .await
        .map_err(io::Error::other)?;
    send.write_all(b).await.map_err(io::Error::other)?;
    Ok(())
}

pub async fn read_name(recv: &mut quinn::RecvStream) -> io::Result<String> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await.map_err(io::Error::other)?;
    let len = u16::from_le_bytes(len) as usize;
    if len == 0 || len > MAX_NAME_BYTES {
        return Err(io::Error::other("bad name length"));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await.map_err(io::Error::other)?;
    String::from_utf8(buf).map_err(io::Error::other)
}

pub async fn write_u64(send: &mut quinn::SendStream, v: u64) -> io::Result<()> {
    send.write_all(&v.to_le_bytes())
        .await
        .map_err(io::Error::other)
}

pub async fn read_u64(recv: &mut quinn::RecvStream) -> io::Result<u64> {
    let mut b = [0u8; 8];
    recv.read_exact(&mut b).await.map_err(io::Error::other)?;
    Ok(u64::from_le_bytes(b))
}

pub async fn write_u32(send: &mut quinn::SendStream, v: u32) -> io::Result<()> {
    send.write_all(&v.to_le_bytes())
        .await
        .map_err(io::Error::other)
}

pub async fn write_status(send: &mut quinn::SendStream, status: u8) -> io::Result<()> {
    send.write_all(&[status]).await.map_err(io::Error::other)
}

pub async fn read_status(recv: &mut quinn::RecvStream) -> io::Result<u8> {
    let mut b = [0u8; 1];
    recv.read_exact(&mut b).await.map_err(io::Error::other)?;
    Ok(b[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_basename_rules() {
        assert_eq!(sanitize_name("a.txt").as_deref(), Some("a.txt"));
        assert_eq!(sanitize_name("报告 final.pdf").as_deref(), Some("报告 final.pdf"));
        assert!(sanitize_name("../evil").is_none());
        assert!(sanitize_name("a/b").is_none());
        assert!(sanitize_name("a\\b").is_none());
        assert!(sanitize_name("C:\\x").is_none());
        assert!(sanitize_name("..").is_none());
        assert!(sanitize_name(".hidden").is_none());
        assert!(sanitize_name("trail.").is_none());
        assert!(sanitize_name("  ").is_none());
        assert!(sanitize_name("").is_none());
    }
}
