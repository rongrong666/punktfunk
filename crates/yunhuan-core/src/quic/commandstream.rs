//! Client-initiated command execution: one request/result JSON document per QUIC bi-stream,
//! multiplexed under clipstream's magic with kind 0x03. The caller supplies a unique id and
//! the host answers on the same stream; no middle-platform task queue is involved.

use std::io;

use serde::{Deserialize, Serialize};

use super::clipstream;

pub const COMMAND_STREAM_KIND: u8 = 0x03;
pub const MAX_COMMAND_BYTES: usize = 16 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommandRequest {
    pub id: String,
    pub command: String,
    #[serde(default = "default_shell")]
    pub shell: String,
    #[serde(default = "default_timeout")]
    pub timeout_sec: u64,
}

fn default_shell() -> String {
    "cmd".to_string()
}

fn default_timeout() -> u64 {
    30
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct CommandResponse {
    pub id: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub pid: Option<u32>,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}

async fn write_frame(send: &mut quinn::SendStream, bytes: &[u8], max: usize) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > max {
        return Err(io::Error::other("frame size out of range"));
    }
    send.write_all(&(bytes.len() as u32).to_le_bytes())
        .await
        .map_err(io::Error::other)?;
    send.write_all(bytes).await.map_err(io::Error::other)
}

async fn read_frame(recv: &mut quinn::RecvStream, max: usize) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await.map_err(io::Error::other)?;
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > max {
        return Err(io::Error::other("frame size out of range"));
    }
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body).await.map_err(io::Error::other)?;
    Ok(body)
}

pub async fn read_request(recv: &mut quinn::RecvStream) -> io::Result<CommandRequest> {
    let body = read_frame(recv, MAX_COMMAND_BYTES).await?;
    serde_json::from_slice(&body).map_err(io::Error::other)
}

pub async fn write_response(
    send: &mut quinn::SendStream,
    response: &CommandResponse,
) -> io::Result<()> {
    let body = serde_json::to_vec(response).map_err(io::Error::other)?;
    write_frame(send, &body, MAX_RESPONSE_BYTES).await?;
    let _ = send.finish();
    Ok(())
}

pub async fn send_command(
    conn: &quinn::Connection,
    request: &CommandRequest,
) -> io::Result<CommandResponse> {
    if request.id.trim().is_empty() || request.command.trim().is_empty() {
        return Err(io::Error::other("command id and text must not be empty"));
    }
    let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
    let _ = send.set_priority(-1);
    let mut hdr = Vec::with_capacity(5);
    hdr.extend_from_slice(clipstream::STREAM_MAGIC);
    hdr.push(COMMAND_STREAM_KIND);
    send.write_all(&hdr).await.map_err(io::Error::other)?;
    let body = serde_json::to_vec(request).map_err(io::Error::other)?;
    write_frame(&mut send, &body, MAX_COMMAND_BYTES).await?;
    let _ = send.finish();
    let body = read_frame(&mut recv, MAX_RESPONSE_BYTES).await?;
    serde_json::from_slice(&body).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_defaults_match_the_public_contract() {
        let req: CommandRequest = serde_json::from_str(r#"{"id":"a","command":"hostname"}"#).unwrap();
        assert_eq!(req.shell, "cmd");
        assert_eq!(req.timeout_sec, 30);
    }

    #[test]
    fn response_json_roundtrips() {
        let response = CommandResponse {
            id: "a".to_string(),
            status: "succeeded".to_string(),
            exit_code: Some(0),
            pid: Some(42),
            stdout: "主机名\n".to_string(),
            stderr: String::new(),
            duration_ms: 12,
        };
        let body = serde_json::to_vec(&response).unwrap();
        let back: CommandResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(back, response);
        assert!(body.len() < MAX_RESPONSE_BYTES);
    }
}
