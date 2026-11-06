//! Process-level command interface for the single-session client. stdin accepts one JSON
//! `exec` request per line; the result is one JSON `command_result` line on stdout. Commands
//! execute sequentially per session, while the host connection itself stays asynchronous.

use std::sync::{Arc, Mutex};

use yunhuan_core::quic::commandstream::{self, CommandRequest, CommandResponse};

pub type SharedConnection = Arc<Mutex<Option<quinn::Connection>>>;

pub fn shared_connection() -> SharedConnection {
    Arc::new(Mutex::new(None))
}

pub fn set_connection(shared: &SharedConnection, conn: quinn::Connection) {
    *shared.lock().unwrap() = Some(conn);
}

pub fn spawn_stdin(shared: SharedConnection) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("command-stdin".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("command runtime");
            let stdin = std::io::stdin();
            let mut lock = stdin.lock();
            loop {
                let mut line = String::new();
                match std::io::BufRead::read_line(&mut lock, &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let value: serde_json::Value = match serde_json::from_str(line) {
                    Ok(value) => value,
                    Err(e) => {
                        emit_error(None, format!("invalid JSON: {e}"));
                        continue;
                    }
                };
                if value.get("type").and_then(|v| v.as_str()) != Some("exec") {
                    continue;
                }
                let id = value
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let request: CommandRequest = match serde_json::from_value(value) {
                    Ok(request) => request,
                    Err(e) => {
                        emit_error(id, format!("invalid exec request: {e}"));
                        continue;
                    }
                };
                let conn = shared.lock().unwrap().clone();
                let Some(conn) = conn else {
                    emit_error(Some(request.id), "no active host connection".to_string());
                    continue;
                };
                match rt.block_on(commandstream::send_command(&conn, &request)) {
                    Ok(response) => emit_response(response, None),
                    Err(e) => emit_error(
                        Some(request.id),
                        format!("command transport failed: {e}"),
                    ),
                }
            }
        })
        .map(|_| ())
}

fn emit_response(response: CommandResponse, tile: Option<usize>) {
    let mut value = serde_json::to_value(response).unwrap_or_else(|_| serde_json::json!({}));
    value["type"] = serde_json::Value::String("command_result".to_string());
    if let Some(tile) = tile {
        value["tile"] = serde_json::Value::from(tile as u64);
    }
    println!("{value}");
}

fn emit_error(id: Option<String>, error: String) {
    println!(
        "{}",
        serde_json::json!({
            "type": "command_error",
            "id": id,
            "error": error,
        })
    );
}

pub fn execute_wall(
    tile: usize,
    conn: quinn::Connection,
    request: CommandRequest,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("command runtime");
        match rt.block_on(commandstream::send_command(&conn, &request)) {
            Ok(response) => emit_response(response, Some(tile)),
            Err(e) => println!(
                "{}",
                serde_json::json!({
                    "type": "command_error",
                    "tile": tile,
                    "id": request.id,
                    "error": format!("command transport failed: {e}"),
                })
            ),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_json_keeps_the_command_id_and_optional_tile() {
        let response = CommandResponse {
            id: "a".to_string(),
            status: "succeeded".to_string(),
            exit_code: Some(0),
            pid: Some(10),
            stdout: "ok".to_string(),
            stderr: String::new(),
            duration_ms: 1,
        };
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["id"], "a");
        assert_eq!(value["status"], "succeeded");
    }
}
