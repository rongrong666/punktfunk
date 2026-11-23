//! Public device-ID directory. It stores only a numeric lookup label and a WireGuard public key.
//! Access passwords are deliberately absent from this protocol.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};

use crate::identity::{device_id, validate_device_id};

const MAX_DEVICES: usize = 4096;
const DEVICE_TTL: Duration = Duration::from_secs(180);
const MAX_REQUEST: usize = 8192;
const MAX_BODY: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub pubkey: String,
    /// Public UDP endpoint learned from the peer's hub registration, used for direct-first dial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
}

#[derive(Default)]
pub struct Directory {
    devices: HashMap<String, (Device, u64)>,
}

impl Directory {
    fn evict_expired(&mut self, now_ms: u64) {
        let ttl = DEVICE_TTL.as_millis() as u64;
        self.devices
            .retain(|_, (_, seen)| now_ms.saturating_sub(*seen) < ttl);
    }

    pub fn register(&mut self, pubkey: [u8; 32], now_ms: u64) -> Result<Device, String> {
        self.evict_expired(now_ms);
        let mut device = Device {
            id: device_id(&pubkey),
            pubkey: B64.encode(pubkey),
            endpoint: None,
        };
        if let Some((existing, _)) = self.devices.get(&device.id) {
            if existing.pubkey != device.pubkey {
                return Err("device ID collision".into());
            }
            device.endpoint = existing.endpoint.clone();
        } else if self.devices.len() >= MAX_DEVICES {
            return Err("device directory full".into());
        }
        self.devices
            .insert(device.id.clone(), (device.clone(), now_ms));
        Ok(device)
    }

    pub fn note_endpoint(
        &mut self,
        pubkey: [u8; 32],
        endpoint: std::net::SocketAddr,
        now_ms: u64,
    ) -> Result<Device, String> {
        let mut device = self.register(pubkey, now_ms)?;
        device.endpoint = Some(endpoint.to_string());
        self.devices
            .insert(device.id.clone(), (device.clone(), now_ms));
        Ok(device)
    }

    pub fn get(&mut self, id: &str, now_ms: u64) -> Option<Device> {
        self.evict_expired(now_ms);
        self.devices.get(id).map(|(device, _)| device.clone())
    }
}

fn response(stream: &mut TcpStream, status: &str, body: &str) {
    let body = body.as_bytes();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

fn read_request(stream: &mut TcpStream) -> io::Result<Option<(String, String, Vec<u8>)>> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut data = Vec::with_capacity(1024);
    let header_end = loop {
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if data.len() >= MAX_REQUEST {
            return Ok(None);
        }
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        data.extend_from_slice(&buf[..n]);
    };
    let headers = String::from_utf8_lossy(&data[..header_end]);
    let mut lines = headers.split("\r\n");
    let request = lines.next().unwrap_or_default();
    let mut parts = request.split_whitespace();
    let (Some(method), Some(path), Some(_)) = (parts.next(), parts.next(), parts.next()) else {
        return Ok(None);
    };
    let mut content_length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = match value.trim().parse() {
                    Ok(n) if n <= MAX_BODY => n,
                    _ => return Ok(None),
                };
            }
        }
    }
    let (method, path) = (method.to_string(), path.to_string());
    if data.len() < header_end + content_length {
        let remaining = header_end + content_length - data.len();
        let mut body = vec![0u8; remaining];
        stream.read_exact(&mut body)?;
        data.extend_from_slice(&body);
    }
    Ok(Some((
        method,
        path,
        data[header_end..header_end + content_length].to_vec(),
    )))
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn handle(stream: &mut TcpStream, directory: &Arc<Mutex<Directory>>) {
    let Ok(Some((method, path, body))) = read_request(stream) else {
        response(stream, "400 Bad Request", r#"{"error":"bad request"}"#);
        return;
    };
    let now_ms = now_ms();
    if method == "GET" {
        let id = path.strip_prefix("/device/").unwrap_or_default();
        if !validate_device_id(id) {
            response(stream, "404 Not Found", r#"{"error":"not found"}"#);
            return;
        }
        if let Some(device) = directory.lock().unwrap().get(id, now_ms) {
            let body = serde_json::to_string(&device).unwrap_or_default();
            response(stream, "200 OK", &body);
        } else {
            response(stream, "404 Not Found", r#"{"error":"offline"}"#);
        }
        return;
    }
    if method == "POST" && path == "/register" {
        #[derive(Deserialize)]
        struct Register {
            pubkey: String,
        }
        let parsed = serde_json::from_slice::<Register>(&body)
            .ok()
            .and_then(|r| B64.decode(r.pubkey).ok())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
        let Some(pubkey) = parsed else {
            response(stream, "400 Bad Request", r#"{"error":"bad public key"}"#);
            return;
        };
        match directory.lock().unwrap().register(pubkey, now_ms) {
            Ok(device) => {
                let body = serde_json::to_string(&device).unwrap_or_default();
                response(stream, "200 OK", &body);
            }
            Err(error) => {
                let body = serde_json::to_string(&serde_json::json!({ "error": error }))
                    .unwrap_or_default();
                response(stream, "409 Conflict", &body);
            }
        }
        return;
    }
    response(stream, "404 Not Found", r#"{"error":"not found"}"#);
}

pub fn serve(addr: std::net::SocketAddr) -> io::Result<()> {
    serve_with_store(addr, Arc::new(Mutex::new(Directory::default())))
}

pub fn serve_with_store(
    addr: std::net::SocketAddr,
    directory: Arc<Mutex<Directory>>,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    eprintln!("[native-directory] listening on http://{addr}");
    for connection in listener.incoming() {
        let Ok(mut stream) = connection else { continue };
        let directory = directory.clone();
        std::thread::spawn(move || handle(&mut stream, &directory));
    }
    Ok(())
}

fn endpoint(base_url: &str, path: &str) -> String {
    format!("{}{}", base_url.trim_end_matches('/'), path)
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .user_agent("punktfunk-peer")
        .build()
        .into()
}

fn decode_body(body: &[u8]) -> Result<Device, String> {
    serde_json::from_slice(body).map_err(|e| format!("directory JSON: {e}"))
}

pub fn register(base_url: &str, pubkey: &[u8; 32]) -> Result<Device, String> {
    let body = serde_json::to_vec(&serde_json::json!({ "pubkey": B64.encode(pubkey) }))
        .map_err(|e| e.to_string())?;
    let response = agent()
        .post(endpoint(base_url, "/register"))
        .header("Content-Type", "application/json")
        .send(body)
        .map_err(|e| format!("directory register: {e}"))?;
    let body = response
        .into_body()
        .read_to_vec()
        .map_err(|e| format!("directory response: {e}"))?;
    decode_body(&body)
}

pub fn lookup(base_url: &str, id: &str) -> Result<Device, String> {
    if !validate_device_id(id) {
        return Err("device ID must contain exactly 9 digits".into());
    }
    let response = agent()
        .get(endpoint(base_url, &format!("/device/{id}")))
        .call()
        .map_err(|e| format!("device offline or directory unavailable: {e}"))?;
    let body = response
        .into_body()
        .read_to_vec()
        .map_err(|e| format!("directory response: {e}"))?;
    let device = decode_body(&body)?;
    let pubkey = B64
        .decode(&device.pubkey)
        .map_err(|e| format!("directory public key: {e}"))?;
    let pubkey: [u8; 32] = pubkey
        .try_into()
        .map_err(|_| "directory public key must be 32 bytes".to_string())?;
    if device.id != id || device_id(&pubkey) != id {
        return Err("directory returned an invalid device binding".into());
    }
    Ok(device)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_looks_up_and_expires_devices() {
        let mut directory = Directory::default();
        let device = directory.register([7u8; 32], 100).unwrap();
        assert_eq!(device, directory.get(&device.id, 200).unwrap());
        directory
            .note_endpoint([7u8; 32], "203.0.113.8:9777".parse().unwrap(), 300)
            .unwrap();
        assert_eq!(
            directory.get(&device.id, 300).unwrap().endpoint.as_deref(),
            Some("203.0.113.8:9777")
        );
        directory.register([7u8; 32], 400).unwrap();
        assert!(directory.get(&device.id, 400).unwrap().endpoint.is_some());
        assert!(directory
            .get(&device.id, 400 + DEVICE_TTL.as_millis() as u64)
            .is_none());
    }

    #[test]
    fn directory_round_trip_over_http() {
        let addr = {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.local_addr().unwrap()
        };
        std::thread::spawn(move || serve(addr).unwrap());
        let url = format!("http://{addr}");
        let expected = register(&url, &[9u8; 32]).unwrap();
        let actual = lookup(&url, &expected.id).unwrap();
        assert_eq!(actual, expected);
        assert!(lookup(&url, "00000000").is_err());
        assert!(lookup(&url, "not-an-id").is_err());
    }

    #[test]
    #[ignore = "set PUNKTFUNK_TEST_DIRECTORY to the deployed directory URL"]
    fn deployed_directory_round_trip() {
        let url = std::env::var("PUNKTFUNK_TEST_DIRECTORY").expect("PUNKTFUNK_TEST_DIRECTORY");
        let mut key = [0u8; 32];
        getrandom::getrandom(&mut key).unwrap();
        let expected = register(&url, &key).unwrap();
        assert_eq!(lookup(&url, &expected.id).unwrap(), expected);
    }
}
