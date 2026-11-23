//! Native punktfunk/1 relay and UDP hole-punch coordination. No WireGuard packets or keys are
//! involved: relay flows carry native QUIC/UDP datagrams, which remain encrypted end to end.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::directory::{now_ms, Directory};
use crate::MAX_DATAGRAM;

const REGISTER_TTL: Duration = Duration::from_secs(180);
const FLOW_IDLE: Duration = Duration::from_secs(60);
const RATE_PER_IP_SEC: usize = 20;

#[derive(Default)]
struct RateLimiter {
    hits: HashMap<IpAddr, std::collections::VecDeque<u64>>,
}

impl RateLimiter {
    fn allow(&mut self, ip: IpAddr, now_ms: u64) -> bool {
        let hits = self.hits.entry(ip).or_default();
        while hits
            .front()
            .is_some_and(|at| now_ms.saturating_sub(*at) >= 1000)
        {
            hits.pop_front();
        }
        if hits.len() >= RATE_PER_IP_SEC {
            return false;
        }
        hits.push_back(now_ms);
        true
    }
}

struct Registration {
    identity: [u8; 32],
    expires_ms: u64,
}

#[derive(Default)]
struct NativeState {
    registrations: HashMap<SocketAddr, Registration>,
    flows: HashMap<SocketAddr, SocketAddr>,
    host_routes: HashMap<SocketAddr, SocketAddr>,
}

impl NativeState {
    fn register(&mut self, endpoint: SocketAddr, identity: [u8; 32], now: u64, max: usize) -> bool {
        if !self.registrations.contains_key(&endpoint) && self.registrations.len() >= max {
            return false;
        }
        self.registrations.insert(
            endpoint,
            Registration {
                identity,
                expires_ms: now + REGISTER_TTL.as_millis() as u64,
            },
        );
        true
    }

    fn endpoint_for(&self, identity: &[u8; 32], now: u64) -> Option<SocketAddr> {
        self.registrations
            .iter()
            .find(|(_, r)| &r.identity == identity && r.expires_ms > now)
            .map(|(endpoint, _)| *endpoint)
    }

    fn bind(&mut self, client: SocketAddr, host: SocketAddr) {
        self.flows.insert(client, host);
        self.host_routes.insert(host, client);
    }

    fn route(&self, src: SocketAddr, now: u64) -> Option<SocketAddr> {
        if self
            .registrations
            .get(&src)
            .is_some_and(|r| r.expires_ms > now)
        {
            self.host_routes.get(&src).copied()
        } else {
            self.flows.get(&src).copied()
        }
    }

    fn evict(&mut self, now: u64) {
        self.registrations.retain(|_, r| r.expires_ms > now);
        let stale: Vec<SocketAddr> = self
            .flows
            .iter()
            .filter(|(_, host)| {
                self.registrations
                    .get(host)
                    .is_none_or(|r| r.expires_ms <= now)
            })
            .map(|(client, _)| *client)
            .collect();
        for client in stale {
            self.flows.remove(&client);
        }
        self.host_routes
            .retain(|_, client| self.flows.contains_key(client));
    }
}

#[derive(Default, Clone, serde::Serialize)]
pub struct AdminState {
    pub started_unix: u64,
    pub hosts: Vec<AdminHost>,
    pub flows: Vec<AdminFlow>,
}

#[derive(Clone, serde::Serialize)]
pub struct AdminHost {
    pub endpoint: String,
    pub pubkey: String,
    pub expires_in_s: u64,
}

#[derive(Clone, serde::Serialize)]
pub struct AdminFlow {
    pub client: String,
    pub host: String,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub idle_s: u64,
}

pub struct HubOpts {
    pub token: Option<Vec<u8>>,
    pub directory: Option<Arc<Mutex<Directory>>>,
    pub rate: u32,
    pub max_hosts: usize,
    pub admin: Option<SocketAddr>,
    pub admin_token: Option<String>,
}

fn serve_admin(addr: SocketAddr, token: Option<String>, state: Arc<Mutex<AdminState>>) {
    use std::io::{Read, Write};
    let listener = match std::net::TcpListener::bind(addr) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("[punktfunk-relay] admin bind {addr}: {e}");
            return;
        }
    };
    for connection in listener.incoming() {
        let Ok(mut stream) = connection else { continue };
        let mut buf = [0u8; 8192];
        let Ok(n) = stream.read(&mut buf) else {
            continue;
        };
        let request = String::from_utf8_lossy(&buf[..n]);
        let authorized = token.as_ref().is_none_or(|token| {
            request.contains(&format!("Bearer {token}"))
                || request.contains(&format!("token={token}"))
        });
        let (status, body) = if !request.starts_with("GET /state") {
            ("404 Not Found", "{}".to_string())
        } else if !authorized {
            ("401 Unauthorized", "{\"error\":\"bad token\"}".into())
        } else {
            (
                "200 OK",
                serde_json::to_string(&*state.lock().unwrap()).unwrap_or_default(),
            )
        };
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
    }
}

fn refresh_admin(
    state: &Arc<Mutex<AdminState>>,
    native: &NativeState,
    now: u64,
    started_unix: u64,
) {
    use base64::Engine as _;
    let mut admin = state.lock().unwrap();
    admin.started_unix = started_unix;
    admin.hosts = native
        .registrations
        .iter()
        .map(|(endpoint, registration)| AdminHost {
            endpoint: endpoint.to_string(),
            pubkey: base64::engine::general_purpose::STANDARD.encode(registration.identity),
            expires_in_s: registration.expires_ms.saturating_sub(now) / 1000,
        })
        .collect();
    admin.flows = native
        .flows
        .iter()
        .map(|(client, host)| AdminFlow {
            client: client.to_string(),
            host: host.to_string(),
            up_bytes: 0,
            down_bytes: 0,
            idle_s: 0,
        })
        .collect();
}

pub fn serve_hub(sock: UdpSocket, opts: HubOpts) {
    let listen_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    if opts.token.is_none() {
        eprintln!("[punktfunk-relay] hub :{listen_port} accepts registrations without a token");
    }
    if let Err(e) = sock.set_read_timeout(Some(Duration::from_secs(1))) {
        eprintln!("[punktfunk-relay] hub :{listen_port} read timeout: {e}");
        return;
    }
    let started_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let admin = opts.admin.map(|addr| {
        let state = Arc::new(Mutex::new(AdminState {
            started_unix,
            ..Default::default()
        }));
        let worker_state = state.clone();
        std::thread::spawn(move || serve_admin(addr, opts.admin_token, worker_state));
        state
    });
    let mut native = NativeState::default();
    let mut limiter = RateLimiter::default();
    let mut last_activity: HashMap<SocketAddr, u64> = HashMap::new();
    let mut buf = vec![0u8; MAX_DATAGRAM];
    eprintln!("[punktfunk-relay] native hub listening on :{listen_port}");
    loop {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(value) => value,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                let now = now_ms();
                native.evict(now);
                let stale: Vec<SocketAddr> = last_activity
                    .iter()
                    .filter(|(_, at)| now.saturating_sub(**at) >= FLOW_IDLE.as_millis() as u64)
                    .map(|(client, _)| *client)
                    .collect();
                for client in stale {
                    if let Some(host) = native.flows.remove(&client) {
                        native.host_routes.remove(&host);
                    }
                    last_activity.remove(&client);
                }
                continue;
            }
            Err(e) => {
                eprintln!("[punktfunk-relay] hub :{listen_port} recv: {e}");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let packet = &buf[..n];
        let now = now_ms();
        if let Some(identity) = crate::native::parse_register(packet, opts.token.as_deref()) {
            if native.register(src, identity, now, opts.max_hosts) {
                if let Some(directory) = &opts.directory {
                    if let Err(e) = directory.lock().unwrap().note_endpoint(identity, src, now) {
                        eprintln!("[punktfunk-relay] directory publish failed: {e}");
                    }
                }
                eprintln!("[punktfunk-relay] native peer registered: {src} on :{listen_port}");
            }
        } else if let Some((target, nonce)) = crate::punch::parse_request(packet) {
            if !limiter.allow(src.ip(), now) {
                continue;
            }
            let Some(host) = native.endpoint_for(&target, now) else {
                continue;
            };
            let to_host = crate::punch::build_host_notice(src, &nonce);
            let to_client = crate::punch::build_client_notice(host, &nonce);
            if sock.send_to(&to_host, host).is_ok() {
                let _ = sock.send_to(&to_client, src);
            }
        } else if let Some((target, _)) = crate::native::parse_bind(packet) {
            if let Some(host) = native.endpoint_for(&target, now) {
                native.bind(src, host);
                last_activity.insert(src, now);
                eprintln!("[punktfunk-relay] native flow bound: {src} ↔ {host} on :{listen_port}");
            }
        } else if let Some(destination) = native.route(src, now) {
            if native.registrations.contains_key(&src) {
                if let Some(client) = native.host_routes.get(&src) {
                    last_activity.insert(*client, now);
                }
            } else {
                last_activity.insert(src, now);
            }
            if let Err(e) = sock.send_to(packet, destination) {
                eprintln!("[punktfunk-relay] native forward to {destination}: {e}");
            }
        }
        if let Some(admin) = &admin {
            refresh_admin(admin, &native, now, started_unix);
        }
        let _ = opts.rate;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        format!("203.0.113.9:{port}").parse().unwrap()
    }

    #[test]
    fn native_registration_binding_and_expiry() {
        let mut state = NativeState::default();
        assert!(state.register(addr(9777), [7u8; 32], 100, 2));
        assert_eq!(state.endpoint_for(&[7u8; 32], 200), Some(addr(9777)));
        state.bind(addr(5000), addr(9777));
        assert_eq!(state.route(addr(5000), 200), Some(addr(9777)));
        assert_eq!(state.route(addr(9777), 200), Some(addr(5000)));
        state.evict(100 + REGISTER_TTL.as_millis() as u64);
        assert_eq!(state.endpoint_for(&[7u8; 32], 200), None);
        assert!(state.flows.is_empty());
    }

    #[test]
    fn rate_limit_is_per_source_ip() {
        let mut limiter = RateLimiter::default();
        let ip = "203.0.113.9".parse().unwrap();
        for _ in 0..RATE_PER_IP_SEC {
            assert!(limiter.allow(ip, 0));
        }
        assert!(!limiter.allow(ip, 0));
        assert!(limiter.allow(ip, 1001));
    }
}
