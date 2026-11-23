//! Host-side native UDP gate. It forwards native QUIC and encrypted data packets to loopback
//! services, registers the device with cloud relays, and answers coordinated UDP punch requests.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::MAX_DATAGRAM;

pub const REGISTER_INTERVAL: Duration = Duration::from_secs(60);
const FLOW_IDLE: Duration = Duration::from_secs(120);

pub struct RegisterConfig {
    pub relays: Vec<SocketAddr>,
    /// Native host identity (SHA-256 certificate fingerprint), not a WG public key.
    pub public_key: [u8; 32],
    pub token: Option<Vec<u8>>,
    pub data_port: Option<u16>,
}

pub fn parse_register_list(value: &str) -> Result<Vec<SocketAddr>, String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry
                .to_socket_addrs()
                .map_err(|e| format!("register target {entry:?}: {e}"))?
                .next()
                .ok_or_else(|| format!("register target {entry:?}: no address"))
        })
        .collect()
}

pub struct ServerConfig {
    pub listen: SocketAddr,
    pub data_listen: SocketAddr,
    pub register: Option<RegisterConfig>,
    pub quic_target: SocketAddr,
    pub data_target: SocketAddr,
}

struct Flow {
    client: SocketAddr,
    upstream: UdpSocket,
    downstream: UdpSocket,
}

fn flow_reader(
    flow: Arc<Flow>,
    upstream: UdpSocket,
    flows: Arc<Mutex<HashMap<SocketAddr, Arc<Flow>>>>,
) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        match upstream.recv(&mut buf) {
            Ok(n) => {
                if let Err(e) = flow.downstream.send_to(&buf[..n], flow.client) {
                    eprintln!("[native-gate] reply to {}: {e}", flow.client);
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                flows.lock().unwrap().remove(&flow.client);
                return;
            }
            Err(_) => {
                flows.lock().unwrap().remove(&flow.client);
                return;
            }
        }
    }
}

fn serve_socket(
    sock: UdpSocket,
    target: SocketAddr,
    register: Option<(Vec<SocketAddr>, [u8; 32], Option<Vec<u8>>, Option<u16>)>,
    punch_enabled: bool,
) {
    if let Some((relays, identity, token, _)) = register {
        for relay in relays {
            let registration = crate::native::build_register(&identity, token.as_deref());
            let register_sock = sock.try_clone().expect("clone gate socket");
            thread::spawn(move || loop {
                if let Err(e) = register_sock.send_to(&registration, relay) {
                    eprintln!("[native-gate] register via {relay}: {e}");
                }
                thread::sleep(REGISTER_INTERVAL);
            });
        }
    }
    let flows: Arc<Mutex<HashMap<SocketAddr, Arc<Flow>>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(value) => value,
            Err(e) => {
                if e.kind() != io::ErrorKind::ConnectionReset {
                    eprintln!("[native-gate] recv: {e}");
                }
                continue;
            }
        };
        if punch_enabled {
            if let Some((client, nonce)) = crate::punch::parse_host_notice(&buf[..n]) {
                let punch_sock = sock.try_clone().expect("clone gate socket");
                thread::spawn(move || {
                    let punch = crate::punch::build_punch(&nonce);
                    for _ in 0..3 {
                        if let Err(e) = punch_sock.send_to(&punch, client) {
                            eprintln!("[native-gate] UDP punch to {client}: {e}");
                            return;
                        }
                        thread::sleep(Duration::from_millis(30));
                    }
                });
                continue;
            }
        }
        let flow = {
            let existing = flows.lock().unwrap().get(&src).cloned();
            match existing {
                Some(flow) => flow,
                None => {
                    let local = match crate::udp_bind(([127, 0, 0, 1], 0).into()) {
                        Ok(sock) => sock,
                        Err(e) => {
                            eprintln!("[native-gate] local bind: {e}");
                            continue;
                        }
                    };
                    if local.connect(target).is_err() {
                        continue;
                    }
                    let _ = local.set_read_timeout(Some(FLOW_IDLE));
                    let flow = Arc::new(Flow {
                        client: src,
                        upstream: local.try_clone().expect("clone local socket"),
                        downstream: sock.try_clone().expect("clone gate socket"),
                    });
                    flows.lock().unwrap().insert(src, flow.clone());
                    eprintln!("[native-gate] new native flow {src} → {target}");
                    let reader_flow = flow.clone();
                    let reader_flows = flows.clone();
                    thread::spawn(move || flow_reader(reader_flow, local, reader_flows));
                    flow
                }
            }
        };
        if let Err(e) = flow.upstream.send(&buf[..n]) {
            eprintln!("[native-gate] forward to {target}: {e}");
        }
    }
}

pub fn run_server(cfg: ServerConfig) -> io::Result<()> {
    let control = crate::udp_bind(cfg.listen)?;
    let data = crate::udp_bind(cfg.data_listen)?;
    let register = cfg.register.map(|register| {
        (
            register.relays,
            register.public_key,
            register.token,
            register.data_port,
        )
    });
    let data_register = register
        .as_ref()
        .map(|(relays, identity, token, data_port)| {
            (
                relays
                    .iter()
                    .map(|addr| {
                        SocketAddr::new(
                            addr.ip(),
                            data_port.unwrap_or(crate::native::RELAY_DATA_PORT),
                        )
                    })
                    .collect(),
                *identity,
                token.clone(),
                *data_port,
            )
        });
    thread::spawn(move || serve_socket(data, cfg.data_target, data_register, false));
    serve_socket(control, cfg.quic_target, register, true);
    Ok(())
}
