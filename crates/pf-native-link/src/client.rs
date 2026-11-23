//! Client-side native UDP proxy. The Punktfunk session dials loopback; this proxy carries its
//! native QUIC and encrypted data packets directly, or through the cloud relay after a failure.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::{telemetry, MAX_DATAGRAM};

const KIND_QUIC: u8 = 0;
const KIND_DATA: u8 = 1;

#[derive(Clone)]
pub struct RetargetHandle {
    inner: Arc<Mutex<SocketAddr>>,
}

impl RetargetHandle {
    pub fn new(initial: SocketAddr) -> Self {
        Self {
            inner: Arc::new(Mutex::new(initial)),
        }
    }

    pub fn set(&self, addr: SocketAddr) {
        *self.inner.lock().unwrap() = addr;
    }

    pub fn get(&self) -> SocketAddr {
        *self.inner.lock().unwrap()
    }
}

pub struct ClientConfig {
    pub server: SocketAddr,
    pub coordination: Option<SocketAddr>,
    pub retarget: Option<RetargetHandle>,
    pub target: [u8; 32],
    pub listen_quic: SocketAddr,
    pub listen_data: SocketAddr,
    pub data_target_port: u16,
    pub relay_data_port: u16,
}

struct Shared {
    wg: UdpSocket,
    retarget: Option<RetargetHandle>,
    upstream: Mutex<SocketAddr>,
    coordination: Option<SocketAddr>,
    punch_nonce: Mutex<Option<crate::punch::Nonce>>,
    target: [u8; 32],
    flows: Mutex<HashMap<(u8, u16), SocketAddr>>,
    quic_sock: UdpSocket,
    data_sock: UdpSocket,
    data_target_port: u16,
    relay_data_port: u16,
    bound: Mutex<Option<(SocketAddr, Instant)>>,
    stop: Option<Arc<AtomicBool>>,
    telemetry: Arc<telemetry::LinkCounters>,
}

impl Shared {
    fn stopped(&self) -> bool {
        self.stop
            .as_ref()
            .is_some_and(|s| s.load(Ordering::Relaxed))
    }

    fn upstream(&self) -> SocketAddr {
        *self.upstream.lock().unwrap()
    }

    fn data_upstream(&self) -> SocketAddr {
        let upstream = self.upstream();
        SocketAddr::new(
            upstream.ip(),
            if self.coordination == Some(upstream) {
                self.relay_data_port
            } else {
                self.data_target_port
            },
        )
    }
}

fn send_to(shared: &Shared, packet: &[u8], target: SocketAddr) -> io::Result<()> {
    let result = shared.wg.send_to(packet, target).map(|_| ());
    shared.telemetry.tx(packet.len(), result.is_ok());
    result
}

fn bind_relay(shared: &Shared, target: SocketAddr) {
    if shared
        .coordination
        .is_none_or(|coord| coord.ip() != target.ip())
    {
        return;
    }
    if shared
        .bound
        .lock()
        .unwrap()
        .is_some_and(|(addr, at)| addr == target && at.elapsed() < Duration::from_millis(250))
    {
        return;
    }
    let nonce = [0u8; crate::punch::NONCE_LEN];
    let packet = crate::native::build_bind(&shared.target, &nonce);
    match send_to(shared, &packet, target) {
        Ok(()) => *shared.bound.lock().unwrap() = Some((target, Instant::now())),
        Err(e) => eprintln!("[native-client] relay bind via {target}: {e}"),
    }
}

fn handle_coordination(shared: &Shared, src: SocketAddr, packet: &[u8]) -> bool {
    if shared.coordination != Some(src) {
        return false;
    }
    let Some((endpoint, nonce)) = crate::punch::parse_client_notice(packet) else {
        return false;
    };
    if *shared.punch_nonce.lock().unwrap() != Some(nonce) {
        return true;
    }
    *shared.punch_nonce.lock().unwrap() = None;
    *shared.upstream.lock().unwrap() = endpoint;
    *shared.bound.lock().unwrap() = None;
    if let Some(retarget) = &shared.retarget {
        retarget.set(endpoint);
    }
    eprintln!("[native-client] coordinated UDP punch: direct {endpoint}");
    let _ = send_to(shared, &crate::punch::build_punch(&nonce), endpoint);
    true
}

fn outer_reader(shared: Arc<Shared>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, src) = match shared.wg.recv_from(&mut buf) {
            Ok(value) => value,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if shared.stopped() {
                    return;
                }
                continue;
            }
            Err(e) => {
                shared.telemetry.rx_error();
                if e.kind() != io::ErrorKind::ConnectionReset {
                    eprintln!("[native-client] outer recv: {e}");
                }
                if shared.stopped() {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if handle_coordination(&shared, src, &buf[..n]) {
            continue;
        }
        let kind = if src == shared.upstream() {
            KIND_QUIC
        } else if src == shared.data_upstream() {
            KIND_DATA
        } else {
            continue;
        };
        shared.telemetry.rx(n);
        let sock = if kind == KIND_QUIC {
            &shared.quic_sock
        } else {
            &shared.data_sock
        };
        let destination = shared
            .flows
            .lock()
            .unwrap()
            .get(&(kind, src.port()))
            .copied();
        // The outer data port differs from the originating local port; native flows are keyed by
        // their sole local listener when no port match exists.
        if let Some(destination) = destination.or_else(|| {
            shared
                .flows
                .lock()
                .unwrap()
                .iter()
                .find(|((k, _), _)| *k == kind)
                .map(|(_, addr)| *addr)
        }) {
            let _ = sock.send_to(&buf[..n], destination);
        }
    }
}

fn local_reader(shared: Arc<Shared>, kind: u8) {
    let sock = if kind == KIND_QUIC {
        &shared.quic_sock
    } else {
        &shared.data_sock
    };
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(value) => value,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if shared.stopped() {
                    return;
                }
                continue;
            }
            Err(e) => {
                if shared.stopped() {
                    return;
                }
                if e.kind() != io::ErrorKind::ConnectionReset {
                    eprintln!("[native-client] local recv (kind {kind}): {e}");
                }
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if shared.stopped() {
            return;
        }
        shared.flows.lock().unwrap().insert((kind, src.port()), src);
        let target = if kind == KIND_QUIC {
            shared.upstream()
        } else {
            shared.data_upstream()
        };
        bind_relay(&shared, target);
        let _ = send_to(&shared, &buf[..n], target);
    }
}

pub fn run_client(cfg: ClientConfig) -> io::Result<()> {
    run_client_impl(cfg, None)
}

pub fn run_client_stoppable(cfg: ClientConfig, stop: Arc<AtomicBool>) -> io::Result<()> {
    run_client_impl(cfg, Some(stop))
}

fn run_client_impl(cfg: ClientConfig, stop: Option<Arc<AtomicBool>>) -> io::Result<()> {
    let wg = crate::udp_bind((Ipv4Addr::UNSPECIFIED, 0).into())?;
    let quic_sock = crate::udp_bind(cfg.listen_quic)?;
    let data_sock = crate::udp_bind(cfg.listen_data)?;
    if stop.is_some() {
        let timeout = Some(Duration::from_millis(250));
        wg.set_read_timeout(timeout)?;
        quic_sock.set_read_timeout(timeout)?;
        data_sock.set_read_timeout(timeout)?;
    }
    eprintln!(
        "[native-client] {} <- QUIC {} data {} (direct/relay)",
        cfg.server, cfg.listen_quic, cfg.listen_data
    );
    let shared = Arc::new(Shared {
        wg,
        retarget: cfg.retarget,
        upstream: Mutex::new(cfg.server),
        coordination: cfg.coordination,
        punch_nonce: Mutex::new(None),
        target: cfg.target,
        flows: Mutex::new(HashMap::new()),
        quic_sock,
        data_sock,
        data_target_port: cfg.data_target_port,
        relay_data_port: cfg.relay_data_port,
        bound: Mutex::new(None),
        stop,
        telemetry: Arc::new(Default::default()),
    });
    let telemetry_shared = shared.clone();
    telemetry::spawn_logger(
        "client",
        shared.telemetry.clone(),
        move || telemetry_shared.upstream.lock().unwrap().to_string(),
        shared.stop.clone(),
    );

    if shared.coordination == Some(cfg.server) {
        bind_relay(&shared, cfg.server);
    } else if let Some(coordinator) = shared.coordination {
        let mut nonce = [0u8; crate::punch::NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
        *shared.punch_nonce.lock().unwrap() = Some(nonce);
        let request = crate::punch::build_request(&shared.target, &nonce);
        for _ in 0..3 {
            if let Err(e) = send_to(&shared, &request, coordinator) {
                eprintln!("[native-client] punch coordination via {coordinator}: {e}");
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
    }

    let reader = shared.clone();
    thread::spawn(move || outer_reader(reader));
    let quic = shared.clone();
    thread::spawn(move || local_reader(quic, KIND_QUIC));
    let data = shared.clone();
    thread::spawn(move || local_reader(data, KIND_DATA));

    let mut applied = cfg.server;
    loop {
        thread::sleep(Duration::from_millis(250));
        if shared.stopped() {
            return Ok(());
        }
        if let Some(handle) = &shared.retarget {
            let want = handle.get();
            if want != applied {
                eprintln!("[native-client] upstream {applied} → {want}");
                applied = want;
                *shared.upstream.lock().unwrap() = want;
                *shared.bound.lock().unwrap() = None;
                bind_relay(&shared, want);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retarget_handle_round_trips() {
        let a = "203.0.113.8:9777".parse().unwrap();
        let b = "203.0.113.9:21999".parse().unwrap();
        let handle = RetargetHandle::new(a);
        handle.set(b);
        assert_eq!(handle.get(), b);
        assert_eq!(handle.clone().get(), b);
    }
}
