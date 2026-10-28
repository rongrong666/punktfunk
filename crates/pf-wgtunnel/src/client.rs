//! Client-side WireGuard relay.
//!
//! Listens on loopback for the punktfunk client's QUIC socket (default
//! 127.0.0.1:9777) and data socket (default 127.0.0.1:9778), wraps every
//! datagram in a synthetic IPv4/UDP packet, encrypts it and ships it to the
//! server's single public UDP port. Replies are sent back to the originating
//! local socket *from* the matching loopback listener, so the punktfunk
//! client sees exactly the address it dialed.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use boringtun::crypto::{X25519PublicKey, X25519SecretKey};
use boringtun::noise::{Tunn, TunnResult};

use crate::ippkt;
use crate::server::HOST_IP;
use crate::{encapsulate_and_send, MAX_DATAGRAM};

/// Fixed inner tunnel address of the client side.
pub const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 2);

const KIND_QUIC: u8 = 0;
const KIND_DATA: u8 = 1;

/// A live handle that moves a running client relay's upstream. Read by the
/// relay's 250 ms timer tick; a change re-`connect`s the WG socket and starts a
/// fresh handshake so a stateful relay can bind the new path.
#[derive(Clone)]
pub struct RetargetHandle {
    inner: Arc<Mutex<SocketAddr>>,
}

impl RetargetHandle {
    pub fn new(initial: SocketAddr) -> RetargetHandle {
        RetargetHandle {
            inner: Arc::new(Mutex::new(initial)),
        }
    }

    /// Point the tunnel at `addr` from the relay's next timer tick.
    pub fn set(&self, addr: SocketAddr) {
        *self.inner.lock().unwrap() = addr;
    }

    pub fn get(&self) -> SocketAddr {
        *self.inner.lock().unwrap()
    }
}

pub struct ClientConfig {
    /// Public server address (host gate).
    pub server: SocketAddr,
    /// Live upstream-retarget handle (the relay-fallback switch): the timer
    /// thread applies a changed value by re-`connect`ing the WG socket and
    /// initiating a fresh handshake through the new path.
    /// `None` = fixed upstream.
    pub retarget: Option<RetargetHandle>,
    /// This client's static private key.
    pub private_key: X25519SecretKey,
    /// Server's static public key.
    pub server_public: X25519PublicKey,
    /// Loopback listener for the QUIC control plane.
    pub listen_quic: SocketAddr,
    /// Loopback listener for the video data plane.
    pub listen_data: SocketAddr,
    /// Service port the host gate expects for QUIC inner packets
    /// (defaults to `listen_quic.port()`; override when the local listener
    /// cannot use the same port number as the server's QUIC endpoint).
    pub quic_target_port: u16,
    /// Same for the video data plane (defaults to `listen_data.port()`).
    pub data_target_port: u16,
}

struct Shared {
    tunn: Tunn,
    wg: UdpSocket,
    retarget: Option<RetargetHandle>,
    /// (kind, local client source port) -> local client address.
    flows: Mutex<HashMap<(u8, u16), SocketAddr>>,
    quic_sock: UdpSocket,
    data_sock: UdpSocket,
    /// Host-side service ports: written as the inner destination port and
    /// matched against the reply's inner source port. May differ from the
    /// local listen ports (see `ClientConfig::quic_target_port`).
    quic_svc: u16,
    data_svc: u16,
    /// Set when run under [`run_client_stoppable`]: every blocking recv then runs with a
    /// timeout and every loop re-checks this flag, so the relay unwinds (and releases its
    /// loopback ports) when the owner — an in-process screen wall — is torn down.
    stop: Option<Arc<AtomicBool>>,
}

impl Shared {
    fn stopped(&self) -> bool {
        self.stop
            .as_ref()
            .is_some_and(|s| s.load(Ordering::Relaxed))
    }
}

fn send_wg(shared: &Shared, pkt: &[u8]) -> io::Result<()> {
    shared.wg.send(pkt).map(|_| ())
}

/// WireGuard socket reader: decrypt and hand inner packets back to the
/// originating local client socket.
fn wg_reader(shared: Arc<Shared>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let n = match shared.wg.recv(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                // A read timeout is only the stop-check cadence (set when stoppable).
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut {
                    if shared.stopped() {
                        return;
                    }
                    continue;
                }
                // UDP WSAECONNRESET (10054) = ICMP port-unreachable for a
                // previous send (server rebooting etc.), not a socket fault.
                if e.kind() != io::ErrorKind::ConnectionReset {
                    eprintln!("[wgtunnel-client] wg recv: {e}");
                }
                if shared.stopped() {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if shared.stopped() {
            return;
        }
        let datagram = buf[..n].to_vec();
        let mut data: &[u8] = &datagram;
        loop {
            let mut dst = vec![0u8; MAX_DATAGRAM];
            match shared.tunn.decapsulate(None, data, &mut dst) {
                TunnResult::WriteToNetwork(pkt) => {
                    let v = pkt.to_vec();
                    let _ = send_wg(&shared, &v);
                }
                TunnResult::WriteToTunnelV4(pkt, _) => {
                    let v = pkt.to_vec();
                    deliver_inner(&shared, &v);
                }
                _ => break,
            }
            data = &[];
        }
    }
}

fn deliver_inner(shared: &Shared, inner_bytes: &[u8]) {
    let Some(inner) = ippkt::parse_udp(inner_bytes) else {
        return;
    };
    let (kind, sock) = if inner.src_port == shared.quic_svc {
        (KIND_QUIC, &shared.quic_sock)
    } else if inner.src_port == shared.data_svc {
        (KIND_DATA, &shared.data_sock)
    } else {
        return;
    };
    let addr = shared
        .flows
        .lock()
        .unwrap()
        .get(&(kind, inner.dst_port))
        .copied();
    if let Some(addr) = addr {
        let _ = sock.send_to(&inner.payload, addr);
    }
}

/// Loopback listener for one punktfunk client socket (QUIC or data).
fn local_reader(shared: Arc<Shared>, kind: u8, svc_port: u16) {
    let sock = if kind == KIND_QUIC {
        &shared.quic_sock
    } else {
        &shared.data_sock
    };
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) => {
                // A read timeout is only the stop-check cadence (set when stoppable).
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut {
                    if shared.stopped() {
                        return;
                    }
                    continue;
                }
                eprintln!("[wgtunnel-client] local recv (kind {kind}): {e}");
                if shared.stopped() {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if shared.stopped() {
            return;
        }
        shared.flows.lock().unwrap().insert((kind, src.port()), src);
        let inner = ippkt::build_udp(CLIENT_IP, src.port(), HOST_IP, svc_port, &buf[..n]);
        let _ = encapsulate_and_send(&shared.tunn, &inner, &|pkt| send_wg(&shared, pkt));
    }
}

/// Run the relay forever. Blocks the calling thread.
pub fn run_client(cfg: ClientConfig) -> io::Result<()> {
    run_client_impl(cfg, None)
}

/// Run the relay until `stop` is set, then unwind every thread and release the loopback
/// ports. Blocks the calling thread. For an in-process owner (the shell's embedded screen
/// wall) that tears the relay down without exiting — unlike [`run_client`], whose threads
/// and ports live as long as the process.
pub fn run_client_stoppable(cfg: ClientConfig, stop: Arc<AtomicBool>) -> io::Result<()> {
    run_client_impl(cfg, Some(stop))
}

fn run_client_impl(cfg: ClientConfig, stop: Option<Arc<AtomicBool>>) -> io::Result<()> {
    let wg = crate::udp_bind((Ipv4Addr::UNSPECIFIED, 0).into())?;
    wg.connect(cfg.server)?;
    let quic_sock = crate::udp_bind(cfg.listen_quic)?;
    let data_sock = crate::udp_bind(cfg.listen_data)?;
    // Stoppable relays poll: a read timeout is what lets each blocked reader re-check the
    // flag (Windows has no clean "unblock another thread's recv" short of closing the
    // socket, and closing first would race an in-flight decrypt).
    if stop.is_some() {
        let t = Some(Duration::from_millis(250));
        wg.set_read_timeout(t)?;
        quic_sock.set_read_timeout(t)?;
        data_sock.set_read_timeout(t)?;
    }
    eprintln!(
        "[wgtunnel-client] {} <- quic {} data {} (server {})",
        cfg.server,
        cfg.listen_quic,
        cfg.listen_data,
        cfg.server
    );

    let tunn = Tunn::new(
        Arc::new(cfg.private_key),
        Arc::new(cfg.server_public),
        None,
        Some(25), // persistent keepalive keeps NAT mappings open
        0,
        None,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

    let shared = Arc::new(Shared {
        tunn: *tunn,
        wg,
        retarget: cfg.retarget,
        flows: Mutex::new(HashMap::new()),
        quic_svc: cfg.quic_target_port,
        data_svc: cfg.data_target_port,
        quic_sock,
        data_sock,
        stop,
    });

    // Kick off the handshake immediately so the first datagrams have a
    // session waiting for them (encapsulate would start one anyway).
    {
        let mut dst = [0u8; 2048];
        if let TunnResult::WriteToNetwork(pkt) =
            shared.tunn.format_handshake_initiation(&mut dst, false)
        {
            let v = pkt.to_vec();
            let _ = send_wg(&shared, &v);
        }
    }

    let s1 = Arc::clone(&shared);
    thread::spawn(move || wg_reader(s1));
    let s2 = Arc::clone(&shared);
    let qp = shared.quic_svc;
    thread::spawn(move || local_reader(s2, KIND_QUIC, qp));
    let s3 = Arc::clone(&shared);
    let dp = shared.data_svc;
    thread::spawn(move || local_reader(s3, KIND_DATA, dp));

    // Timer thread: handshake retransmits, keepalives, session rotation — and, when
    // stoppable, the loop whose exit drops the last Shared and unwinds the relay.
    let mut applied_server = cfg.server;
    loop {
        thread::sleep(Duration::from_millis(250));
        if shared.stopped() {
            return Ok(());
        }
        // Relay-fallback switch: the owner pointed the tunnel elsewhere. A relay opens a
        // flow only for a handshake initiation, so moving the UDP peer alone strands the
        // session: always introduce the tunnel to its host again through the new path.
        if let Some(h) = &shared.retarget {
            let want = h.get();
            if want != applied_server {
                match shared.wg.connect(want) {
                    Ok(()) => {
                        eprintln!(
                            "[wgtunnel-client] upstream {applied_server} → {want} (retargeted)"
                        );
                        applied_server = want;
                        let mut dst = [0u8; 2048];
                        if let TunnResult::WriteToNetwork(pkt) =
                            shared.tunn.format_handshake_initiation(&mut dst, true)
                        {
                            let v = pkt.to_vec();
                            let _ = send_wg(&shared, &v);
                        }
                    }
                    Err(e) => eprintln!("[wgtunnel-client] retarget to {want}: {e}"),
                }
            }
        }
        let mut dst = [0u8; 2048];
        if let TunnResult::WriteToNetwork(pkt) = shared.tunn.update_timers(&mut dst) {
            let v = pkt.to_vec();
            let _ = send_wg(&shared, &v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retarget_handle_round_trips() {
        let a: SocketAddr = "61.177.133.118:47235".parse().unwrap();
        let b: SocketAddr = "101.132.74.90:20001".parse().unwrap();
        let h = RetargetHandle::new(a);
        assert_eq!(h.get(), a);
        h.set(b);
        assert_eq!(h.get(), b);
        // A clone sees the same value (the relay and the session hold copies).
        assert_eq!(h.clone().get(), b);
    }

    #[test]
    fn retarget_starts_a_fresh_handshake_on_new_upstream() {
        let direct = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        direct
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        relay
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let direct_addr = direct.local_addr().unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let retarget = RetargetHandle::new(direct_addr);
        let server_secret = X25519SecretKey::new();
        let cfg = ClientConfig {
            server: direct_addr,
            retarget: Some(retarget.clone()),
            private_key: X25519SecretKey::new(),
            server_public: server_secret.public_key(),
            listen_quic: (Ipv4Addr::LOCALHOST, 0).into(),
            listen_data: (Ipv4Addr::LOCALHOST, 0).into(),
            quic_target_port: 9777,
            data_target_port: 9778,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker = thread::spawn(move || run_client_stoppable(cfg, worker_stop).unwrap());

        let mut buf = [0u8; 2048];
        let (n, _) = direct.recv_from(&mut buf).unwrap();
        assert!(crate::relay::is_wg_handshake_initiation(&buf[..n]));

        retarget.set(relay_addr);
        let (n, _) = relay
            .recv_from(&mut buf)
            .expect("retarget must send a fresh WG handshake to the relay");
        assert!(crate::relay::is_wg_handshake_initiation(&buf[..n]));

        retarget.set(direct_addr);
        let returned = direct.recv_from(&mut buf);
        stop.store(true, Ordering::SeqCst);
        worker.join().unwrap();

        let (n, _) = returned.expect("switching back must re-handshake with the direct host");
        assert!(crate::relay::is_wg_handshake_initiation(&buf[..n]));
    }
}
