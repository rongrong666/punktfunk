//! Host-side WireGuard gate.
//!
//! Holds the single public UDP socket. For each decrypted inner UDP packet it
//! picks the loopback service by inner destination port (QUIC / data) and
//! forwards through a per-flow loopback socket, so the punktfunk-host
//! services only ever see 127.0.0.1 peers. Replies take the reverse path and
//! are re-encrypted to the current peer endpoint.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;

use boringtun::crypto::{X25519PublicKey, X25519SecretKey};
use boringtun::noise::{Packet, Tunn, TunnResult, handshake::parse_handshake_anon};

use crate::ippkt::{self, InnerUdp};
use crate::{encapsulate_and_send, MAX_DATAGRAM};

/// Fixed inner tunnel address of the host side.
pub const HOST_IP: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 1);

const FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Cap on peers learned at runtime in `open` mode — a valid initiation proves the
/// initiator knows the host public key, but a leaked key shouldn't mean unbounded
/// state. Past the cap new keys are refused (and logged) until a restart.
const MAX_LEARNED_PEERS: usize = 4096;

/// Hub registration: the gate re-announces itself to a hub relay from its OWN
/// public socket every [`REGISTER_INTERVAL`], so the endpoint the hub learns
/// is exactly the NAT mapping a client must reach (see `hub.rs`).
pub struct RegisterConfig {
    /// The hubs' public addresses (`relay --hub` listens) — MULTI-relay: the gate
    /// registers with every entry, each on its own renewal thread, so one hub's
    /// outage never drops the host from the others. One entry = the common case.
    pub relays: Vec<SocketAddr>,
    /// This host's WG public key (what the hub's promotion keys on).
    pub public_key: [u8; 32],
    /// Optional token the hubs require (`relay --hub-token`). Shared by every
    /// entry (the ops convention; per-hub tokens are a separate ask).
    pub token: Option<Vec<u8>>,
}

/// A comma-separated registration target list (`"a:1, b:2"` — a plain `"a:1"` is the
/// one-element case, so every legacy single value parses unchanged). Each entry is an
/// `ip:port` SocketAddr or a `host:port` DNS name resolved once at startup (a hub whose
/// IP can drift needs a host restart to re-resolve). A bad entry fails the WHOLE parse
/// (the operator sees one clear error at startup, never a silently shorter registration
/// set).
pub fn parse_register_list(s: &str) -> Result<Vec<SocketAddr>, String> {
    s.split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|e| {
            e.to_socket_addrs()
                .map_err(|err| format!("register target {e:?}: {err}"))?
                .next()
                .ok_or_else(|| format!("register target {e:?}: DNS resolved to no address"))
        })
        .collect()
}

/// Registration renewal cadence (the hub's TTL is 180 s — three misses kill
/// the entry, a dead host disappears from the fan-out by itself).
pub const REGISTER_INTERVAL: Duration = Duration::from_secs(60);

pub struct ServerConfig {
    /// Public UDP socket to listen on (the only exposed port).
    pub listen: SocketAddr,
    /// Register with a hub relay (`relay --hub`) so clients can reach this
    /// host through it. `None` = standalone gate.
    pub register: Option<RegisterConfig>,
    /// Host static private key.
    pub private_key: X25519SecretKey,
    /// Allowed client public keys (the closed roster).
    pub peers: Vec<X25519PublicKey>,
    /// Open gate: learn ANY initiator that completes a valid handshake — i.e. proves it
    /// knows this host's public key, which is the only secret the initiation is bound to.
    /// No client roster needed; the platform distributes the host key instead (the client
    /// still authenticates the host with it — one-way verification by design).
    pub open: bool,
    /// Loopback address of the QUIC control plane.
    pub quic_target: SocketAddr,
    /// Loopback address of the video data plane.
    pub data_target: SocketAddr,
}

/// Open-gate peer learning: `datagram` came from an endpoint no known peer answered. If it
/// is a handshake initiation that AEAD-verifies against our keys, the initiator knows the
/// host public key — that IS the admission policy in open mode — so learn its static key,
/// build its tunnel, and hand back the new peer for the in-flight packet. `None` for
/// non-initiation packets, closed mode, a full table, or an already-known key.
fn maybe_learn_peer(
    open: bool,
    secret: &Arc<X25519SecretKey>,
    peers: &RwLock<Vec<Arc<Peer>>>,
    datagram: &[u8],
    src: SocketAddr,
) -> Option<Arc<Peer>> {
    if !open {
        return None;
    }
    let Packet::HandshakeInit(init) = Tunn::parse_incoming_packet(datagram).ok()? else {
        return None;
    };
    let static_public = secret.public_key();
    let half = parse_handshake_anon(secret, &static_public, &init).ok()?;
    let learned = X25519PublicKey::from(&half.peer_static_public[..]);
    let learned_b64 = b64(&learned);
    let mut peers = peers.write().unwrap();
    if let Some(p) = peers.iter().find(|p| p.pub_key_b64 == learned_b64) {
        // A known key re-handshaking from a new endpoint — the try-them-all pass must
        // have raced it. Reuse the entry, just re-point the endpoint.
        *p.endpoint.lock().unwrap() = Some(src);
        return Some(Arc::clone(p));
    }
    if peers.len() >= MAX_LEARNED_PEERS {
        eprintln!("[wgtunnel-server] open gate: peer table full ({MAX_LEARNED_PEERS}), refusing {learned_b64}");
        return None;
    }
    let tunn = Tunn::new(
        Arc::clone(secret),
        Arc::new(learned),
        None,
        Some(25),
        (peers.len() + 1) as u32,
        None,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    .ok()?;
    let peer = Arc::new(Peer {
        pub_key_b64: learned_b64.clone(),
        tunn,
        endpoint: Mutex::new(Some(src)),
        flows: Mutex::new(HashMap::new()),
    });
    eprintln!("[wgtunnel-server] open gate: learned peer {learned_b64} from {src}");
    peers.push(Arc::clone(&peer));
    Some(peer)
}

fn b64(key: &X25519PublicKey) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(key.as_bytes())
}

/// (client inner ip, client inner port, service port) — one flow per tuple.
type FlowKey = (Ipv4Addr, u16, u16);

struct Flow {
    sock: UdpSocket, // loopback socket, connect()ed to the real service
}

struct Peer {
    /// The peer's static public key, base64 — the identity a learned peer is deduped and
    /// logged by.
    pub_key_b64: String,
    tunn: Box<Tunn>,
    endpoint: Mutex<Option<SocketAddr>>,
    flows: Mutex<HashMap<FlowKey, Arc<Flow>>>,
}

fn flow_reader(
    peer: Arc<Peer>,
    public_sock: Arc<UdpSocket>,
    flow: Arc<Flow>,
    key: FlowKey,
) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        match flow.sock.recv(&mut buf) {
            Ok(n) => {
                let inner = ippkt::build_udp(HOST_IP, key.2, key.0, key.1, &buf[..n]);
                let endpoint = *peer.endpoint.lock().unwrap();
                if let Some(ep) = endpoint {
                    let _ = encapsulate_and_send(&peer.tunn, &inner, &|pkt| {
                        public_sock.send_to(pkt, ep).map(|_| ())
                    });
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                // Idle: drop the flow so a later packet re-creates it.
                peer.flows.lock().unwrap().remove(&key);
                return;
            }
            Err(_) => {
                peer.flows.lock().unwrap().remove(&key);
                return;
            }
        }
    }
}

fn handle_inner(
    peer: &Arc<Peer>,
    public_sock: &Arc<UdpSocket>,
    inner_bytes: &[u8],
    quic_target: SocketAddr,
    data_target: SocketAddr,
) {
    let Some(inner) = ippkt::parse_udp(inner_bytes) else {
        return;
    };
    let InnerUdp {
        src_ip,
        src_port,
        dst_port,
        payload,
        ..
    } = inner;
    let target = if dst_port == quic_target.port() {
        quic_target
    } else if dst_port == data_target.port() {
        data_target
    } else {
        return;
    };
    let key: FlowKey = (src_ip, src_port, dst_port);
    let flow = {
        let mut flows = peer.flows.lock().unwrap();
        match flows.get(&key) {
            Some(f) => Arc::clone(f),
            None => {
                let Ok(sock) = crate::udp_bind((Ipv4Addr::LOCALHOST, 0).into()) else {
                    return;
                };
                if sock.connect(target).is_err() {
                    return;
                }
                let _ = sock.set_read_timeout(Some(FLOW_IDLE_TIMEOUT));
                let flow = Arc::new(Flow { sock });
                flows.insert(key, Arc::clone(&flow));
                let peer2 = Arc::clone(peer);
                let pub2 = Arc::clone(public_sock);
                let flow2 = Arc::clone(&flow);
                thread::spawn(move || flow_reader(peer2, pub2, flow2, key));
                flow
            }
        }
    };
    let _ = flow.sock.send(&payload);
}

fn process_datagram(
    peer: &Arc<Peer>,
    public_sock: &Arc<UdpSocket>,
    src: SocketAddr,
    datagram: &[u8],
    quic_target: SocketAddr,
    data_target: SocketAddr,
) {
    let mut data: &[u8] = datagram;
    let mut src_ip: Option<IpAddr> = Some(src.ip());
    loop {
        let mut dst = vec![0u8; MAX_DATAGRAM];
        match peer.tunn.decapsulate(src_ip, data, &mut dst) {
            TunnResult::WriteToNetwork(pkt) => {
                let v = pkt.to_vec();
                let _ = public_sock.send_to(&v, src);
            }
            TunnResult::WriteToTunnelV4(pkt, _) => {
                let v = pkt.to_vec();
                handle_inner(peer, public_sock, &v, quic_target, data_target);
            }
            _ => break,
        }
        data = &[];
        src_ip = None;
    }
}

/// Run the gate forever. Blocks the calling thread.
pub fn run_server(mut cfg: ServerConfig) -> io::Result<()> {
    let sock = Arc::new(crate::udp_bind(cfg.listen)?);
    eprintln!(
        "[wgtunnel-server] public {} -> quic {} data {} ({} peer(s){})",
        cfg.listen,
        cfg.quic_target,
        cfg.data_target,
        cfg.peers.len(),
        if cfg.open { ", OPEN gate" } else { "" },
    );

    // Hub registration: announce from the GATE's own public socket, so the
    // endpoint the hub learns is this NAT mapping — the one clients must
    // reach (an address the host self-reported could differ behind NAT).
    let register = cfg.register.take();
    // relay addr → its registrar thread (PoP challenges ride the public socket).
    let challenge_txs: Arc<Mutex<HashMap<SocketAddr, std::sync::mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    if let Some(reg) = register {
        // One renewal thread PER hub: independent 60 s cadence and failure retry, so
        // one hub's outage never costs the others (the log line names its target).
        // The thread ALSO answers YHC1 challenges (PoP): the main recv loop feeds
        // them over this channel. The bare YHR1(+legacy token) goes out regardless —
        // a legacy relay registers it directly, a PoP relay answers with YHC1.
        // Raw 32 secret bytes per registrar (boringtun's X25519SecretKey is
        // zeroize-on-drop and NOT Clone); the DH itself runs through
        // x25519-dalek, hub.rs's crypto, so relay and host agree by RFC 7748.
        let secret_bytes: [u8; 32] = cfg.private_key.as_bytes().try_into().expect("x25519 keys are 32 bytes");
        for relay in reg.relays {
            let reg_sock = sock.clone();
            let pkt = crate::hub::build_registration(&reg.public_key, reg.token.as_deref());
            let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
            challenge_txs.lock().unwrap().insert(relay, tx);
            let pubkey = reg.public_key;
            thread::spawn(move || loop {
                match reg_sock.send_to(&pkt, relay) {
                    Ok(_) => {}
                    Err(e) => eprintln!("[wgtunnel-server] register to {relay}: {e}"),
                }
                // PoP: a hub with a roster answers YHR1 with a YHC1 challenge —
                // answer it with YHR2 (DH + HMAC proof of the private key). A legacy
                // hub sends nothing and the bare YHR1 already registered us.
                while let Ok(ch) = rx.recv_timeout(REGISTER_INTERVAL) {
                    let Some((ephemeral_pub, nonce)) = crate::hub::parse_challenge(&ch)
                    else {
                        continue;
                    };
                    let ephemeral = x25519_dalek::PublicKey::from(ephemeral_pub);
                    let dh = x25519_dalek::StaticSecret::from(secret_bytes)
                        .diffie_hellman(&ephemeral);
                    let mac = crate::hub::pop_mac(dh.as_bytes(), &pubkey, &nonce);
                    let resp = crate::hub::build_response(&pubkey, &mac);
                    match reg_sock.send_to(&resp, relay) {
                        Ok(_) => eprintln!("[wgtunnel-server] PoP answered {relay}"),
                        Err(e) => eprintln!("[wgtunnel-server] PoP answer to {relay}: {e}"),
                    }
                }
            });
            eprintln!(
                "[wgtunnel-server] registering with hub {relay} every {}s",
                REGISTER_INTERVAL.as_secs()
            );
        }
    }

    let secret = Arc::new(cfg.private_key);
    let mut peers = Vec::with_capacity(cfg.peers.len());
    for (i, p) in cfg.peers.iter().enumerate() {
        let tunn = Tunn::new(
            Arc::clone(&secret),
            Arc::new(X25519PublicKey::from(p.as_bytes())),
            None,       // no preshared key
            Some(25),   // persistent keepalive handled client-side too
            (i + 1) as u32,
            None,       // default rate limiter
        )
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        peers.push(Arc::new(Peer {
            pub_key_b64: b64(p),
            tunn,
            endpoint: Mutex::new(None),
            flows: Mutex::new(HashMap::new()),
        }));
    }
    let peers = Arc::new(RwLock::new(peers));

    // Timer thread: keepalives, handshake retransmits, session expiry.
    {
        let peers = Arc::clone(&peers);
        let sock = Arc::clone(&sock);
        thread::spawn(move || loop {
            thread::sleep(Duration::from_millis(250));
            for peer in peers.read().unwrap().iter() {
                let endpoint = *peer.endpoint.lock().unwrap();
                if let Some(ep) = endpoint {
                    let mut dst = [0u8; 2048];
                    if let TunnResult::WriteToNetwork(pkt) = peer.tunn.update_timers(&mut dst) {
                        let v = pkt.to_vec();
                        let _ = sock.send_to(&v, ep);
                    }
                }
            }
        });
    }

    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) => {
                // UDP WSAECONNRESET (10054) just means a previous send drew an
                // ICMP port-unreachable (typically a client that went away) —
                // it is not a socket fault. Log anything else.
                if e.kind() != io::ErrorKind::ConnectionReset {
                    eprintln!("[wgtunnel-server] recv: {e}");
                }
                continue;
            }
        };
        // PoP challenges from a hub relay go to its registrar thread, never to
        // the WG machinery (they are not tunnel traffic).
        if buf[..n].starts_with(crate::hub::HUB_CHALLENGE_MAGIC) {
            if let Some(tx) = challenge_txs.lock().unwrap().get(&src) {
                let _ = tx.send(buf[..n].to_vec());
            }
            continue;
        }
        let datagram = buf[..n].to_vec();

        let known = peers
            .read()
            .unwrap()
            .iter()
            .find(|p| *p.endpoint.lock().unwrap() == Some(src))
            .map(Arc::clone);

        match known {
            Some(peer) => process_datagram(
                &peer,
                &sock,
                src,
                &datagram,
                cfg.quic_target,
                cfg.data_target,
            ),
            None => {
                // Unknown endpoint: a new handshake. Only the peer whose static
                // key matches can decrypt it; try them all.
                let mut answered = false;
                for p in peers.read().unwrap().iter() {
                    let mut dst = [0u8; 2048];
                    if let TunnResult::WriteToNetwork(resp) =
                        p.tunn.decapsulate(Some(src.ip()), &datagram, &mut dst)
                    {
                        let resp = resp.to_vec();
                        *p.endpoint.lock().unwrap() = Some(src);
                        let _ = sock.send_to(&resp, src);
                        eprintln!("[wgtunnel-server] peer handshake from {src}");
                        answered = true;
                        break;
                    }
                }
                // Open gate: nobody on the roster answered — if this is a valid
                // initiation (the initiator proves knowledge of the host public key),
                // learn the key on the spot and answer through its fresh tunnel.
                if !answered {
                    if let Some(peer) =
                        maybe_learn_peer(cfg.open, &secret, &peers, &datagram, src)
                    {
                        process_datagram(
                            &peer,
                            &sock,
                            src,
                            &datagram,
                            cfg.quic_target,
                            cfg.data_target,
                        );
                    }
                }
            }
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;

    /// The open gate learns an initiator that was never on a roster — its handshake
    /// proving knowledge of the host public key is the whole admission check — and
    /// then relays its traffic to the loopback service in both directions.
    #[test]
    fn open_gate_learns_unknown_peer_and_relays() {
        // A loopback echo service standing in for the QUIC control plane.
        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let echo_addr = echo.local_addr().unwrap();
        thread::spawn(move || {
            let mut b = [0u8; 2048];
            loop {
                let (n, src) = echo.recv_from(&mut b).unwrap();
                echo.send_to(&b[..n], src).unwrap();
            }
        });

        let (host_priv, host_pub) = keys::generate_keypair();
        let host_secret = keys::parse_private_key(&host_priv).unwrap();
        let host_public = keys::parse_public_key(&host_pub).unwrap();
        let gate_addr = {
            // Free-port probe; the gate rebinds it a moment later.
            let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            s.local_addr().unwrap()
        };
        thread::spawn(move || {
            let _ = run_server(ServerConfig {
                listen: gate_addr,
                register: None,
                private_key: host_secret,
                peers: Vec::new(), // NO roster — open gate
                open: true,
                quic_target: echo_addr,
                data_target: echo_addr,
            });
        });

        // A client the gate has never seen, knowing only the host's public key.
        let (client_priv, _) = keys::generate_keypair();
        let client_secret = keys::parse_private_key(&client_priv).unwrap();
        let mut client = Tunn::new(
            Arc::new(client_secret),
            Arc::new(host_public),
            None,
            Some(25),
            1,
            None,
        )
        .unwrap();
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        let payload = b"open-gate-e2e";
        let inner = ippkt::build_udp(
            Ipv4Addr::new(10, 8, 0, 2),
            43210,
            HOST_IP,
            echo_addr.port(),
            payload,
        );
        let mut dst = vec![0u8; MAX_DATAGRAM];
        // First encapsulate arms the handshake; the init is what the gate learns from.
        let init = match client.encapsulate(&inner, &mut dst) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected handshake init, got {other:?}"),
        };
        sock.send_to(&init, gate_addr).unwrap();

        let mut buf = vec![0u8; MAX_DATAGRAM];
        let (n, _) = sock.recv_from(&mut buf).expect("handshake response");
        let mut plain = vec![0u8; MAX_DATAGRAM];
        let _ = client.decapsulate(None, &buf[..n], &mut plain);

        // Handshake done — the data packet now flows to the echo service and back.
        let pkt = match client.encapsulate(&inner, &mut dst) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected data packet, got {other:?}"),
        };
        sock.send_to(&pkt, gate_addr).unwrap();
        let (n, _) = sock.recv_from(&mut buf).expect("echo reply");
        match client.decapsulate(None, &buf[..n], &mut plain) {
            TunnResult::WriteToTunnelV4(p, _) => {
                let parsed = ippkt::parse_udp(&p).expect("inner udp");
                assert_eq!(parsed.payload, payload);
            }
            other => panic!("expected tunnel data, got {other:?}"),
        }

        // Roaming keeps the same inner flow: a fresh handshake from another outer
        // endpoint moves the gate's reply address without rebuilding the inner session.
        let roamed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        roamed
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let init = match client.format_handshake_initiation(&mut dst, true) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected roaming handshake, got {other:?}"),
        };
        roamed.send_to(&init, gate_addr).unwrap();
        let (n, _) = roamed.recv_from(&mut buf).expect("roaming handshake response");
        let _ = client.decapsulate(None, &buf[..n], &mut plain);
        let pkt = match client.encapsulate(&inner, &mut dst) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected roamed data packet, got {other:?}"),
        };
        roamed.send_to(&pkt, gate_addr).unwrap();
        let (n, _) = roamed.recv_from(&mut buf).expect("roamed echo reply");
        match client.decapsulate(None, &buf[..n], &mut plain) {
            TunnResult::WriteToTunnelV4(p, _) => {
                let parsed = ippkt::parse_udp(&p).expect("inner udp");
                assert_eq!(parsed.payload, payload);
            }
            other => panic!("expected roamed tunnel data, got {other:?}"),
        }
    }

    /// Closed mode (open=false) stays shut: the same initiation gets no answer.
    #[test]
    fn closed_gate_ignores_unknown_peer() {
        let (host_priv, host_pub) = keys::generate_keypair();
        let host_secret = keys::parse_private_key(&host_priv).unwrap();
        let host_public = keys::parse_public_key(&host_pub).unwrap();
        let gate_addr = {
            let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            s.local_addr().unwrap()
        };
        thread::spawn(move || {
            let _ = run_server(ServerConfig {
                listen: gate_addr,
                register: None,
                private_key: host_secret,
                peers: Vec::new(),
                open: false,
                quic_target: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
                data_target: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            });
        });

        let (client_priv, _) = keys::generate_keypair();
        let client_secret = keys::parse_private_key(&client_priv).unwrap();
        let mut client = Tunn::new(
            Arc::new(client_secret),
            Arc::new(host_public),
            None,
            Some(25),
            1,
            None,
        )
        .unwrap();
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(800))).unwrap();

        let inner = ippkt::build_udp(Ipv4Addr::new(10, 8, 0, 2), 43210, HOST_IP, 9777, b"x");
        let mut dst = vec![0u8; MAX_DATAGRAM];
        let init = match client.encapsulate(&inner, &mut dst) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected handshake init, got {other:?}"),
        };
        sock.send_to(&init, gate_addr).unwrap();
        let mut buf = vec![0u8; MAX_DATAGRAM];
        assert!(
            sock.recv_from(&mut buf).is_err(),
            "a closed gate must not answer an unknown peer"
        );
    }

    /// parse_register_list: a legacy single address is the one-element list; commas split,
    /// spaces trim, empty entries skip; a bad entry fails the WHOLE list (the operator sees
    /// one clear startup error instead of a silently shorter registration set).
    #[test]
    fn register_list_parses_single_and_comma_forms() {
        let one = parse_register_list("101.132.74.90:21999").unwrap();
        assert_eq!(one, vec!["101.132.74.90:21999".parse().unwrap()]);
        let two = parse_register_list(" 101.132.74.90:21999 , 101.132.74.91:21999 ").unwrap();
        assert_eq!(two.len(), 2);
        assert_eq!(two[1].to_string(), "101.132.74.91:21999");
        assert_eq!(parse_register_list("").unwrap().len(), 0);
        assert_eq!(parse_register_list(" , ,").unwrap().len(), 0);
        assert!(parse_register_list("101.132.74.90:21999, not an addr").is_err());
    }

    /// parse_register_list: a `host:port` entry is resolved via DNS at startup
    /// (`localhost` needs no network); a name that cannot resolve fails the whole
    /// list with a clear error, exactly like a malformed IP does.
    #[test]
    fn register_list_resolves_dns_names() {
        let local = parse_register_list("localhost:21999").unwrap();
        assert_eq!(local.len(), 1);
        assert_eq!(local[0].port(), 21999);
        assert!(local[0].ip().is_loopback());
        let mixed = parse_register_list("localhost:21999, 101.132.74.90:21998").unwrap();
        assert_eq!(mixed.len(), 2);
        assert!(parse_register_list("no-such-host.invalid:21999").is_err());
        assert!(parse_register_list("localhost:not-a-port").is_err());
    }
}
