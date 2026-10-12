//! Dumb UDP relay for WireGuard traffic (the cross-ISP loss fix at the
//! architecture level): a relay host on a GOOD route forwards punktfunk WG
//! traffic between clients and the real host gate. The WG handshake is
//! end-to-end encrypted and authenticated (the client holds the host's public
//! key), so the relay decrypts nothing and holds no keys — it is a pipe.
//!
//! Abuse guard (this is a public Internet service): a new flow — keyed by
//! (client address, listen port) — is created ONLY by a packet with the exact
//! WireGuard handshake-initiation shape ([`is_wg_handshake_initiation`]). Once
//! created it forwards freely both ways; idle flows are evicted after
//! [`FLOW_IDLE_TIMEOUT`]. To anything that is not WG the relay is dead
//! traffic-wise: nothing but a well-formed initiation ever elicits a forward,
//! so it cannot be driven as a generic UDP reflector/amplifier.
//!
//! NAT-style mapping: each flow gets its own ephemeral upstream-facing socket,
//! so the host gate sees one unique source port per client and its replies are
//! unambiguous even when several clients share one listen mapping.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::MAX_DATAGRAM;

/// WireGuard handshake initiation: the ONLY packet shape that may open a flow.
/// Layout is fixed by the WG spec: message type u32 LE = 1 at [0..4], then
/// sender(4) + ephemeral(32) + static(48) + timestamp(28) + mac1(16) +
/// mac2(16) = 148 bytes total.
pub const WG_HANDSHAKE_INIT_LEN: usize = 148;
const WG_MSG_HANDSHAKE_INITIATION: u8 = 1;

/// Idle flows are evicted after this. WG sessions rekey about every 2 minutes
/// under traffic, and a stalled session simply re-handshakes on the client's
/// next send — eviction costs one fresh flow, not an outage.
pub const FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// How often an idle upstream reader wakes to re-check eviction. Also bounds
/// how long an evicted flow's socket lingers.
const REAPER_WAKE: Duration = Duration::from_secs(5);

/// Per-listen-port flow cap. The shape gate is cheap to pass (UDP admits no
/// proof of address ownership), so an attacker spraying initiations from
/// rand addresses must not grow the table without bound. Past the cap new
/// flows are refused until the reaper frees some; the WG handshake's CPU cost
/// stays with the HOST gate, not here.
const MAX_FLOWS_PER_LISTEN: usize = 4096;

/// Is `pkt` a well-formed WireGuard handshake initiation? The flow-creation
/// gate. Deliberately a SHAPE check, not a crypto check: the relay holds no
/// keys, and a forged initiation merely opens a flow whose traffic the host
/// gate itself refuses (it AEAD-verifies everything it answers).
pub fn is_wg_handshake_initiation(pkt: &[u8]) -> bool {
    pkt.len() == WG_HANDSHAKE_INIT_LEN
        && pkt[0] == WG_MSG_HANDSHAKE_INITIATION
        && pkt[1..4] == [0, 0, 0]
}

/// One mapping's client population, socket-free: the creation/eviction
/// decisions live and are tested here; the runtime layer wraps it with
/// sockets and threads.
#[derive(Default)]
pub struct FlowTable {
    /// (client, listen port) → bookkeeping.
    flows: HashMap<(SocketAddr, u16), FlowMeta>,
}

pub struct FlowMeta {
    pub up_bytes: u64,
    pub down_bytes: u64,
    /// Last activity on the caller's monotonic millisecond clock.
    pub last_active_ms: u64,
}

impl FlowTable {
    /// Record `bytes` upstream-bound from `client`; true when the flow exists
    /// (the packet may be forwarded), false when it must be created first.
    pub fn note_client(
        &mut self,
        client: SocketAddr,
        listen_port: u16,
        bytes: u64,
        now_ms: u64,
    ) -> bool {
        match self.flows.get_mut(&(client, listen_port)) {
            Some(f) => {
                f.up_bytes += bytes;
                f.last_active_ms = now_ms;
                true
            }
            None => false,
        }
    }

    /// Open a flow (the caller already shape-gated the packet). Refused past
    /// [`MAX_FLOWS_PER_LISTEN`] on this listen port.
    pub fn create(
        &mut self,
        client: SocketAddr,
        listen_port: u16,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let port_flows = self
            .flows
            .keys()
            .filter(|(_, p)| *p == listen_port)
            .count();
        if port_flows >= MAX_FLOWS_PER_LISTEN {
            return Err("flow table full");
        }
        self.flows.insert(
            (client, listen_port),
            FlowMeta {
                up_bytes: 0,
                down_bytes: 0,
                last_active_ms: now_ms,
            },
        );
        Ok(())
    }

    /// Record `bytes` downstream-bound toward `client`; false when the flow
    /// is gone (evicted between the listen loop's check and this note).
    pub fn note_upstream(
        &mut self,
        client: SocketAddr,
        listen_port: u16,
        bytes: u64,
        now_ms: u64,
    ) -> bool {
        match self.flows.get_mut(&(client, listen_port)) {
            Some(f) => {
                f.down_bytes += bytes;
                f.last_active_ms = now_ms;
                true
            }
            None => false,
        }
    }

    /// Drop one flow (its reader exited). No-op when already gone.
    pub fn remove(&mut self, client: SocketAddr, listen_port: u16) {
        self.flows.remove(&(client, listen_port));
    }

    /// Evict every flow idle at least `timeout_ms`; returns
    /// (client, listen_port, up_bytes, down_bytes) for logging.
    pub fn evict_idle(
        &mut self,
        now_ms: u64,
        timeout_ms: u64,
    ) -> Vec<(SocketAddr, u16, u64, u64)> {
        let stale: Vec<(SocketAddr, u16)> = self
            .flows
            .iter()
            .filter(|(_, f)| now_ms.saturating_sub(f.last_active_ms) >= timeout_ms)
            .map(|(k, _)| *k)
            .collect();
        let mut out = Vec::with_capacity(stale.len());
        for k in stale {
            if let Some(f) = self.flows.remove(&k) {
                out.push((k.0, k.1, f.up_bytes, f.down_bytes));
            }
        }
        out
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

/// One `--map` / `--listen`+`--to` pair.
pub struct RelayMapping {
    pub listen: SocketAddr,
    pub upstream: SocketAddr,
}

/// One live flow: the upstream-facing socket (shared by the listen loop's
/// sends and this flow's reader) plus counters. `last_active_ms` is against
/// `base` (process monotonic zero), so idle math is a plain integer compare.
struct Flow {
    client: SocketAddr,
    upstream: SocketAddr,
    /// The ephemeral upstream-facing socket: sends AND receives on it.
    up: UdpSocket,
    /// Sends client-bound replies (a clone of the mapping's listen socket).
    down: UdpSocket,
    up_bytes: AtomicU64,
    down_bytes: AtomicU64,
    last_active_ms: AtomicU64,
    /// Clear once the reader exits, so the listen loop drops a dead entry
    /// instead of forwarding into the void.
    alive: AtomicBool,
}

impl Flow {
    fn touch(&self, base: Instant) {
        self.last_active_ms
            .store(base.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn idle_for(&self, base: Instant) -> Duration {
        let last = self.last_active_ms.load(Ordering::Relaxed);
        let now = base.elapsed().as_millis() as u64;
        Duration::from_millis(now.saturating_sub(last))
    }
}

/// Run every mapping on its own thread and block forever. Sockets are bound
/// HERE, before any thread starts, so a bad mapping fails the whole relay up
/// front instead of serving a partial config.
pub fn run(mappings: Vec<RelayMapping>) -> io::Result<()> {
    if mappings.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "no --map/--to given"));
    }
    let mut joins = Vec::with_capacity(mappings.len());
    for m in mappings {
        // 8 MiB socket buffers, like the tunnel endpoints: the relay carries
        // the same full-rate video bursts.
        let sock = crate::udp_bind(m.listen)?;
        eprintln!("[wgtunnel-relay] listening on {} → {}", m.listen, m.upstream);
        joins.push(thread::spawn(move || serve(sock, m.upstream)));
    }
    for j in joins {
        let _ = j.join();
    }
    Ok(())
}

/// Serve one bound listen socket forever: shape-gate new flows, forward live
/// ones both ways, let idle ones reap themselves.
fn serve(sock: UdpSocket, upstream: SocketAddr) {
    let base = Instant::now();
    let listen_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let table = Arc::new(Mutex::new(FlowTable::default()));
    // (client, listen port) → the live flow, shared with the flow readers so a
    // reaped flow disappears from the listen loop's view too.
    let flows: Arc<Mutex<HashMap<(SocketAddr, u16), Arc<Flow>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[wgtunnel-relay] :{listen_port} recv: {e}");
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if src == upstream {
            // Replies arrive on the per-flow upstream sockets, never here; one
            // landing here anyway has no client to go to.
            continue;
        }
        let key = (src, listen_port);
        let flow = flows.lock().unwrap().get(&key).cloned();
        let flow = match flow {
            Some(f) if f.alive.load(Ordering::Relaxed) => f,
            _ => {
                // New flows open on a well-formed WG handshake initiation ONLY.
                if !is_wg_handshake_initiation(&buf[..n]) {
                    continue; // dead to non-WG traffic — no forward, no reply
                }
                {
                    let mut t = table.lock().unwrap();
                    if t.create(src, listen_port, base.elapsed().as_millis() as u64).is_err()
                    {
                        eprintln!(
                            "[wgtunnel-relay] :{listen_port} flow table full \
                             ({MAX_FLOWS_PER_LISTEN}), refusing {src}"
                        );
                        continue;
                    }
                }
                let up = match crate::udp_bind(match upstream {
                    SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
                    SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
                }) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("[wgtunnel-relay] :{listen_port} upstream bind: {e}");
                        table.lock().unwrap().remove(src, listen_port);
                        continue;
                    }
                };
                if let Err(e) = up.set_read_timeout(Some(REAPER_WAKE)) {
                    eprintln!("[wgtunnel-relay] :{listen_port} set_read_timeout: {e}");
                    table.lock().unwrap().remove(src, listen_port);
                    continue;
                }
                let f = match sock.try_clone() {
                    Ok(down) => Arc::new(Flow {
                        client: src,
                        upstream,
                        up,
                        down,
                        up_bytes: AtomicU64::new(0),
                        down_bytes: AtomicU64::new(0),
                        last_active_ms: AtomicU64::new(base.elapsed().as_millis() as u64),
                        alive: AtomicBool::new(true),
                    }),
                    Err(e) => {
                        eprintln!("[wgtunnel-relay] :{listen_port} socket clone: {e}");
                        table.lock().unwrap().remove(src, listen_port);
                        continue;
                    }
                };
                flows.lock().unwrap().insert(key, f.clone());
                eprintln!("[wgtunnel-relay] :{listen_port} new flow {src} → {upstream}");
                // Upstream→client half: self-reaping on idle, so a stalled
                // client never leaves state behind.
                let (reader, rf, rflows, rtable) =
                    (f.up.try_clone().expect("fresh socket clones"), f.clone(), flows.clone(), table.clone());
                thread::spawn(move || flow_reader(reader, rf, base, rflows, rtable, key));
                f
            }
        };
        // Client → upstream.
        match flow.up.send_to(&buf[..n], flow.upstream) {
            Ok(_) => {
                flow.up_bytes.fetch_add(n as u64, Ordering::Relaxed);
                flow.touch(base);
                table.lock().unwrap().note_client(
                    src,
                    listen_port,
                    n as u64,
                    base.elapsed().as_millis() as u64,
                );
            }
            Err(e) => eprintln!("[wgtunnel-relay] :{listen_port} send upstream: {e}"),
        }
    }
}

/// One flow's upstream→client half. Self-terminates after
/// [`FLOW_IDLE_TIMEOUT`] without traffic (or on a dead socket), then drops the
/// table entry so the listen loop re-gates the next packet as a new flow.
fn flow_reader(
    up: UdpSocket,
    flow: Arc<Flow>,
    base: Instant,
    flows: Arc<Mutex<HashMap<(SocketAddr, u16), Arc<Flow>>>>,
    table: Arc<Mutex<FlowTable>>,
    key: (SocketAddr, u16),
) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        if flow.idle_for(base) >= FLOW_IDLE_TIMEOUT {
            break;
        }
        match up.recv_from(&mut buf) {
            Ok((n, from)) => {
                // An ephemeral port is guessable from the outside; only the
                // gate we dialed may feed this socket.
                if from != flow.upstream {
                    continue;
                }
                match flow.down.send_to(&buf[..n], flow.client) {
                    Ok(_) => {
                        flow.down_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        flow.touch(base);
                        table.lock().unwrap().note_upstream(
                            flow.client,
                            key.1,
                            n as u64,
                            base.elapsed().as_millis() as u64,
                        );
                    }
                    Err(e) => eprintln!("[wgtunnel-relay] reply to {}: {e}", flow.client),
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue; // reaper wake
            }
            Err(e) => {
                eprintln!("[wgtunnel-relay] {} upstream recv: {e}", flow.client);
                break;
            }
        }
    }
    flow.alive.store(false, Ordering::Relaxed);
    flows.lock().unwrap().remove(&key);
    table.lock().unwrap().remove(flow.client, key.1);
    eprintln!(
        "[wgtunnel-relay] :{} flow {} closed (idle/dead) — up {} B, down {} B",
        key.1,
        flow.client,
        flow.up_bytes.load(Ordering::Relaxed),
        flow.down_bytes.load(Ordering::Relaxed),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn init_packet() -> Vec<u8> {
        let mut p = vec![0u8; WG_HANDSHAKE_INIT_LEN];
        p[0] = WG_MSG_HANDSHAKE_INITIATION;
        p
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), port))
    }

    #[test]
    fn only_the_exact_initiation_shape_opens_a_flow() {
        assert!(is_wg_handshake_initiation(&init_packet()));
        // Wrong length — 147/149 are not the WG initiation, whatever the type byte.
        assert!(!is_wg_handshake_initiation(&init_packet()[..147]));
        let mut long = init_packet();
        long.push(0);
        assert!(!is_wg_handshake_initiation(&long));
        // Wrong message type (2 = response, 3 = cookie reply, 4 = transport).
        for t in [0u8, 2, 3, 4] {
            let mut p = init_packet();
            p[0] = t;
            assert!(!is_wg_handshake_initiation(&p), "type {t}");
        }
        // The type is a u32 LE: set reserved bytes must not pass either.
        let mut p = init_packet();
        p[3] = 1;
        assert!(!is_wg_handshake_initiation(&p));
        assert!(!is_wg_handshake_initiation(&[]));
    }

    #[test]
    fn flow_table_create_note_evict() {
        let mut t = FlowTable::default();
        // Unknown flow: not forwardable.
        assert!(!t.note_client(addr(5000), 20001, 100, 0));
        t.create(addr(5000), 20001, 1_000).unwrap();
        assert!(t.note_client(addr(5000), 20001, 148, 1_500));
        assert!(t.note_upstream(addr(5000), 20001, 200, 2_000));
        assert_eq!(t.len(), 1);
        // A second client on the same port is its own flow; the same client on
        // ANOTHER mapping is too.
        t.create(addr(5001), 20001, 1_000).unwrap();
        t.create(addr(5000), 20002, 1_000).unwrap();
        assert_eq!(t.len(), 3);
        // Idle eviction touches only the stale one.
        let evicted = t.evict_idle(302_000, 300_000);
        assert_eq!(evicted.len(), 3);
        assert!(t.is_empty());
        // …but a recently-active flow survives the sweep.
        t.create(addr(5002), 20001, 301_000).unwrap();
        assert!(t.evict_idle(302_000, 300_000).is_empty());
        assert_eq!(t.len(), 1);
        // remove() is idempotent.
        t.remove(addr(5002), 20001);
        t.remove(addr(5002), 20001);
        assert!(t.is_empty());
    }

    #[test]
    fn flow_table_refuses_past_the_cap() {
        let mut t = FlowTable::default();
        for i in 0..MAX_FLOWS_PER_LISTEN {
            t.create(addr(5000 + i as u16), 20001, 0).unwrap();
        }
        assert!(t.create(addr(9), 20001, 0).is_err());
        // …and the cap is per listen port.
        t.create(addr(9), 20002, 0).unwrap();
    }

    /// End to end on loopback: junk is dropped, a well-formed initiation opens
    /// the flow, client→upstream and upstream→client both move bytes.
    #[test]
    fn relay_moves_only_wg_shaped_traffic() {
        // Fake host gate.
        let gate = UdpSocket::bind("127.0.0.1:0").unwrap();
        let gate_addr = gate.local_addr().unwrap();
        gate.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Relay on an ephemeral port.
        let relay_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        thread::spawn(move || serve(relay_sock, gate_addr));
        // "Client".
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        // Junk first: nothing reaches the gate.
        client.send_to(b"hello not wg", relay_addr).unwrap();
        let mut b = [0u8; 256];
        assert!(gate.recv_from(&mut b).is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock
            || e.kind() == io::ErrorKind::TimedOut));

        // A well-formed initiation opens the flow and is forwarded.
        let init = init_packet();
        client.send_to(&init, relay_addr).unwrap();
        let (n, from) = gate.recv_from(&mut b).unwrap();
        assert_eq!(&b[..n], init.as_slice());
        assert_ne!(from, client.local_addr().unwrap(), "the gate sees the relay's per-flow port");

        // The reply rides back to the client.
        let mut resp = vec![0u8; 92]; // WG handshake response shape
        resp[0] = 2;
        gate.send_to(&resp, from).unwrap();
        let (n, _) = client.recv_from(&mut b).unwrap();
        assert_eq!(&b[..n], resp.as_slice());

        // Free-form transport data now flows in both directions (flow is open).
        let mut data = vec![0u8; 128];
        data[0] = 4;
        client.send_to(&data, relay_addr).unwrap();
        let (n, from) = gate.recv_from(&mut b).unwrap();
        assert_eq!(&b[..n], data.as_slice());
        resp[0] = 4;
        resp.resize(64, 1);
        gate.send_to(&resp, from).unwrap();
        let (n, _) = client.recv_from(&mut b).unwrap();
        assert_eq!(&b[..n], resp.as_slice());
    }
}
