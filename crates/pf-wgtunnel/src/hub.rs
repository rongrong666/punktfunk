//! Hub mode (`relay --hub`): one public port for EVERY registered host. A
//! client's WG handshake initiation is broadcast to all registered hosts;
//! whichever answers owns the flow from then on — the WG protocol itself does
//! the routing (only the host whose key matches the initiation can answer).
//! Clients need no change: they dial the hub port instead of a per-host map.
//!
//! Registration: a host sends `YHR1` + its 32-byte WG public key (+ optional
//! token) from its GATE socket every 60 s. The endpoint learned is the
//! packet's SOURCE — NAT-aware: the host's outgoing mapping is the very
//! endpoint clients must reach, so nothing is self-reported. Registrations
//! expire after [`HUB_REGISTER_TTL`] without renewal.
//!
//! Promotion: the initiation's 4-byte sender index ([4..8]) is echoed as the
//! answering response's receiver index — the only client-identifying field a
//! dumb relay can read, so pendings key on it. First answering host wins; a
//! duplicate answer matches no pending (and no flow, unless it is from the
//! bound host) and is dropped. Index collisions (2³² random per initiation)
//! misroute at worst one response, which fails MAC at the wrong client and
//! simply re-initiates with a fresh index.
//!
//! Abuse guard, same shape as the per-port relay: only a well-formed WG
//! initiation opens anything; every initiation additionally passes a per-IP
//! rate limit (it fans out to every registered host); responses are accepted
//! only from registered endpoints, and unbound endpoint traffic is dropped.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::relay::{is_wg_handshake_initiation, FLOW_IDLE_TIMEOUT};
use crate::MAX_DATAGRAM;

/// Registration packet magic: `YHR1` + 32-byte host WG public key + optional
/// token.
pub const HUB_REGISTER_MAGIC: &[u8; 4] = b"YHR1";
pub const HUB_REGISTER_MIN_LEN: usize = 4 + 32;

/// A registration lives this long without renewal (hosts renew at 60 s).
pub const HUB_REGISTER_TTL: Duration = Duration::from_secs(180);
/// A pending initiation waits this long for a host to answer.
const HUB_PENDING_TTL_MS: u64 = 10_000;
const HUB_PENDING_CAP: usize = 256;
/// New initiations admitted per client IP per second (the hub is public and
/// every initiation fans out to every registered host).
const HUB_RATE_PER_IP_SEC: usize = 10;
const HUB_RATE_WINDOW_MS: u64 = 1_000;

/// Build a registration datagram (the host side): magic + pubkey + token.
pub fn build_registration(pubkey: &[u8; 32], token: Option<&[u8]>) -> Vec<u8> {
    let mut v = Vec::with_capacity(HUB_REGISTER_MIN_LEN + token.map_or(0, |t| t.len()));
    v.extend_from_slice(HUB_REGISTER_MAGIC);
    v.extend_from_slice(pubkey);
    if let Some(t) = token {
        v.extend_from_slice(t);
    }
    v
}

/// WG handshake response (type 2, 92 B): `type[0..4] sender[4..8] receiver[8..12] …`;
/// WG cookie reply (type 3, 64 B): `type[0..4] receiver[4..8] …`. The receiver
/// echoes the initiation's sender index — the promotion key (see [`PendingTable`]).
fn wg_receiver_index(pkt: &[u8]) -> Option<u32> {
    if pkt.len() < 4 || pkt[1..4] != [0, 0, 0] {
        return None;
    }
    let off = match pkt[0] {
        2 if pkt.len() >= 12 => 8,
        3 if pkt.len() >= 8 => 4,
        _ => return None,
    };
    Some(u32::from_le_bytes(pkt[off..off + 4].try_into().unwrap()))
}

/// The client's sender index in a well-formed initiation ([4..8]).
fn wg_sender_index(pkt: &[u8]) -> u32 {
    u32::from_le_bytes(pkt[4..8].try_into().unwrap())
}

/// Parse a hub registration packet: `YHR1` + 32-byte pubkey + token suffix.
/// `expected_token` `None` = the hub takes no token (any suffix accepted).
/// A wrong token is no packet at all, like every other non-registration
/// datagram.
pub fn parse_registration(pkt: &[u8], expected_token: Option<&[u8]>) -> Option<[u8; 32]> {
    if pkt.len() < HUB_REGISTER_MIN_LEN || &pkt[..4] != HUB_REGISTER_MAGIC {
        return None;
    }
    if let Some(t) = expected_token {
        if pkt.len() != HUB_REGISTER_MIN_LEN + t.len() || &pkt[HUB_REGISTER_MIN_LEN..] != t {
            return None;
        }
    }
    Some(pkt[4..36].try_into().unwrap())
}

/// Registered host endpoints, keyed by source address. Pure bookkeeping —
/// socket-free; the runtime wraps it, tests drive it directly.
pub struct RegisteredHosts {
    hosts: HashMap<SocketAddr, RegisteredHost>,
    max: usize,
}

impl Default for RegisteredHosts {
    fn default() -> Self {
        Self::new(DEFAULT_HUB_MAX_HOSTS)
    }
}

struct RegisteredHost {
    /// Kept for the roster view / future attestation (the hub route itself
    /// keys on the endpoint, not the key).
    #[allow(dead_code)]
    pubkey: [u8; 32],
    expires_ms: u64,
}

impl RegisteredHosts {
    pub fn new(max: usize) -> Self {
        RegisteredHosts {
            hosts: HashMap::new(),
            max: max.max(1),
        }
    }

    /// Insert or refresh an endpoint's registration. A NEW endpoint past the
    /// ceiling is refused (renewals of a known endpoint never count — the cap
    /// bounds the fan-out size, not churn).
    pub fn register(
        &mut self,
        addr: SocketAddr,
        pubkey: [u8; 32],
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if !self.hosts.contains_key(&addr) && self.hosts.len() >= self.max {
            return Err("registered-host ceiling reached");
        }
        self.hosts.insert(
            addr,
            RegisteredHost {
                pubkey,
                expires_ms: now_ms + HUB_REGISTER_TTL.as_millis() as u64,
            },
        );
        Ok(())
    }

    pub fn is_registered(&self, addr: &SocketAddr, now_ms: u64) -> bool {
        self.hosts.get(addr).is_some_and(|h| h.expires_ms > now_ms)
    }

    /// Every live endpoint (the broadcast fan-out list).
    pub fn endpoints(&self, now_ms: u64) -> Vec<SocketAddr> {
        self.hosts
            .iter()
            .filter(|(_, h)| h.expires_ms > now_ms)
            .map(|(a, _)| *a)
            .collect()
    }

    /// Drop expired registrations; returns them for logging.
    pub fn evict_expired(&mut self, now_ms: u64) -> Vec<SocketAddr> {
        let stale: Vec<SocketAddr> = self
            .hosts
            .iter()
            .filter(|(_, h)| h.expires_ms <= now_ms)
            .map(|(a, _)| *a)
            .collect();
        for a in &stale {
            self.hosts.remove(a);
        }
        stale
    }

    pub fn len(&self) -> usize {
        self.hosts.len()
    }
}

/// Initiations broadcast but not yet answered, keyed by the client's WG
/// sender index. First answering host wins; the entry is consumed, so a
/// second answer matches nothing.
#[derive(Default)]
pub struct PendingTable {
    pending: HashMap<u32, Pending>,
}

struct Pending {
    client: SocketAddr,
    at_ms: u64,
}

impl PendingTable {
    pub fn note(
        &mut self,
        sender_idx: u32,
        client: SocketAddr,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if self.pending.len() >= HUB_PENDING_CAP && !self.pending.contains_key(&sender_idx) {
            return Err("pending table full");
        }
        self.pending
            .insert(sender_idx, Pending { client, at_ms: now_ms });
        Ok(())
    }

    /// A response carrying this receiver index: promote — the client it goes
    /// to, with the entry consumed.
    pub fn promote(&mut self, receiver_idx: u32) -> Option<SocketAddr> {
        self.pending.remove(&receiver_idx).map(|p| p.client)
    }

    pub fn evict_expired(&mut self, now_ms: u64) -> usize {
        let before = self.pending.len();
        self.pending
            .retain(|_, p| now_ms.saturating_sub(p.at_ms) < HUB_PENDING_TTL_MS);
        before - self.pending.len()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }
}

/// New-initiation admission, per client IP: a sliding 1 s window, 10 entries.
#[derive(Default)]
pub struct HubRateLimiter {
    hits: HashMap<IpAddr, std::collections::VecDeque<u64>>,
}

impl HubRateLimiter {
    pub fn allow(&mut self, ip: IpAddr, now_ms: u64) -> bool {
        let q = self.hits.entry(ip).or_default();
        while q
            .front()
            .is_some_and(|t| now_ms.saturating_sub(*t) >= HUB_RATE_WINDOW_MS)
        {
            q.pop_front();
        }
        if q.len() >= HUB_RATE_PER_IP_SEC {
            return false;
        }
        q.push_back(now_ms);
        true
    }
}

/// Global broadcast rate for initiation fan-outs (`--hub-rate`, default
/// [`DEFAULT_HUB_RATE`]/s). The fan-out is the hub's one shared resource: every
/// initiation replicates to every registered host, so an unbounded acceptance
/// rate turns registrations into an amplifier. A plain token bucket — one per
/// second refill, capacity = the rate (a 1 s burst), established flows never
/// touch it.
pub const DEFAULT_HUB_RATE: u32 = 20;

pub struct BroadcastBucket {
    rate_per_sec: u32,
    tokens: f64,
    last_ms: u64,
}

impl BroadcastBucket {
    pub fn new(rate_per_sec: u32, now_ms: u64) -> BroadcastBucket {
        BroadcastBucket {
            rate_per_sec: rate_per_sec.max(1),
            tokens: rate_per_sec.max(1) as f64,
            last_ms: now_ms,
        }
    }

    /// One initiation may broadcast now? Refills by elapsed time, then spends
    /// one token. A drop is silent by design (no answer of any kind — the
    /// client re-initiates on the WG retransmit cadence anyway).
    pub fn allow(&mut self, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.last_ms);
        self.tokens = (self.tokens + elapsed as f64 * f64::from(self.rate_per_sec) / 1000.0)
            .min(f64::from(self.rate_per_sec));
        self.last_ms = now_ms;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Registered-host ceiling (`--hub-max-hosts`): past it new registrations are
/// refused — the hub has said "bring a second relay up" rather than degrade
/// the fan-out for everyone. Renewals of known endpoints never count.
pub const DEFAULT_HUB_MAX_HOSTS: usize = 256;

/// A bound hub flow: client ↔ the host endpoint that answered.
struct HubFlow {
    host: SocketAddr,
    up_bytes: u64,
    down_bytes: u64,
    last_active_ms: u64,
}

/// The hub's bound flows.
#[derive(Default)]
pub struct HubFlows {
    flows: HashMap<SocketAddr, HubFlow>,
}

impl HubFlows {
    pub fn bind(&mut self, client: SocketAddr, host: SocketAddr, now_ms: u64) {
        self.flows.insert(
            client,
            HubFlow {
                host,
                up_bytes: 0,
                down_bytes: 0,
                last_active_ms: now_ms,
            },
        );
    }

    pub fn client_for_host(&self, host: &SocketAddr) -> Option<SocketAddr> {
        self.flows
            .iter()
            .find(|(_, f)| &f.host == host)
            .map(|(c, _)| *c)
    }

    pub fn host_for_client(&self, client: &SocketAddr) -> Option<SocketAddr> {
        self.flows.get(client).map(|f| f.host)
    }

    pub fn note_client(&mut self, client: &SocketAddr, bytes: u64, now_ms: u64) {
        if let Some(f) = self.flows.get_mut(client) {
            f.up_bytes += bytes;
            f.last_active_ms = now_ms;
        }
    }

    pub fn note_host(&mut self, host: &SocketAddr, bytes: u64, now_ms: u64) {
        if let Some(f) = self.flows.values_mut().find(|f| &f.host == host) {
            f.down_bytes += bytes;
            f.last_active_ms = now_ms;
        }
    }

    pub fn evict_idle(&mut self, now_ms: u64, timeout_ms: u64) -> Vec<(SocketAddr, u64, u64)> {
        let stale: Vec<SocketAddr> = self
            .flows
            .iter()
            .filter(|(_, f)| now_ms.saturating_sub(f.last_active_ms) >= timeout_ms)
            .map(|(c, _)| *c)
            .collect();
        let mut out = Vec::with_capacity(stale.len());
        for c in stale {
            if let Some(f) = self.flows.remove(&c) {
                out.push((c, f.up_bytes, f.down_bytes));
            }
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

/// The hub listener's knobs.
pub struct HubOpts {
    /// Registration token (`--hub-token`); `None` = registration-open.
    pub token: Option<Vec<u8>>,
    /// Global initiation-broadcast rate per second (`--hub-rate`).
    pub rate: u32,
    /// Registered-host ceiling (`--hub-max-hosts`).
    pub max_hosts: usize,
}

/// Serve one hub port forever: registrations, broadcast initiations, promoted
/// flows.
pub fn serve_hub(sock: UdpSocket, opts: HubOpts) {
    let HubOpts {
        token,
        rate,
        max_hosts,
    } = opts;
    let listen_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    if token.is_none() {
        eprintln!("[wgtunnel-relay] hub :{listen_port} is registration-OPEN (no --hub-token)");
    }
    // A 1 s wake drives the periodic reaper.
    if let Err(e) = sock.set_read_timeout(Some(Duration::from_secs(1))) {
        eprintln!("[wgtunnel-relay] hub :{listen_port} set_read_timeout: {e}");
        return;
    }
    let base = Instant::now();
    let now_ms = move || base.elapsed().as_millis() as u64;
    let mut hosts = RegisteredHosts::new(max_hosts);
    let mut pending = PendingTable::default();
    let mut limiter = HubRateLimiter::default();
    let mut bucket = BroadcastBucket::new(rate, 0);
    let mut flows = HubFlows::default();
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                for a in hosts.evict_expired(now_ms()) {
                    eprintln!("[wgtunnel-relay] hub :{listen_port} host {a} registration expired");
                }
                let _ = pending.evict_expired(now_ms());
                for (c, up_b, down_b) in
                    flows.evict_idle(now_ms(), FLOW_IDLE_TIMEOUT.as_millis() as u64)
                {
                    eprintln!(
                        "[wgtunnel-relay] hub :{listen_port} flow {c} idle — up {up_b} B, down {down_b} B"
                    );
                }
                continue;
            }
            Err(e) => {
                eprintln!("[wgtunnel-relay] hub :{listen_port} recv: {e}");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let pkt = &buf[..n];
        // 1) A registration (from anywhere).
        if let Some(pubkey) = parse_registration(pkt, token.as_deref()) {
            let fresh = !hosts.is_registered(&src, now_ms());
            if hosts.register(src, pubkey, now_ms()).is_err() {
                eprintln!(
                    "[wgtunnel-relay] hub :{listen_port} REGISTER REFUSED {src}: host ceiling                      ({max_hosts}) reached — bring up a SECOND relay and split the fleet"
                );
                continue;
            }
            if fresh {
                eprintln!(
                    "[wgtunnel-relay] hub :{listen_port} host registered: {src} (pubkey {}…)",
                    base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        &pubkey[..4]
                    )
                );
            }
            continue;
        }
        // 2) From a registered endpoint: a promotion answer, or bound flow
        //    traffic. Anything else from an endpoint is dropped.
        if hosts.is_registered(&src, now_ms()) {
            if let Some(idx) = wg_receiver_index(pkt) {
                if let Some(client) = pending.promote(idx) {
                    flows.bind(client, src, now_ms());
                    eprintln!(
                        "[wgtunnel-relay] hub :{listen_port} flow bound: {client} ↔ {src}"
                    );
                    if let Err(e) = sock.send_to(pkt, client) {
                        eprintln!("[wgtunnel-relay] hub reply to {client}: {e}");
                        continue;
                    }
                    flows.note_client(&client, 0, now_ms());
                    continue;
                }
            }
            match flows.client_for_host(&src) {
                Some(client) => match sock.send_to(pkt, client) {
                    Ok(_) => flows.note_host(&src, n as u64, now_ms()),
                    Err(e) => eprintln!("[wgtunnel-relay] hub reply to {client}: {e}"),
                },
                None => continue, // unbound endpoint traffic: no route
            }
            continue;
        }
        // 3) From a client: bound flow, or a new initiation to broadcast.
        if let Some(host) = flows.host_for_client(&src) {
            match sock.send_to(pkt, host) {
                Ok(_) => flows.note_client(&src, n as u64, now_ms()),
                Err(e) => eprintln!("[wgtunnel-relay] hub send {host}: {e}"),
            }
            continue;
        }
        if !is_wg_handshake_initiation(pkt) {
            continue; // dead to non-WG traffic
        }
        if !limiter.allow(src.ip(), now_ms()) {
            continue; // per-IP flood guard
        }
        if !bucket.allow(now_ms()) {
            continue; // global fan-out rate guard (silent: the client re-initiates)
        }
        let fanout = hosts.endpoints(now_ms());
        if fanout.is_empty() {
            continue; // no registered host: nothing to route to
        }
        let idx = wg_sender_index(pkt);
        if pending.note(idx, src, now_ms()).is_err() {
            continue;
        }
        for h in &fanout {
            if let Err(e) = sock.send_to(pkt, h) {
                eprintln!("[wgtunnel-relay] hub broadcast to {h}: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn addr(a: u8, port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, a), port))
    }

    #[test]
    fn registration_parses_only_the_exact_shape() {
        let pk = [7u8; 32];
        let p = build_registration(&pk, None);
        assert_eq!(parse_registration(&p, None), Some(pk));
        // With a token configured: only the exact suffix passes.
        let t = b"secret";
        let pt = build_registration(&pk, Some(t));
        assert_eq!(parse_registration(&pt, Some(t)), Some(pk));
        assert_eq!(parse_registration(&pt, Some(b"wrong")), None);
        assert_eq!(parse_registration(&pt[..pt.len() - 1], Some(t)), None);
        // A tokenless hub takes any suffix; everything shorter/not magic is nothing.
        assert_eq!(parse_registration(&p, Some(t)), None);
        assert_eq!(parse_registration(&p[..HUB_REGISTER_MIN_LEN - 1], None), None);
        let mut bad = p.clone();
        bad[0] = b'X';
        assert_eq!(parse_registration(&bad, None), None);
    }

    #[test]
    fn registered_hosts_expire() {
        let mut h = RegisteredHosts::default();
        h.register(addr(1, 47235), [1u8; 32], 1_000).unwrap();
        h.register(addr(2, 48001), [2u8; 32], 1_000).unwrap();
        assert!(h.is_registered(&addr(1, 47235), 2_000));
        assert_eq!(h.endpoints(2_000).len(), 2);
        // A refresh extends only its own endpoint.
        h.register(addr(1, 47235), [1u8; 32], 150_000).unwrap();
        let expired = h.evict_expired(200_000);
        assert_eq!(expired, vec![addr(2, 48001)]);
        assert!(h.is_registered(&addr(1, 47235), 200_000));
        assert_eq!(h.len(), 1);
    }

    /// --hub-max-hosts: the ceiling refuses NEW endpoints, renewals always pass,
    /// and an eviction frees a slot.
    #[test]
    fn registered_hosts_ceiling() {
        let mut h = RegisteredHosts::new(2);
        h.register(addr(1, 47235), [1u8; 32], 0).unwrap();
        h.register(addr(2, 48001), [2u8; 32], 0).unwrap();
        assert_eq!(
            h.register(addr(3, 9999), [3u8; 32], 0),
            Err("registered-host ceiling reached")
        );
        // A renewal of a known endpoint never counts against the cap.
        h.register(addr(1, 47235), [1u8; 32], 5_000).unwrap();
        // An eviction frees the slot for a fresh endpoint (addr 1 was renewed
        // at 5 s, so only addr 2 is stale at TTL+2 s).
        assert_eq!(
            h.evict_expired(HUB_REGISTER_TTL.as_millis() as u64 + 2_000),
            vec![addr(2, 48001)]
        );
        h.register(addr(3, 9999), [3u8; 32], 6_000).unwrap();
    }

    /// --hub-rate: the burst drains the bucket, the over-limit packet is dropped,
    /// and the bucket refills at the configured rate.
    #[test]
    fn broadcast_bucket_burst_limit_refill() {
        let mut b = BroadcastBucket::new(20, 0);
        for i in 0..20 {
            assert!(b.allow(i), "burst attempt {i} passes");
        }
        assert!(!b.allow(20), "the 21st inside the burst is dropped");
        assert!(!b.allow(40));
        // ~60 ms later: one token back (50 ms is exactly 1.0 within float epsilon).
        assert!(b.allow(60));
        assert!(!b.allow(61));
        // A full second refills the whole bucket.
        for i in 0..20 {
            assert!(b.allow(1_050 + i));
        }
        assert!(!b.allow(1_075));
    }

    #[test]
    fn pending_promotes_first_only() {
        let mut p = PendingTable::default();
        p.note(0xABCD, addr(9, 5000), 1_000).unwrap();
        p.note(0x1234, addr(10, 5001), 1_000).unwrap();
        // First host's answer: promoted and CONSUMED — a second host answering
        // the same initiation finds nothing.
        assert_eq!(p.promote(0xABCD), Some(addr(9, 5000)));
        assert_eq!(p.promote(0xABCD), None);
        assert_eq!(p.promote(0xDEAD), None);
        assert_eq!(p.len(), 1);
        // Expiry sweeps the unanswered one.
        assert_eq!(p.evict_expired(1_000 + HUB_PENDING_TTL_MS + 1), 1);
        assert_eq!(p.len(), 0);
    }

    #[test]
    fn rate_limiter_windows_per_ip() {
        let mut l = HubRateLimiter::default();
        let ip = Ipv4Addr::new(198, 51, 100, 9).into();
        for i in 0..HUB_RATE_PER_IP_SEC {
            assert!(l.allow(ip, i as u64), "attempt {i}");
        }
        assert!(!l.allow(ip, 100), "the 11th inside the window is refused");
        // A different IP is independent; the window slides.
        let ip2 = Ipv4Addr::new(198, 51, 100, 10).into();
        assert!(l.allow(ip2, 100));
        assert!(l.allow(ip, HUB_RATE_WINDOW_MS + 1));
    }

    #[test]
    fn hub_flows_bind_route_and_expire() {
        let mut f = HubFlows::default();
        f.bind(addr(9, 5000), addr(1, 47235), 1_000);
        f.bind(addr(10, 5001), addr(2, 48001), 1_000);
        assert_eq!(f.host_for_client(&addr(9, 5000)), Some(addr(1, 47235)));
        assert_eq!(f.client_for_host(&addr(2, 48001)), Some(addr(10, 5001)));
        assert_eq!(f.client_for_host(&addr(1, 47235)), Some(addr(9, 5000)));
        f.note_client(&addr(9, 5000), 148, 2_000);
        f.note_host(&addr(1, 47235), 92, 2_000);
        let evicted = f.evict_idle(400_000, 300_000);
        assert_eq!(evicted.len(), 2);
        assert!(f.is_empty());
        // Counts came out for the log.
        assert!(evicted.iter().any(|(c, u, d)| *c == addr(9, 5000) && *u == 148 && *d == 92));
    }

    /// The promotion key: a response's receiver index ([8..12]) or a cookie
    /// reply's ([4..8]), only for the right message types with zero reserved bytes.
    #[test]
    fn receiver_index_only_from_real_responses() {
        let mut resp = vec![0u8; 92];
        resp[0] = 2;
        resp[4..8].copy_from_slice(&0x101u32.to_le_bytes()); // responder's own sender idx
        resp[8..12].copy_from_slice(&0xABCDu32.to_le_bytes()); // echoed receiver idx
        assert_eq!(wg_receiver_index(&resp), Some(0xABCD));
        // Cookie reply (64 B): receiver at [4..8].
        let mut cookie = vec![0u8; 64];
        cookie[0] = 3;
        cookie[4..8].copy_from_slice(&0xABCDu32.to_le_bytes());
        assert_eq!(wg_receiver_index(&cookie), Some(0xABCD));
        cookie[0] = 4; // transport data: never a promotion
        assert_eq!(wg_receiver_index(&cookie), None);
        cookie[0] = 1; // an initiation: not a response
        assert_eq!(wg_receiver_index(&cookie), None);
        resp[3] = 1; // reserved bytes set: not WG shape
        assert_eq!(wg_receiver_index(&resp), None);
        assert_eq!(wg_receiver_index(&resp[..8]), None);
    }
}
