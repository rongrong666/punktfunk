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

use std::collections::{BTreeMap, HashMap};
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayMapping {
    pub listen: SocketAddr,
    pub upstream: SocketAddr,
}

/// The map table as a port→upstream map (the wire shape the platform serves,
/// parsed). `BTreeMap` for a stable diff/log order.
pub type MapsTable = std::collections::BTreeMap<u16, SocketAddr>;

/// Parse the platform's map-table body: `{"maps":[{"port":20001,"to":"1.2.3.4:47235"},...]}`.
/// Fail-closed AS A WHOLE: a bad document, a bad entry, a zero port or an
/// unresolvable target is `Err` — the poller keeps the standing table (a half
/// parse must never drop half the mappings). `to` may be a hostname; it is
/// resolved here so the hot path never blocks on DNS mid-packet.
pub fn parse_maps(body: &[u8]) -> Result<MapsTable, String> {
    #[derive(serde::Deserialize)]
    struct Doc {
        maps: Vec<Entry>,
    }
    #[derive(serde::Deserialize)]
    struct Entry {
        port: u16,
        to: String,
    }
    let doc: Doc = serde_json::from_slice(body).map_err(|e| format!("map table JSON: {e}"))?;
    let mut out = MapsTable::new();
    for e in doc.maps {
        if e.port == 0 {
            return Err("map entry with port 0".into());
        }
        // SocketAddr first (no DNS on the hot path); a hostname resolves ONCE at
        // poll time.
        let to: SocketAddr = match e.to.trim().parse() {
            Ok(a) => a,
            Err(_) => {
                use std::net::ToSocketAddrs;
                e.to
                    .to_socket_addrs()
                    .map_err(|e2| format!("map target {:?}: {e2}", e.to))?
                    .next()
                    .ok_or_else(|| format!("map target {:?}: resolves to nothing", e.to))?
            }
        };
        if to.port() == 0 {
            return Err(format!("map target {:?}: port 0", e.to));
        }
        out.insert(e.port, to);
    }
    Ok(out)
}

/// The diff between the standing dynamic table and a freshly polled one.
/// `static_ports` always win: an API entry on a static port is ignored (the
/// seed is the fallback by design), and a static port never appears in
/// `remove`. An unchanged entry is no-op; a changed upstream on the same port
/// is remove+add (the old listener drains its flows, the new one retry-binds
/// until the port frees).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MapsDiff {
    pub add: Vec<(u16, SocketAddr)>,
    pub remove: Vec<u16>,
}

pub fn diff_maps(
    current: &MapsTable,
    desired: &MapsTable,
    static_ports: &std::collections::BTreeSet<u16>,
) -> MapsDiff {
    let mut d = MapsDiff::default();
    for (port, to) in desired {
        if static_ports.contains(port) {
            continue;
        }
        match current.get(port) {
            Some(cur) if cur == to => {}
            _ => d.add.push((*port, *to)),
        }
    }
    for port in current.keys() {
        if static_ports.contains(port) {
            continue;
        }
        if !desired.contains_key(port) {
            d.remove.push(*port);
        } else if desired[port] != current[port] {
            d.remove.push(*port); // upstream moved: drain the old listener, re-add below
        }
    }
    d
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

/// One listener's lifecycle word: `false` = draining — stop ACCEPTING new flows,
/// keep forwarding the established ones until they reap themselves idle, then
/// close. Static listeners never flip it.
struct ListenerCtl {
    accepting: AtomicBool,
}

impl ListenerCtl {
    fn accepting() -> Arc<Self> {
        Arc::new(ListenerCtl {
            accepting: AtomicBool::new(true),
        })
    }
}

/// The relay's full config: the static seed maps (never touched by the API)
/// plus the optional platform map-table endpoint.
pub struct RelayConfig {
    /// Static `--map`/`--to` entries: the fallback seed, served unconditionally
    /// and never removed by a poll.
    pub maps: Vec<RelayMapping>,
    /// Platform map-table endpoint (`http://`, plain by design — see Cargo.toml).
    pub maps_url: Option<String>,
    /// Bearer token for `--maps-url` (`Authorization: Bearer …`).
    pub maps_token: Option<String>,
    /// Poll cadence for `--maps-url`.
    pub maps_interval: Duration,
    /// Hub listen address (`--hub`): one port, every registered host — the
    /// client dials it instead of a per-host map. Coexists with static maps.
    pub hub: Option<SocketAddr>,
    /// Token registrations must carry on the hub (`--hub-token`); `None` =
    /// registration-open (logged loudly at startup).
    pub hub_token: Option<Vec<u8>>,
    /// Global initiation-broadcast rate per second (`--hub-rate`, default 20).
    pub hub_rate: u32,
    /// Registered-host ceiling (`--hub-max-hosts`, default 256).
    pub hub_max_hosts: usize,
    /// PoP roster file (`--hub-allowed`: one base64 WG public key per line,
    /// `#` comments — the same format the gate's peers file uses).
    pub hub_allowed_file: Option<std::path::PathBuf>,
    /// PoP roster URL (`--hub-allowed-url`): polled like `--maps-url`, the body
    /// is `{"keys":["<b64>",...]}`.
    pub hub_allowed_url: Option<String>,
    /// Poll cadence for `--hub-allowed-url` (default 60 s).
    pub hub_allowed_interval: Duration,
    /// Admin HTTP endpoint (`--hub-admin`): GET /state serves the hub's live
    /// registration/flow tables as JSON (中台 dashboard). `None` = off.
    pub hub_admin: Option<SocketAddr>,
    /// Bearer/query token the admin endpoint requires (`--hub-admin-token`).
    pub hub_admin_token: Option<String>,
}

/// Parse a PoP roster: one base64 WG public key (32 bytes decoded) per line,
/// `#` comments — deliberately the peers-file format, and boringtun-free so the
/// relay-only build can use it.
pub fn parse_roster(text: &str) -> Result<Vec<[u8; 32]>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, line)
            .map_err(|e| format!("roster key {line:?}: {e}"))?;
        let len = bytes.len();
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("roster key {line:?}: {len} bytes, want 32"))?;
        out.push(key);
    }
    Ok(out)
}

/// The roster URL's body: `{"keys":["<b64>", ...]}` — whole-document or nothing,
/// exactly like the maps table.
fn parse_roster_json(body: &[u8]) -> Result<Vec<[u8; 32]>, String> {
    #[derive(serde::Deserialize)]
    struct Doc {
        keys: Vec<String>,
    }
    let doc: Doc = serde_json::from_slice(body).map_err(|e| format!("roster JSON: {e}"))?;
    doc.keys
        .iter()
        .map(|s| {
            let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s)
                .map_err(|e| format!("roster key {s:?}: {e}"))?;
            let len = bytes.len();
            bytes
                .try_into()
                .map_err(|_| format!("roster key {s:?}: {len} bytes, want 32"))
        })
        .collect()
}

/// Poll the roster URL and keep `set` current; every failure keeps the
/// standing roster and retries next interval.
fn poll_allowed_keys(url: String, interval: Duration, set: std::sync::Arc<crate::hub::AllowedKeys>) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .user_agent("pf-wgtunnel-relay")
        .build()
        .into();
    loop {
        match agent
            .get(&url)
            .call()
            .map_err(|e| format!("GET {url}: {e}"))
            .and_then(|r| {
                r.into_body()
                    .read_to_vec()
                    .map_err(|e| format!("GET {url} body: {e}"))
            })
            .and_then(|body| parse_roster_json(&body))
        {
            Ok(keys) => {
                let n = keys.len();
                set.replace(keys);
                eprintln!("[wgtunnel-relay] hub roster refreshed: {n} keys");
            }
            Err(e) => eprintln!("[wgtunnel-relay] hub roster poll failed (keeping current): {e}"),
        }
        thread::sleep(interval);
    }
}

/// Run every mapping on its own thread and block forever. Static sockets are
/// bound HERE, before any thread starts, so a bad static mapping fails the
/// whole relay up front instead of serving a partial config. With
/// `--maps-url` a poller thread hot-loads the platform's table on top.
pub fn run(config: RelayConfig) -> io::Result<()> {
    if config.maps.is_empty() && config.maps_url.is_none() && config.hub.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no --map/--to/--maps-url/--hub given",
        ));
    }
    // Listener registry: port → lifecycle word, shared with the poller.
    let listeners: Arc<Mutex<BTreeMap<u16, Arc<ListenerCtl>>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let static_ports: std::collections::BTreeSet<u16> =
        config.maps.iter().map(|m| m.listen.port()).collect();
    let mut joins = Vec::with_capacity(config.maps.len());
    for m in config.maps {
        // 8 MiB socket buffers, like the tunnel endpoints: the relay carries
        // the same full-rate video bursts.
        let sock = crate::udp_bind(m.listen)?;
        eprintln!(
            "[wgtunnel-relay] listening on {} → {} (static)",
            m.listen, m.upstream
        );
        let ctl = ListenerCtl::accepting();
        listeners.lock().unwrap().insert(m.listen.port(), ctl.clone());
        joins.push(thread::spawn(move || serve(sock, m.upstream, ctl)));
    }
    if let Some(hub_addr) = config.hub {
        let sock = crate::udp_bind(hub_addr)?;
        eprintln!(
            "[wgtunnel-relay] hub listening on {hub_addr} (rate {}/s, max {} hosts)",
            config.hub_rate, config.hub_max_hosts
        );
        // PoP roster: file loads once, URL polls on its own cadence (the
        // platform adds hosts by editing the roster, not by restarting relays).
        let allowed: Option<std::sync::Arc<crate::hub::AllowedKeys>> =
            match (&config.hub_allowed_file, &config.hub_allowed_url) {
                (Some(path), _) => {
                    let text = std::fs::read_to_string(path).map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("--hub-allowed {}: {e}", path.display()),
                        )
                    })?;
                    let keys = parse_roster(&text).map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("--hub-allowed {}: {e}", path.display()),
                        )
                    })?;
                    let a = std::sync::Arc::new(crate::hub::AllowedKeys::from_keys(keys));
                    eprintln!(
                        "[wgtunnel-relay] hub :{} PoP roster: {} keys from {}",
                        hub_addr.port(),
                        a.len(),
                        path.display()
                    );
                    Some(a)
                }
                (None, Some(url)) => {
                    let a = std::sync::Arc::new(crate::hub::AllowedKeys::from_keys(Vec::new()));
                    let (a2, url2) = (a.clone(), url.clone());
                    let interval = config.hub_allowed_interval;
                    thread::spawn(move || poll_allowed_keys(url2, interval, a2));
                    eprintln!(
                        "[wgtunnel-relay] hub :{} PoP roster polling {}",
                        hub_addr.port(),
                        url
                    );
                    Some(a)
                }
                (None, None) => None,
            };
        let opts = crate::hub::HubOpts {
            token: config.hub_token,
            allowed,
            rate: config.hub_rate,
            max_hosts: config.hub_max_hosts,
            admin: config.hub_admin,
            admin_token: config.hub_admin_token,
        };
        joins.push(thread::spawn(move || crate::hub::serve_hub(sock, opts)));
    }
    if let Some(url) = config.maps_url {
        let listeners = listeners.clone();
        let (token, interval) = (config.maps_token, config.maps_interval);
        thread::spawn(move || poll_maps(url, token, interval, static_ports, listeners));
    }
    for j in joins {
        let _ = j.join();
    }
    // Only dynamic listeners ever exit (drained); with no static mappings the
    // process would fall through here once all of them drain — park instead:
    // the poller may add ports back at any time.
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

/// The poll loop for `--maps-url`: fetch, parse (fail-closed as a whole),
/// diff against the standing dynamic table, apply. Any fetch/parse failure
/// keeps the current table and retries next interval.
fn poll_maps(
    url: String,
    token: Option<String>,
    interval: Duration,
    static_ports: std::collections::BTreeSet<u16>,
    listeners: Arc<Mutex<BTreeMap<u16, Arc<ListenerCtl>>>>,
) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .user_agent("pf-wgtunnel-relay")
        .build()
        .into();
    // Port → upstream of the DYNAMIC (API-sourced) entries currently applied.
    let mut current = MapsTable::new();
    loop {
        match fetch_maps(&agent, &url, token.as_deref()) {
            Ok(desired) => {
                let d = diff_maps(&current, &desired, &static_ports);
                if !d.add.is_empty() || !d.remove.is_empty() {
                    let mut line = String::from("[wgtunnel-relay] maps:");
                    for (port, to) in &d.add {
                        line.push_str(&format!(" +{port}→{to}"));
                    }
                    for port in &d.remove {
                        line.push_str(&format!(" -{port}"));
                    }
                    eprintln!("{line}");
                    for port in &d.remove {
                        // Draining: stop accepting new flows; the listener
                        // closes itself once its established flows are gone.
                        if let Some(ctl) = listeners.lock().unwrap().get(port) {
                            ctl.accepting.store(false, Ordering::Relaxed);
                        }
                        listeners.lock().unwrap().remove(port);
                        current.remove(port);
                    }
                    for (port, to) in d.add {
                        let ctl = ListenerCtl::accepting();
                        listeners.lock().unwrap().insert(port, ctl.clone());
                        current.insert(port, to);
                        let listeners = listeners.clone();
                        thread::spawn(move || serve_dynamic(port, to, ctl, listeners));
                    }
                }
            }
            Err(e) => eprintln!("[wgtunnel-relay] maps poll failed (keeping current): {e}"),
        }
        thread::sleep(interval);
    }
}

/// One poll: GET the table, parse the whole document (or nothing).
fn fetch_maps(agent: &ureq::Agent, url: &str, token: Option<&str>) -> Result<MapsTable, String> {
    let mut req = agent.get(url);
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    let body = req
        .call()
        .map_err(|e| format!("GET {url}: {e}"))?
        .into_body()
        .read_to_vec()
        .map_err(|e| format!("GET {url} body: {e}"))?;
    parse_maps(&body)
}

/// A dynamic (API-added) listener: the port may still be held by a draining
/// predecessor (its flows keep it bound until they idle out), so bind with a
/// patient retry instead of failing the add. Pure-UDP bind retries are cheap;
/// the log line repeats at most once a minute per port.
fn serve_dynamic(
    port: u16,
    upstream: SocketAddr,
    ctl: Arc<ListenerCtl>,
    listeners: Arc<Mutex<BTreeMap<u16, Arc<ListenerCtl>>>>,
) {
    let listen = SocketAddr::from(([0, 0, 0, 0], port));
    let mut last_warn = Instant::now() - Duration::from_secs(61);
    loop {
        if !ctl.accepting.load(Ordering::Relaxed) {
            return; // removed again before the port ever came up
        }
        match crate::udp_bind(listen) {
            Ok(sock) => {
                eprintln!("[wgtunnel-relay] listening on :{port} → {upstream} (dynamic)");
                serve(sock, upstream, ctl.clone());
                // serve() returned = drained after a remove. Drop the registry
                // entry only if it is still OURS (a re-add may have replaced it).
                let mut l = listeners.lock().unwrap();
                if l.get(&port).is_some_and(|c| Arc::ptr_eq(c, &ctl)) {
                    l.remove(&port);
                }
                return;
            }
            Err(e) => {
                if last_warn.elapsed() >= Duration::from_secs(60) {
                    eprintln!(
                        "[wgtunnel-relay] :{port} bind pending (a draining listener may still hold it): {e}"
                    );
                    last_warn = Instant::now();
                }
                thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

/// Serve one bound listen socket: shape-gate new flows, forward live ones both
/// ways, let idle ones reap themselves. While `ctl.accepting` is false the
/// listener is DRAINING (a removed dynamic mapping): no new flows, established
/// ones keep forwarding, and the socket closes once the last flow reaps.
fn serve(sock: UdpSocket, upstream: SocketAddr, ctl: Arc<ListenerCtl>) {
    let base = Instant::now();
    let listen_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    // A 1 s wake to re-check the drain state; negligible cost per listener.
    if let Err(e) = sock.set_read_timeout(Some(Duration::from_secs(1))) {
        eprintln!("[wgtunnel-relay] :{listen_port} set_read_timeout: {e}");
        return;
    }
    let table = Arc::new(Mutex::new(FlowTable::default()));
    // (client, listen port) → the live flow, shared with the flow readers so a
    // reaped flow disappears from the listen loop's view too.
    let flows: Arc<Mutex<HashMap<(SocketAddr, u16), Arc<Flow>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, src) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                // Drain exit: removed from the table AND every flow reaped.
                if !ctl.accepting.load(Ordering::Relaxed) && flows.lock().unwrap().is_empty() {
                    eprintln!("[wgtunnel-relay] :{listen_port} listener drained, closed");
                    return;
                }
                continue;
            }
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
                // New flows open on a well-formed WG handshake initiation ONLY,
                // and only while this mapping is accepting (a draining port
                // keeps its old flows but opens none).
                if !ctl.accepting.load(Ordering::Relaxed)
                    || !is_wg_handshake_initiation(&buf[..n])
                {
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
mod roster_tests {
    use super::*;

    #[test]
    fn roster_parses_peers_format() {
        let (_, public) = crate::keys::generate_keypair();
        let text = format!("# comment

{public}
");
        let keys = parse_roster(&text).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, keys[0]),
            public
        );
        assert!(parse_roster("aGVsbG8=
").is_err(), "5 bytes, not 32");
        assert!(parse_roster("not base64!!!
").is_err());
        assert_eq!(parse_roster("# only comments
").unwrap().len(), 0);
    }

    #[test]
    fn roster_json_parses_keys() {
        let (_, public) = crate::keys::generate_keypair();
        let body = format!(r#"{{"keys":["{public}"]}}"#);
        let keys = parse_roster_json(body.as_bytes()).unwrap();
        assert_eq!(keys.len(), 1);
        assert!(parse_roster_json(b"not json").is_err());
        assert!(parse_roster_json(br#"{"keys":["aGVsbG8="]}"#).is_err());
    }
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
        thread::spawn(move || serve(relay_sock, gate_addr, ListenerCtl::accepting()));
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

    /// The platform contract: `{"maps":[{"port":20001,"to":"61.177.133.118:47235"}]}`.
    /// Bad documents are refused AS A WHOLE (the standing table survives).
    #[test]
    fn parse_maps_whole_document_or_nothing() {
        let t = parse_maps(
            br#"{"maps":[{"port":20001,"to":"61.177.133.118:47235"},
                         {"port":20002,"to":"10.0.0.2:9777"}]}"#,
        )
        .unwrap();
        assert_eq!(t.len(), 2);
        assert_eq!(t[&20001].port(), 47235);

        assert!(parse_maps(b"not json").is_err());
        assert!(parse_maps(br#"{"maps":[{"port":20001}]}"#).is_err()); // missing `to`
        assert!(parse_maps(br#"{"maps":[{"port":0,"to":"1.2.3.4:9777"}]}"#).is_err());
        assert!(parse_maps(br#"{"maps":[{"port":20001,"to":"1.2.3.4:0"}]}"#).is_err());
        assert!(parse_maps(br#"{"maps":[{"port":20001,"to":"not an addr"}]}"#).is_err());
        // One bad entry sinks the whole document — no half-applied table.
        assert!(
            parse_maps(br#"{"maps":[{"port":20001,"to":"1.2.3.4:9777"},{"port":0,"to":"1.2.3.4:9777"}]}"#).is_err()
        );
        // An empty table is legal (poll says: nothing dynamic right now).
        assert!(parse_maps(br#"{"maps":[]}"#).unwrap().is_empty());
    }

    /// Hot-load diff: adds, removals, unchanged no-ops, moved upstreams as
    /// remove+add, and static seed ports immune in both directions.
    #[test]
    fn diff_maps_add_remove_keep_static() {
        let at = |p: u16| SocketAddr::from(([61, 177, 133, 118], p));
        let statics = std::collections::BTreeSet::from([20001u16]);
        let mut current = MapsTable::new();
        let d = diff_maps(&current, &MapsTable::new(), &statics);
        assert!(d.add.is_empty() && d.remove.is_empty());

        // New table: one add.
        let desired = MapsTable::from([(20002, at(47235))]);
        let d = diff_maps(&current, &desired, &statics);
        assert_eq!(d.add, vec![(20002, at(47235))]);
        assert!(d.remove.is_empty());
        current = desired.clone();

        // Unchanged poll: no-op.
        assert!(diff_maps(&current, &desired, &statics)
            == MapsDiff::default());

        // The entry vanishes from the API: removed (its flows keep living —
        // that's serve()'s drain semantics, tested by the loopback test's
        // flow surviving on the reader side).
        let d = diff_maps(&current, &MapsTable::new(), &statics);
        assert_eq!(d.remove, vec![20002]);
        assert!(d.add.is_empty());

        // Upstream moves on the same port: remove + add.
        let moved = MapsTable::from([(20002, at(48999))]);
        let d = diff_maps(&current, &moved, &statics);
        assert_eq!(d.remove, vec![20002]);
        assert_eq!(d.add, vec![(20002, at(48999))]);

        // The static seed port is immune: an API entry on it is ignored, and
        // its absence from the API never removes it.
        let with_static = MapsTable::from([(20001, at(1000))]);
        let d = diff_maps(&MapsTable::new(), &with_static, &statics);
        assert!(d.add.is_empty() && d.remove.is_empty());
        let current_has_static = MapsTable::from([(20001, at(1000))]);
        let d = diff_maps(&current_has_static, &MapsTable::new(), &statics);
        assert!(d.remove.is_empty(), "a static port never drains");
    }
}

