//! pf-wgtunnel CLI.
//!
//!   pf-wgtunnel genkey [--out PREFIX]
//!       Print (or write PREFIX / PREFIX.pub) a fresh keypair.
//!
//!   pf-wgtunnel server --key FILE [--peers FILE] [--listen 0.0.0.0:9777]
//!                      [--quic 127.0.0.1:9777] [--data 127.0.0.1:9778]
//!                      [--register RELAY:PORT[,RELAY2:PORT…] [--register-token T]]
//!       Host gate: the only public UDP port; relays to loopback services.
//!       --register announces the gate to EVERY listed hub relay every 60 s;
//!       a PoP hub's YHC1 challenge is answered automatically.
//!
//!   pf-wgtunnel client --key FILE --server-pub B64 --server HOST:PORT
//!                      [--listen-quic 127.0.0.1:9777] [--listen-data 127.0.0.1:9778]
//!                      [--quic-target-port N] [--data-target-port N]
//!       Client relay: exposes loopback endpoints for the punktfunk client.
//!       The target ports are the host-side service ports written into the
//!       tunnel packets; they default to the listen ports.
//!
//!   pf-wgtunnel relay --map PORT=HOST:PORT [--map PORT=HOST:PORT ...]
//!                     (or one mapping as --listen 0.0.0.0:PORT --to HOST:PORT)
//!       Dumb WG UDP relay on a well-routed box: forwards client↔host traffic
//!       without holding any keys. See `relay.rs` for the abuse guard.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(feature = "tunnel")]
use pf_wgtunnel::{client, keys, server};
use pf_wgtunnel::relay;

#[cfg(feature = "tunnel")]
fn usage() -> ! {
    eprintln!(
        "pf-wgtunnel — one public UDP port for punktfunk, via WireGuard\n\
         \n\
         usage:\n\
         \x20 pf-wgtunnel genkey [--out PREFIX]\n\
         \x20 pf-wgtunnel server --key FILE [--peers FILE] [--listen 0.0.0.0:9777]\n\
         \x20                    [--quic 127.0.0.1:9777] [--data 127.0.0.1:9778]\n\
         \x20                    (omit --peers for an OPEN gate: learn any initiator\n\
         \x20                     proving knowledge of the host public key)\n\
         \x20 pf-wgtunnel client --key FILE --server-pub B64 --server HOST:PORT\n\
         \x20                    [--listen-quic 127.0.0.1:9777] [--listen-data 127.0.0.1:9778]\n\
         \x20                    [--quic-target-port N] [--data-target-port N]\n\
         \x20 pf-wgtunnel relay --map PORT=HOST:PORT [--map PORT=HOST:PORT ...]\n\
         \x20                    (or one mapping as --listen 0.0.0.0:PORT --to HOST:PORT)\n\
         \x20                    [--maps-url URL] [--maps-token T] [--maps-interval N=30]\n\
         \x20                     (deprecated — superseded by hub mode; kept for\n\
         \x20                     existing installs only)\n\
         \x20                    [--hub 0.0.0.0:PORT [--hub-token T] [--hub-rate 20]\n\
         \x20                     [--hub-max-hosts 256] [--hub-allowed FILE |\n\
         \x20                      --hub-allowed-url URL [--hub-allowed-interval 60]]]\n\
         \x20                     — hub mode: one port\n\
         \x20                    for EVERY host (hosts register via server --register);\n\
         \x20                    WG handshakes broadcast, first answer owns the flow.\n\
         \x20                    Dumb WG UDP relay: a flow opens ONLY on a well-formed\n\
         \x20                    WG handshake initiation (148 B, type 1); idle 300 s = gone.\n\
         \x20                    --maps-url hot-loads the platform's map table:\n\
         \x20                    GET URL → JSON maps list (see dist 中继部署说明.md)"
    );
    std::process::exit(2)
}

struct Args(VecDeque<String>);

impl Args {
    fn take(&mut self, name: &str) -> Option<String> {
        let pos = self.0.iter().position(|a| a == name)?;
        self.0.remove(pos);
        self.0.remove(pos)
    }

    /// Every occurrence of a repeatable flag, in order (the relay's `--map`).
    fn take_all(&mut self, name: &str) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(v) = self.take(name) {
            out.push(v);
        }
        out
    }

    #[cfg(feature = "tunnel")]
    fn take_addr(&mut self, name: &str, default: &str) -> Result<SocketAddr, String> {
        self.take(name)
            .unwrap_or_else(|| default.to_string())
            .parse()
            .map_err(|e| format!("{name}: invalid address: {e}"))
    }

    fn need(&mut self, name: &str) -> Result<String, String> {
        self.take(name).ok_or_else(|| format!("missing {name}"))
    }

    fn finish(&self) -> Result<(), String> {
        if let Some(extra) = self.0.front() {
            return Err(format!("unexpected argument: {extra}"));
        }
        Ok(())
    }
}

fn run() -> Result<(), String> {
    let mut argv: VecDeque<String> = std::env::args().skip(1).collect();
    let cmd = argv.pop_front().unwrap_or_default();
    let mut args = Args(argv);
    match cmd.as_str() {
        #[cfg(feature = "tunnel")]
        "genkey" => {
            let out = args.take("--out").map(PathBuf::from);
            args.finish()?;
            let (private, public) = keys::generate_keypair();
            match out {
                Some(prefix) => {
                    let pub_path = PathBuf::from(format!("{}.pub", prefix.display()));
                    // Private key at rest is DPAPI-protected on Windows (see keys.rs); the
                    // public key stays plaintext — it's public by definition, and the host
                    // setup scripts print it verbatim.
                    keys::save_private_key(&prefix, &private)
                        .map_err(|e| format!("write {}: {e}", prefix.display()))?;
                    keys::save_key(&pub_path, &public)
                        .map_err(|e| format!("write {}: {e}", pub_path.display()))?;
                    println!("private key: {}", prefix.display());
                    println!("public key:  {} ({public})", pub_path.display());
                }
                None => {
                    println!("private: {private}");
                    println!("public:  {public}");
                }
            }
            Ok(())
        }
        #[cfg(feature = "tunnel")]
        "server" => {
            let key = PathBuf::from(args.need("--key")?);
            let peers = args.take("--peers").map(PathBuf::from);
            let listen = args.take_addr("--listen", "0.0.0.0:9777")?;
            let quic = args.take_addr("--quic", "127.0.0.1:9777")?;
            let data = args.take_addr("--data", "127.0.0.1:9778")?;
            // Hub registration (`relay --hub`): announce from the gate socket.
            // Hub registration (`relay --hub`): comma-separated targets are all
            // registered to (multi-relay HA); a plain single address is the
            // one-element case.
            let register = args
                .take("--register")
                .map(|s| server::parse_register_list(&s))
                .transpose()?;
            let register_token = args.take("--register-token").map(String::into_bytes);
            args.finish()?;
            let private_key = keys::load_private_key(&key)
                .map_err(|e| format!("load {}: {e}", key.display()))?;
            let register = register
                .filter(|relays| !relays.is_empty())
                .map(|relays| {
                    // The public key derives from the secret — no .pub file to
                    // keep in sync (a missing/mismatched one can never be read).
                    server::RegisterConfig {
                        relays,
                        public_key: private_key
                        .public_key()
                        .as_bytes()
                        .try_into()
                        .expect("x25519 keys are 32 bytes"),
                        token: register_token,
                    }
                });
            // No --peers = OPEN gate: learn any initiator proving knowledge of the host key.
            let (peers, open) = match peers {
                Some(p) => (
                    keys::load_peers(&p).map_err(|e| format!("load {}: {e}", p.display()))?,
                    false,
                ),
                None => (Vec::new(), true),
            };
            server::run_server(server::ServerConfig {
                listen,
                register,
                private_key,
                peers,
                open,
                quic_target: quic,
                data_target: data,
            })
            .map_err(|e| format!("server: {e}"))
        }
        #[cfg(feature = "tunnel")]
        "client" => {
            let key = PathBuf::from(args.need("--key")?);
            let server_pub = args.need("--server-pub")?;
            let server_addr: SocketAddr = args
                .need("--server")?
                .parse()
                .map_err(|e| format!("--server: invalid address: {e}"))?;
            let listen_quic = args.take_addr("--listen-quic", "127.0.0.1:9777")?;
            let listen_data = args.take_addr("--listen-data", "127.0.0.1:9778")?;
            let quic_target_port = args
                .take("--quic-target-port")
                .map(|s| s.parse::<u16>())
                .transpose()
                .map_err(|e| format!("--quic-target-port: {e}"))?
                .unwrap_or_else(|| listen_quic.port());
            let data_target_port = args
                .take("--data-target-port")
                .map(|s| s.parse::<u16>())
                .transpose()
                .map_err(|e| format!("--data-target-port: {e}"))?
                .unwrap_or_else(|| listen_data.port());
            args.finish()?;
            let private_key = keys::load_private_key(&key)
                .map_err(|e| format!("load {}: {e}", key.display()))?;
            let server_public =
                keys::parse_public_key(&server_pub).map_err(|e| format!("--server-pub: {e}"))?;
            client::run_client(client::ClientConfig {
                server: server_addr,
            retarget: None,
                private_key,
                server_public,
                listen_quic,
                listen_data,
                quic_target_port,
                data_target_port,
            })
            .map_err(|e| format!("client: {e}"))
        }
        "relay" => {
            // Multi-mapping: every `--map LISTEN_PORT=HOST:PORT` is one entry;
            // the single-mapping form `--listen A --to B` is one too. Both are
            // the static seed; `--maps-url` hot-loads the platform's table;
            // `--hub` serves every registered host on one port.
            let maps_url = args.take("--maps-url");
            let maps_token = args.take("--maps-token");
            let maps_interval: u64 = args
                .take("--maps-interval")
                .map(|s| s.parse())
                .transpose()
                .map_err(|e| format!("--maps-interval: {e}"))?
                .filter(|s| *s > 0)
                .unwrap_or(30);
            let hub = args
                .take("--hub")
                .map(|s| {
                    s.parse::<SocketAddr>()
                        .map_err(|e| format!("--hub: invalid address: {e}"))
                })
                .transpose()?;
            let hub_token = args.take("--hub-token").map(String::into_bytes);
            let hub_rate: u32 = args
                .take("--hub-rate")
                .map(|s| s.parse())
                .transpose()
                .map_err(|e| format!("--hub-rate: {e}"))?
                .filter(|r| *r > 0)
                .unwrap_or(20);
            let hub_max_hosts: usize = args
                .take("--hub-max-hosts")
                .map(|s| s.parse())
                .transpose()
                .map_err(|e| format!("--hub-max-hosts: {e}"))?
                .filter(|n| *n > 0)
                .unwrap_or(256);
            // PoP roster (supersedes --hub-token when present): a local file of
            // base64 WG public keys, or the platform's polled roster URL.
            let hub_allowed_file = args.take("--hub-allowed").map(PathBuf::from);
            let hub_allowed_url = args.take("--hub-allowed-url");
            let hub_allowed_interval: u64 = args
                .take("--hub-allowed-interval")
                .map(|s| s.parse())
                .transpose()
                .map_err(|e| format!("--hub-allowed-interval: {e}"))?
                .filter(|s| *s > 0)
                .unwrap_or(60);
            // Admin HTTP (`--hub-admin 0.0.0.0:PORT`): GET /state for the 中台 dashboard.
            let hub_admin = args
                .take("--hub-admin")
                .map(|s| {
                    s.parse::<SocketAddr>()
                        .map_err(|e| format!("--hub-admin: invalid address: {e}"))
                })
                .transpose()?;
            let hub_admin_token = args.take("--hub-admin-token");
            let mut mappings = Vec::new();
            for m in args.take_all("--map") {
                let (port, target) = m
                    .split_once('=')
                    .ok_or_else(|| format!("--map: expected PORT=HOST:PORT, got {m}"))?;
                let listen_port: u16 = port
                    .trim()
                    .parse()
                    .map_err(|e| format!("--map: invalid port {port}: {e}"))?;
                let upstream: SocketAddr = target
                    .trim()
                    .parse()
                    .map_err(|e| format!("--map: invalid target {target}: {e}"))?;
                mappings.push(relay::RelayMapping {
                    listen: SocketAddr::from(([0, 0, 0, 0], listen_port)),
                    upstream,
                });
            }
            if let Some(listen) = args.take("--listen") {
                let listen: SocketAddr = listen
                    .parse()
                    .map_err(|e| format!("--listen: invalid address: {e}"))?;
                let upstream: SocketAddr = args
                    .need("--to")?
                    .parse()
                    .map_err(|e| format!("--to: invalid address: {e}"))?;
                mappings.push(relay::RelayMapping { listen, upstream });
            }
            args.finish()?;
            if mappings.is_empty() && maps_url.is_none() && hub.is_none() {
                return Err("relay: give --map PORT=HOST:PORT (repeatable), --listen A --to B, --maps-url URL, or --hub ADDR:PORT".into());
            }
            relay::run(relay::RelayConfig {
                maps: mappings,
                maps_url,
                maps_token,
                maps_interval: Duration::from_secs(maps_interval),
                hub,
                hub_token,
                hub_rate,
                hub_max_hosts,
                hub_allowed_file,
                hub_allowed_url,
                hub_allowed_interval: Duration::from_secs(hub_allowed_interval),
                hub_admin,
                hub_admin_token,
            })
            .map_err(|e| format!("relay: {e}"))
        }
        #[cfg(feature = "tunnel")]
        _ => usage(),
        #[cfg(not(feature = "tunnel"))]
        _ => {
            eprintln!("pf-wgtunnel: this build is relay-only (no `tunnel` feature);                        the genkey/server/client verbs need a full build");
            std::process::exit(2)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pf-wgtunnel: {e}");
            ExitCode::FAILURE
        }
    }
}
