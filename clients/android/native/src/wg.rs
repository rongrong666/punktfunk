//! WireGuard tunnel bridge — the `pf-wgtunnel` client relay, driven in-process.
//!
//! A WG-only host exposes a single public UDP port (the WireGuard gate): no QUIC port of its
//! own, no mDNS. The desktop client reaches one by spawning the relay as a helper process and
//! dialing its loopback listeners (`clients/session`); Android has no helper processes, so the
//! same relay runs here on a thread inside the app. Kotlin starts it before the dial
//! (`HostConnect.connectToHost` / the PIN ceremony), which then connects to `127.0.0.1:9777`
//! exactly like a direct session — the handshake's `WG_RELAY_MODE` rule derives the data plane
//! as dial-port + 1. The relay is torn down by `nativeClose` / `nativeWgStop`, whichever comes
//! first; both are idempotent.
//!
//! The device's WG identity is one keypair in app-private storage (`<filesDir>/wg/client.key`,
//! plaintext — the Android app sandbox is the protection, the same call `keys.rs` makes off
//! Windows). Its public key is what the host admin adds to the gate's peer list;
//! `nativeWgClientPubkey` is how the UI shows it.

use jni::errors::LogErrorAndDefault;
use jni::objects::{JObject, JString};
use jni::EnvUnowned;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crate::session::{jni_guard, lock_recover};

/// The loopback pair the relay binds AND the host-side service ports the gate dispatches on —
/// the standard pair, the same constants the desktop session binary uses. The local and target
/// ports can only differ when several relays share one process (the screen wall); Android runs
/// one session at a time.
const WG_LOCAL_QUIC_PORT: u16 = 9777;
const WG_LOCAL_DATA_PORT: u16 = 9778;

/// A live relay: its stop flag and the thread `run_client_stoppable` blocks on.
struct WgTunnel {
    stop: Arc<AtomicBool>,
    join: JoinHandle<()>,
}

/// The one relay this process runs. A fresh `nativeWgStart` replaces a running one (stop + join
/// first) — pair-then-connect starts one tunnel per leg, and a stale one must never keep holding
/// the loopback pair.
static WG_TUNNEL: Mutex<Option<WgTunnel>> = Mutex::new(None);

/// Stop the relay if one is running (idempotent) and clear the handshake's relay-mode flag.
/// Called from `nativeWgStop`, ahead of a fresh relay in [`start_tunnel`], and from
/// `nativeClose`, so every session teardown releases the loopback pair whichever Kotlin path ran.
pub(crate) fn stop_tunnel() {
    let tun = lock_recover(&WG_TUNNEL).take();
    if let Some(tun) = tun {
        tun.stop.store(true, Ordering::SeqCst);
        let _ = tun.join.join();
    }
    yunhuan_core::client::WG_RELAY_MODE.store(false, Ordering::SeqCst);
}

/// The device keypair file under the app's private files dir.
fn key_path(files_dir: &str) -> std::path::PathBuf {
    std::path::Path::new(files_dir).join("wg").join("client.key")
}

/// Start the relay. Everything that can fail synchronously (unresolvable server, unreadable or
/// malformed key material) fails BEFORE the spawn and comes back in the return string; the
/// relay's own runtime errors are logged from its thread. Returns `"ok"` or `"err: …"`.
fn start_tunnel(
    files_dir: &str,
    server: &str,
    server_pub: &str,
    supplied_client_key: Option<&str>,
) -> String {
    use std::net::ToSocketAddrs;
    let server_addr: SocketAddr = match server.to_socket_addrs().map(|mut it| it.next()) {
        Ok(Some(a)) => a,
        Ok(None) => return format!("err: no address for {server}"),
        Err(e) => return format!("err: resolve {server}: {e}"),
    };
    let priv_b64 = match supplied_client_key {
        Some(key) => key.to_string(),
        None => match pf_wgtunnel::keys::load_or_create_keypair(&key_path(files_dir)) {
            Ok((key, _)) => key,
            Err(e) => return format!("err: client key: {e}"),
        },
    };
    let private_key = match pf_wgtunnel::keys::parse_private_key(&priv_b64) {
        Ok(k) => k,
        Err(e) => return format!("err: client key: {e}"),
    };
    let server_public = match pf_wgtunnel::keys::parse_public_key(server_pub) {
        Ok(k) => k,
        Err(e) => return format!("err: server public key: {e}"),
    };
    // Replace any relay still running (a previous leg's) before binding the loopback pair.
    stop_tunnel();
    let cfg = pf_wgtunnel::client::ClientConfig {
        server: server_addr,
            retarget: None,
        private_key,
        server_public,
        listen_quic: ([127, 0, 0, 1], WG_LOCAL_QUIC_PORT).into(),
        listen_data: ([127, 0, 0, 1], WG_LOCAL_DATA_PORT).into(),
        quic_target_port: WG_LOCAL_QUIC_PORT,
        data_target_port: WG_LOCAL_DATA_PORT,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let join = match std::thread::Builder::new()
        .name("wg-relay".into())
        .spawn(move || {
            if let Err(e) = pf_wgtunnel::client::run_client_stoppable(cfg, stop_thread) {
                log::error!("wg relay: {e}");
            }
        }) {
        Ok(j) => j,
        Err(e) => return format!("err: spawn: {e}"),
    };
    // The handshake would otherwise aim video at the HOST-side data port (the gate's dispatch
    // port); relay mode derives this session's data listener as dial-port + 1 instead — see the
    // desktop session's identical call and handshake.rs's WG_RELAY_MODE rule.
    yunhuan_core::client::WG_RELAY_MODE.store(true, Ordering::SeqCst);
    *lock_recover(&WG_TUNNEL) = Some(WgTunnel { stop, join });
    log::info!("wg relay up: {server_addr} <- quic 127.0.0.1:{WG_LOCAL_QUIC_PORT} data 127.0.0.1:{WG_LOCAL_DATA_PORT}");
    "ok".to_string()
}

/// `NativeBridge.nativeWgClientPubkey(filesDir): String` — this device's WireGuard PUBLIC key
/// (base64), minting + persisting the keypair on first call. The host admin adds it to the
/// gate's peer list. `""` on failure (logged).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeWgClientPubkey<'local>(
    mut env: EnvUnowned<'local>,
    _this: JObject<'local>,
    files_dir: JString<'local>,
) -> JString<'local> {
    let dir: String = env
        .with_env(|env| files_dir.try_to_string(env))
        .resolve::<LogErrorAndDefault>();
    let out = jni_guard(String::new(), || {
        match pf_wgtunnel::keys::load_or_create_keypair(&key_path(&dir)) {
            Ok((_priv, pub_)) => pub_,
            Err(e) => {
                log::error!("nativeWgClientPubkey: {e}");
                String::new()
            }
        }
    });
    env.with_env(|env| env.new_string(out))
        .resolve::<LogErrorAndDefault>()
}

/// `NativeBridge.nativeWgStart(server, serverPub, filesDir): String` — bring the relay up toward
/// `server` (`host:port`, the host's WG gate) with the gate's public key and this device's
/// keypair from `filesDir`. `"ok"` when the relay thread is up, else `"err: …"` (also recorded
/// as the `"wg"` last-error token so the UI can name the cause). A running relay is replaced.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeWgStart<'local>(
    mut env: EnvUnowned<'local>,
    _this: JObject<'local>,
    server: JString<'local>,
    server_pub: JString<'local>,
    files_dir: JString<'local>,
) -> JString<'local> {
    let strings: Option<(String, String, String)> = env
        .with_env(|env| -> jni::errors::Result<Option<(String, String, String)>> {
            Ok(Some((
                server.try_to_string(env)?,
                server_pub.try_to_string(env)?,
                files_dir.try_to_string(env)?,
            )))
        })
        .resolve::<LogErrorAndDefault>();
    let out = match strings {
        Some((server, server_pub, dir)) => jni_guard("err: panic".to_string(), || {
            start_tunnel(&dir, &server, &server_pub, None)
        }),
        None => "err: bad string args".to_string(),
    };
    if out != "ok" {
        log::error!("nativeWgStart: {out}");
        crate::session::connect::note_token("wg");
    }
    env.with_env(|env| env.new_string(out))
        .resolve::<LogErrorAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeWgStartWithKey<'local>(
    mut env: EnvUnowned<'local>,
    _this: JObject<'local>,
    server: JString<'local>,
    server_pub: JString<'local>,
    files_dir: JString<'local>,
    client_key: JString<'local>,
) -> JString<'local> {
    let strings: Option<(String, String, String, String)> = env
        .with_env(|env| -> jni::errors::Result<Option<(String, String, String, String)>> {
            Ok(Some((
                server.try_to_string(env)?,
                server_pub.try_to_string(env)?,
                files_dir.try_to_string(env)?,
                client_key.try_to_string(env)?,
            )))
        })
        .resolve::<LogErrorAndDefault>();
    let out = match strings {
        Some((server, server_pub, dir, key)) => jni_guard("err: panic".to_string(), || {
            start_tunnel(&dir, &server, &server_pub, Some(&key))
        }),
        None => "err: bad string args".to_string(),
    };
    if out != "ok" {
        log::error!("nativeWgStartWithKey: {out}");
        crate::session::connect::note_token("wg");
    }
    env.with_env(|env| env.new_string(out))
        .resolve::<LogErrorAndDefault>()
}

/// `NativeBridge.nativeWgStop()` — tear the relay down (idempotent). `nativeClose` calls the
/// same path, so Kotlin only needs this for the legs that never produce a session handle (a
/// failed dial, a finished PIN ceremony).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeWgStop(
    _env: EnvUnowned,
    _this: JObject,
) {
    jni_guard((), stop_tunnel)
}
