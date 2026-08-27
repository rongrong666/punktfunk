//! `--wall-spec <path>` — the screen wall: ONE window tiling N concurrent streams, each in
//! its own grid cell. The spawning shell writes the spec (every host's address, pin/WG
//! credentials, per-tile relay pair and request resolution) so this process reads no
//! stores beyond the client identity, mirroring `--resolved-spec` discipline.
//!
//! Architecture per tile: an in-process WG relay when the host is WG-mode (its own
//! consecutive loopback pair), then `pf_client_core::session::start` with the SOFTWARE
//! decoder — N hardware decoders would fight over one Vulkan device, and a wall tile is
//! small anyway; the I420 output uploads straight into an SDL streaming texture. Audio is
//! off by design (`SessionParams::audio = false`): N tiles would mix into noise.
//!
//! Stdout contract (the shell parses these): `{"tile":N,"ready":true}` per tile,
//! `{"ready":true}` once when the first tile connects, `{"tile":N,"error"|"ended": …}`
//! per tile outcome, and one `{"ended": …}` when the wall itself closes. Exit codes are
//! the session binary's: 0 clean, 2 nothing ever connected.

#![cfg(any(target_os = "linux", windows))]

use crate::session_main::{self, EXIT_CONNECT_FAILED};
use pf_client_core::session::{LatchGrid, SessionEvent, SessionHandle, SessionParams};
use pf_client_core::trust;
use pf_client_core::video::DecodedImage;
use punktfunk_core::config::{CompositorPref, GamepadPref, Mode};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// One host entry in the wall spec. `fp_hex` is empty for WG hosts (the tunnel handshake
/// authenticates; the fingerprint is not needed). `wg` carries the relay credentials plus
/// the consecutive loopback pair THIS tile's relay binds — allocated by the shell per tile
/// (`orchestrate::alloc_relay_pair` with the batch's used list), never probed here.
#[derive(serde::Deserialize)]
struct WallHost {
    name: String,
    addr: String,
    port: u16,
    #[serde(default)]
    fp_hex: String,
    wg: Option<WallWg>,
    /// The stream resolution to request for this tile (the shell's grid cell, evened) —
    /// asking for the tile's real size is what keeps N software decodes and the uplink
    /// bandwidth cheap.
    width: u32,
    height: u32,
}

#[derive(serde::Deserialize)]
struct WallWg {
    server_pub: String,
    client_key: String,
    /// [QUIC, DATA] — consecutive, enforced here (the core handshake derives DATA as
    /// QUIC+1; see `punktfunk_core::client::WG_RELAY_MODE`).
    relay: [u16; 2],
}

#[derive(serde::Deserialize)]
struct WallSpec {
    /// Per-tile bitrate ceiling (the shell resolves it from the user's setting).
    #[serde(default = "default_bitrate")]
    bitrate_kbps: u32,
    hosts: Vec<WallHost>,
}

fn default_bitrate() -> u32 {
    6_000
}

/// Start one tile's in-process WG relay on its own loopback pair. Mirrors the single-
/// session block in `session_main::run`, but per tile and with the pair already chosen.
fn spawn_relay(host: &WallHost, wg: &WallWg) -> Result<(), String> {
    let (lq, ld) = (wg.relay[0], wg.relay[1]);
    if ld != lq + 1 {
        return Err(format!("relay ports {lq}:{ld} are not consecutive"));
    }
    let server_addr = format!("{}:{}", host.addr, host.port)
        .parse::<std::net::SocketAddr>()
        .or_else(|_| {
            std::net::ToSocketAddrs::to_socket_addrs(&(host.addr.as_str(), host.port))
                .map_err(|e| e.into())
                .and_then(|mut it| it.next().ok_or(std::io::Error::other("no address")))
        })
        .map_err(|e: std::io::Error| format!("resolve {}: {e}", host.addr))?;
    let cfg = pf_wgtunnel::client::ClientConfig {
        server: server_addr,
        private_key: pf_wgtunnel::keys::parse_private_key(&wg.client_key)
            .map_err(|e| format!("wg client key: {e}"))?,
        server_public: pf_wgtunnel::keys::parse_public_key(&wg.server_pub)
            .map_err(|e| format!("wg server public key: {e}"))?,
        listen_quic: ([127, 0, 0, 1], lq).into(),
        listen_data: ([127, 0, 0, 1], ld).into(),
        // The host-side service ports the gate dispatches on — always the standard pair.
        quic_target_port: crate::WG_LOCAL_QUIC_PORT,
        data_target_port: crate::WG_LOCAL_DATA_PORT,
    };
    std::thread::Builder::new()
        .name(format!("wg-relay-{lq}"))
        .spawn(move || {
            if let Err(e) = pf_wgtunnel::client::run_client(cfg) {
                tracing::error!("wg relay {lq}: {e:#}");
            }
        })
        .map(|_| ())
        .map_err(|e| format!("relay thread: {e}"))
}

/// One tile's live state: the session handle plus flags the render loop maintains.
struct Tile {
    handle: SessionHandle,
    /// The host's REAL address (not the loopback relay) — what the trust store keys on when
    /// the Connected event teaches us its fingerprint / display name.
    addr: String,
    port: u16,
    wg_mode: bool,
    connected: bool,
    dead: bool,
}

/// Run the wall. Blocks until the window closes or every tile has ended; returns the
/// process exit code.
pub(crate) fn run(spec_path: &str) -> u8 {
    let spec: WallSpec = match std::fs::read_to_string(spec_path)
        .map_err(|e| format!("{e}"))
        .and_then(|text| serde_json::from_str::<WallSpec>(&text).map_err(|e| format!("{e}")))
    {
        Ok(s) if !s.hosts.is_empty() => s,
        Ok(_) => {
            session_main::json_line("error", "wall spec lists no hosts", None);
            return EXIT_CONNECT_FAILED;
        }
        Err(e) => {
            session_main::json_line("error", &format!("wall spec: {e}"), None);
            return EXIT_CONNECT_FAILED;
        }
    };

    let identity = match trust::load_or_create_identity() {
        Ok(i) => i,
        Err(e) => {
            session_main::json_line("error", &format!("client identity: {e:#}"), None);
            return EXIT_CONNECT_FAILED;
        }
    };

    // Spin up every tile's relay first, THEN its session: the handshake's data-plane
    // target derives from the dial port, so only the relay has to exist before connect.
    let mut tiles: Vec<Tile> = Vec::new();
    for (i, host) in spec.hosts.iter().enumerate() {
        let (dial_addr, dial_port) = match &host.wg {
            Some(wg) => {
                if let Err(e) = spawn_relay(host, wg) {
                    println!(
                        "{{\"tile\":{i},\"error\":{}}}",
                        json_string(&format!("{}: {e}", host.name))
                    );
                    continue;
                }
                punktfunk_core::client::WG_RELAY_MODE.store(true, Ordering::SeqCst);
                ("127.0.0.1".to_string(), wg.relay[0])
            }
            None => (host.addr.clone(), host.port),
        };
        let pin = trust::parse_hex32(&host.fp_hex);
        if pin.is_none() && host.wg.is_none() {
            println!(
                "{{\"tile\":{i},\"error\":{}}}",
                json_string(&format!("{}: 没有已钉住的指纹", host.name))
            );
            continue;
        }
        let params = SessionParams {
            host: dial_addr,
            port: dial_port,
            // The tile's request: the cell's pixel size at a wall-friendly 30 Hz. The
            // host renders no larger than asked, which is what makes N streams cheap.
            mode: Mode {
                width: host.width.max(2) & !1,
                height: host.height.max(2) & !1,
                refresh_hz: 30,
            },
            compositor: CompositorPref::Auto,
            gamepad: GamepadPref::Auto,
            bitrate_kbps: spec.bitrate_kbps,
            audio_channels: 2,
            audio_format: "opus".into(),
            preferred_codec: 0,
            exclude_codecs: 0,
            // 8-bit SDR only — a wall tile is small, and 10-bit/HDR would buy nothing.
            video_caps: 0,
            display_hdr: None,
            mic_enabled: false,
            echo_cancel: false,
            pad_haptics: false,
            pad_speaker: "off".into(),
            clipboard: false,
            audio: false,
            // No local cursor rendering in a wall tile — the host composites the pointer.
            cursor_forward: false,
            // Software on purpose: N hardware decoders would contend for one Vulkan
            // device, and the tile sizes keep the CPU cost modest. I420 output uploads
            // straight into the tile's streaming texture.
            decoder: "software".into(),
            launch: None,
            vulkan: None,
            pin,
            identity: identity.clone(),
            connect_timeout: Duration::from_secs(10),
            force_software: Arc::new(AtomicBool::new(false)),
            profile: None,
            stats_verbosity: trust::StatsVerbosity::Off,
            phase_lock: false,
            latch_grid: Arc::new(LatchGrid::default()),
            allow_software_av1: false,
            d3d11_cpu_readback: false,
        };
        tiles.push(Tile {
            handle: pf_client_core::session::start(params),
            addr: host.addr.clone(),
            port: host.port,
            wg_mode: host.wg.is_some(),
            connected: false,
            dead: false,
        });
    }
    if tiles.is_empty() {
        session_main::json_line("error", "no wall tile could be started", None);
        return EXIT_CONNECT_FAILED;
    }

    render_loop(tiles)
}

/// The SDL canvas loop: pump window events, drain every tile's event + frame channels,
/// upload new pictures, draw the grid. Runs at ~60 Hz; tiles with no picture yet render
/// as a dark cell so a connecting host is visible as a gap, not a hang.
fn render_loop(mut tiles: Vec<Tile>) -> u8 {
    let sdl = match sdl3::init() {
        Ok(s) => s,
        Err(e) => {
            session_main::json_line("error", &format!("SDL init: {e}"), None);
            return session_main::EXIT_PRESENTER_FAILED;
        }
    };
    let video = match sdl.video() {
        Ok(v) => v,
        Err(e) => {
            session_main::json_line("error", &format!("SDL video: {e}"), None);
            return session_main::EXIT_PRESENTER_FAILED;
        }
    };
    let mut builder = video.window("Punktfunk 屏幕墙", 1280, 720);
    builder.resizable().maximized();
    if let Some((x, y)) = session_main::window_pos() {
        builder.position(x, y);
    }
    let window = match builder.build() {
        Ok(w) => w,
        Err(e) => {
            session_main::json_line("error", &format!("window: {e}"), None);
            return session_main::EXIT_PRESENTER_FAILED;
        }
    };
    let mut canvas = window.into_canvas();
    let texture_creator = canvas.texture_creator();
    let mut events = match sdl.event_pump() {
        Ok(e) => e,
        Err(e) => {
            session_main::json_line("error", &format!("SDL events: {e}"), None);
            return session_main::EXIT_PRESENTER_FAILED;
        }
    };

    // One streaming texture per tile, (re)created when its stream's size changes.
    let mut textures: Vec<Option<(sdl3::render::Texture, u32, u32)>> =
        (0..tiles.len()).map(|_| None).collect();
    let mut announced_ready = false;
    let mut ever_connected = false;

    'running: loop {
        for event in events.poll_iter() {
            use sdl3::event::Event;
            use sdl3::keyboard::Keycode;
            match event {
                Event::Quit { .. } => break 'running,
                Event::KeyDown {
                    keycode: Some(Keycode::Escape),
                    ..
                } => break 'running,
                _ => {}
            }
        }

        // Tile events → stdout contract lines. A tile is dead once Failed/Ended lands.
        let mut live = 0;
        for (i, tile) in tiles.iter_mut().enumerate() {
            while let Ok(ev) = tile.handle.events.try_recv() {
                match ev {
                    SessionEvent::Connected {
                        connector,
                        fingerprint,
                        ..
                    } => {
                        tile.connected = true;
                        ever_connected = true;
                        // Learn what the Welcome taught us, like the single-session binary
                        // does: a WG tile's TLS fingerprint (its record was saved pin-less)
                        // and the host's display name (only replacing an empty/address-style
                        // stored name).
                        if tile.wg_mode {
                            trust::learn_fp_by_addr(&tile.addr, tile.port, &trust::hex(&fingerprint));
                        }
                        if let Some(name) = connector.host_name() {
                            trust::learn_name_by_addr(&tile.addr, tile.port, name);
                        }
                        println!("{{\"tile\":{i},\"ready\":true}}");
                        if !announced_ready {
                            announced_ready = true;
                            println!("{{\"ready\":true}}");
                        }
                    }
                    SessionEvent::Failed { msg, .. } => {
                        println!("{{\"tile\":{i},\"error\":{}}}", json_string(&msg));
                        tile.dead = true;
                    }
                    SessionEvent::Ended(reason) => {
                        let msg = reason.unwrap_or_else(|| "会话已结束".into());
                        println!("{{\"tile\":{i},\"ended\":{}}}", json_string(&msg));
                        tile.dead = true;
                    }
                    // A wall tile streams software-only — the fallback retry belongs to
                    // the single-session presenter; report and stop this tile.
                    SessionEvent::CodecFallback { msg, .. } => {
                        println!("{{\"tile\":{i},\"error\":{}}}", json_string(&msg));
                        tile.dead = true;
                    }
                    _ => {}
                }
            }
            if !tile.dead {
                live += 1;
            }
        }
        if live == 0 {
            break 'running;
        }

        // Frames: drain each channel to its NEWEST picture, upload, draw.
        let (ww, wh) = canvas.window().size();
        let n = tiles.len();
        let (cols, rows) = grid_dims(n);
        let cell_w = ww / cols as u32;
        let cell_h = wh / rows as u32;
        canvas.set_draw_color(sdl3::pixels::Color::RGB(12, 12, 14));
        canvas.clear();
        for (i, tile) in tiles.iter_mut().enumerate() {
            let mut newest = None;
            while let Ok(frame) = tile.handle.frames.try_recv() {
                newest = Some(frame);
            }
            if let Some(frame) = newest {
                if let DecodedImage::Cpu(planar) = frame.image {
                    let (w, h) = (planar.width, planar.height);
                    let recreate = textures[i]
                        .as_ref()
                        .is_none_or(|(_, tw, th)| *tw != w || *th != h);
                    if recreate {
                        textures[i] = texture_creator
                            .create_texture_streaming(sdl3::pixels::PixelFormat::IYUV, w, h)
                            .map(|t| (t, w, h))
                            .ok();
                    }
                    if let Some((tex, _, _)) = textures[i].as_mut() {
                        let (cw, ch) = planar.plane_dims(1);
                        let _ = tex.update_yuv(
                            None,
                            planar.plane(0),
                            w as usize,
                            planar.plane(1),
                            cw as usize,
                            planar.plane(2),
                            cw as usize,
                        );
                        let _ = ch;
                    }
                }
            }
            if let Some((tex, tw, th)) = textures[i].as_ref() {
                // Letterbox the picture inside its cell, centered.
                let (cx, cy) = (
                    (i % cols) as u32 * cell_w,
                    (i / cols) as u32 * cell_h,
                );
                let scale = (cell_w as f32 / *tw as f32).min(cell_h as f32 / *th as f32);
                let (dw, dh) = ((*tw as f32 * scale) as u32, (*th as f32 * scale) as u32);
                let (dx, dy) = (
                    cx + (cell_w - dw) / 2,
                    cy + (cell_h - dh) / 2,
                );
                let _ = canvas.copy(
                    tex,
                    None,
                    Some(sdl3::render::FRect::new(
                        dx as f32,
                        dy as f32,
                        dw as f32,
                        dh as f32,
                    )),
                );
            }
        }
        canvas.present();
        std::thread::sleep(Duration::from_millis(8));
    }

    for tile in &tiles {
        tile.handle.stop.store(true, Ordering::SeqCst);
    }
    session_main::json_line("ended", "屏幕墙已结束", None);
    if ever_connected {
        0
    } else {
        EXIT_CONNECT_FAILED
    }
}

/// Nearly-square grid for N tiles (same rule as the shell's multi-window wall).
fn grid_dims(n: usize) -> (usize, usize) {
    let cols = (n as f64).sqrt().ceil() as usize;
    (cols.max(1), n.div_ceil(cols.max(1)))
}

/// Minimal JSON string literal escaping for the tile `ended` line (the reason is a
/// host-supplied sentence).
fn json_string(s: &str) -> String {
    let escaped: String = s
        .chars()
        .flat_map(|c| match c {
            '"' => vec!['\\', '"'],
            '\\' => vec!['\\', '\\'],
            '\n' => vec!['\\', 'n'],
            c if (c as u32) < 0x20 => vec![' '],
            c => vec![c],
        })
        .collect();
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::{grid_dims, json_string};

    #[test]
    fn the_grid_stays_nearly_square() {
        assert_eq!(grid_dims(1), (1, 1));
        assert_eq!(grid_dims(2), (2, 1));
        assert_eq!(grid_dims(4), (2, 2));
        assert_eq!(grid_dims(5), (3, 2));
    }

    #[test]
    fn json_string_escapes() {
        assert_eq!(json_string("a\"b\nc"), "\"a\\\"b\\nc\"");
    }
}
