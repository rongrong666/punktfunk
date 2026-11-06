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
//! per tile outcome, `command_result`/`command_error` per exec request, and one
//! `{"ended": …}` when the wall itself closes. With the spec's
//! `input` routing on: `{"control":"broadcast"}` once at startup in broadcast mode, and in
//! single mode `{"tile":N,"control":true}` when a tile becomes the control target plus
//! `{"control":"off"}` when Esc drops the selection. Exit codes are the session binary's:
//! 0 clean, 2 nothing ever connected.
//!
//! `--wall-frames <prefix>` switches the wall to EMBEDDED mode (see `wall_frames.rs`): no
//! SDL window, each tile's frames go to a named shared-memory mapping, and input arrives as
//! JSON lines on stdin — built so the partner app (k3) renders the wall inside its own
//! desktop window. Tile startup (relays, sessions) is shared with the windowed wall
//! ([`spawn_tile`]); only the presentation/input loop differs.

#![cfg(any(target_os = "linux", windows))]

use crate::session_main::{self, EXIT_CONNECT_FAILED};
use pf_client_core::session::{LatchGrid, SessionEvent, SessionHandle, SessionParams};
use pf_client_core::trust;
use pf_client_core::video::DecodedImage;
use yunhuan_core::client::NativeClient;
use yunhuan_core::config::{CompositorPref, GamepadPref, Mode};
use yunhuan_core::input::{InputEvent, InputKind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// One host entry in the wall spec. `fp_hex` is empty for WG hosts (the tunnel handshake
/// authenticates; the fingerprint is not needed). `wg` carries the relay credentials plus
/// the consecutive loopback pair THIS tile's relay binds — allocated by the shell per tile
/// (`orchestrate::alloc_relay_pair` with the batch's used list), never probed here.
/// `pub(crate)`: the embedded wall (`wall_frames`) re-reads it to respawn a tile on the
/// stdin `open` verb.
#[derive(serde::Deserialize)]
pub(crate) struct WallHost {
    name: String,
    addr: String,
    port: u16,
    #[serde(default)]
    fp_hex: String,
    wg: Option<WallWg>,
    /// The stream resolution to request for this tile (the shell's grid cell, evened) —
    /// asking for the tile's real size is what keeps N software decodes and the uplink
    /// bandwidth cheap. `pub(crate)`: the embedded wall sizes the tile's shared-memory
    /// mapping from it (a capacity hint — the admitted mode can differ).
    pub(crate) width: u32,
    pub(crate) height: u32,
}

#[derive(serde::Deserialize)]
struct WallWg {
    server_pub: String,
    client_key: String,
    /// [QUIC, DATA] — consecutive, enforced here (the core handshake derives DATA as
    /// QUIC+1; see `yunhuan_core::client::WG_RELAY_MODE`).
    relay: [u16; 2],
}

#[derive(serde::Deserialize)]
pub(crate) struct WallSpec {
    /// Per-tile bitrate ceiling (the shell resolves it from the user's setting).
    #[serde(default = "default_bitrate")]
    pub(crate) bitrate_kbps: u32,
    /// Per-tile frame-rate request. Default 30; a preview wall reads fine at 15 and decodes
    /// for roughly half the CPU. Out-of-range values degrade to 30 with a warning — a typo
    /// must not produce a nonsense mode request.
    #[serde(default = "default_fps")]
    pub(crate) fps: u32,
    /// Low-power mode (the performance preset): preview tiles ask for H.264 (single-threaded
    /// openh264 is far cheaper than AV1 at wall frame rates) and each rav1d instance is
    /// capped at 2 worker threads instead of claiming the whole machine.
    #[serde(default)]
    pub(crate) low_power: bool,
    /// Input routing: "off" (preview only, the default) | "single" (left-click picks one
    /// control target) | "broadcast" (every gesture lands on every live tile). Unknown
    /// values degrade to off — a typo must not turn a wall into an unintended broadcast.
    #[serde(default)]
    input: String,
    pub(crate) hosts: Vec<WallHost>,
}

/// How operator input routes into the wall (the spec's `input` field).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum InputMode {
    /// Preview only: Esc / window close exit, nothing is forwarded.
    Off,
    /// Left-click selects ONE control target; keys/pointer go to it alone, Esc deselects
    /// (and only exits the wall when nothing is selected).
    Single,
    /// Every gesture broadcasts to every live tile; the hovered tile supplies the pointer's
    /// coordinate space. Esc still exits.
    Broadcast,
}

impl InputMode {
    fn parse(s: &str) -> Self {
        match s {
            "" | "off" => Self::Off,
            "single" => Self::Single,
            "broadcast" => Self::Broadcast,
            other => {
                tracing::warn!("wall input mode {other:?} unknown — treating as off");
                Self::Off
            }
        }
    }
}

fn default_bitrate() -> u32 {
    6_000
}

fn default_fps() -> u32 {
    30
}

/// The spec's fps, sanity-clamped: 1–120 is requestable (the host caps sub-24 requests at
/// its EDID floor — the GUI wall's 5/10/15 picker rides the same path), anything else is a
/// typo and falls back to the default.
pub(crate) fn validated_fps(v: u32) -> u32 {
    if (1..=120).contains(&v) {
        v
    } else {
        tracing::warn!("wall fps {v} out of range (1..=120) — using 30");
        30
    }
}

/// Start one tile's in-process WG relay on its own loopback pair. Mirrors the single-
/// session block in `session_main::run`, but per tile and with the pair already chosen.
///
/// Returns the stop flag + thread handle: the embedded wall's `close` verb tears a tile's
/// relay down (releasing the loopback pair so the tile's later `open` can rebind the SAME
/// spec-assigned ports) without exiting the process, which `run_client`'s never-stop
/// semantics cannot do.
fn spawn_relay(host: &WallHost, wg: &WallWg) -> Result<(Arc<AtomicBool>, std::thread::JoinHandle<()>), String> {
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
            retarget: None,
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
    let stop = Arc::new(AtomicBool::new(false));
    let stop_w = stop.clone();
    let thread = std::thread::Builder::new()
        .name(format!("wg-relay-{lq}"))
        .spawn(move || {
            if let Err(e) = pf_wgtunnel::client::run_client_stoppable(cfg, stop_w) {
                tracing::error!("wg relay {lq}: {e:#}");
            }
        })
        .map_err(|e| format!("relay thread: {e}"))?;
    Ok((stop, thread))
}

/// One tile's live state: the session handle plus flags the render loop maintains.
/// `pub(crate)` fields: the embedded-mode loop (`wall_frames.rs`) drives the same struct.
pub(crate) struct Tile {
    pub(crate) handle: SessionHandle,
    /// The host's REAL address (not the loopback relay) — what the trust store keys on when
    /// the Connected event teaches us its fingerprint / display name.
    addr: String,
    port: u16,
    wg_mode: bool,
    /// The in-process WG relay's stop flag + thread (WG tiles only). The embedded wall's
    /// `close`/`open` verbs stop + join it so the tile's loopback pair is verifiably free
    /// before the same spec-assigned pair is rebound; the windowed wall never touches it
    /// (the relay dies with the process).
    pub(crate) relay_stop: Option<Arc<AtomicBool>>,
    pub(crate) relay_thread: Option<std::thread::JoinHandle<()>>,
    /// The input channel, stored when Connected lands — `send_input` is how the wall's
    /// single/broadcast control reaches this host.
    pub(crate) connector: Option<Arc<NativeClient>>,
    connected: bool,
    pub(crate) dead: bool,
}

/// Run the wall. Blocks until the window closes (windowed mode) / stdin closes or every
/// tile has ended (embedded `--wall-frames` mode); returns the process exit code.
pub(crate) fn run(spec_path: &str, frames_prefix: Option<String>) -> u8 {
    // Embedded mode is implemented on Windows only — fail loudly elsewhere rather than
    // pretending a windowed wall is what the caller asked for.
    if frames_prefix.is_some() && !cfg!(windows) {
        session_main::json_line("error", "wall-frames unsupported on this platform", None);
        return EXIT_CONNECT_FAILED;
    }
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

    match frames_prefix {
        // Embedded: headless, frames to shared memory, input from stdin (including the
        // close/open tile verbs, which is why it owns the spec + identity). The spec's
        // `input` routing is ignored — k3 decides where each gesture lands.
        Some(prefix) => crate::wall_frames::run(spec, identity, &prefix),
        None => {
            let tiles = spawn_tiles(&spec, &identity);
            if tiles.is_empty() {
                session_main::json_line("error", "no wall tile could be started", None);
                return EXIT_CONNECT_FAILED;
            }
            render_loop(tiles, InputMode::parse(&spec.input))
        }
    }
}

/// Relay + session startup for ONE spec host — the unit the embedded wall's stdin `open`
/// verb re-runs to respawn a tile. Errors come back with the host name attached; the caller
/// prints the `{"tile":i,"error":…}` line.
pub(crate) fn spawn_tile(
    host: &WallHost,
    bitrate_kbps: u32,
    fps: u32,
    identity: &(String, String),
    low_power: bool,
) -> Result<Tile, String> {
    // Every wall tile caps rav1d at 2 workers — N tiles never claim N×cores (the
    // n_fc ≥ 2 correctness floor is preserved). Low power additionally swaps the codec
    // preference to cheap single-threaded H.264.
    pf_client_core::set_wall_decode_threads(2);
    // Spin up the tile's relay first, THEN its session: the handshake's data-plane
    // target derives from the dial port, so only the relay has to exist before connect.
    let (dial_addr, dial_port, relay) = match &host.wg {
        Some(wg) => {
            let (stop, thread) = spawn_relay(host, wg).map_err(|e| format!("{}: {e}", host.name))?;
            yunhuan_core::client::WG_RELAY_MODE.store(true, Ordering::SeqCst);
            ("127.0.0.1".to_string(), wg.relay[0], Some((stop, thread)))
        }
        None => (host.addr.clone(), host.port, None),
    };
    let pin = trust::parse_hex32(&host.fp_hex);
    if pin.is_none() && host.wg.is_none() {
        // A relay already started for a host we refuse to dial would hold its ports —
        // unwind it before failing.
        if let Some((stop, thread)) = relay {
            stop.store(true, Ordering::SeqCst);
            let _ = thread.join();
        }
        return Err(format!("{}: 没有已钉住的指纹", host.name));
    }
    let (relay_stop, relay_thread) = match relay {
        Some((s, t)) => (Some(s), Some(t)),
        None => (None, None),
    };
    let params = SessionParams {
        host: dial_addr,
        port: dial_port,
        // The tile's request: the spec's resolution at the wall's frame rate (30 Hz
        // default, lower saves decode CPU). The host renders no larger than asked,
        // which is what makes N streams cheap.
        mode: Mode {
            width: host.width.max(2) & !1,
            height: host.height.max(2) & !1,
            refresh_hz: fps,
        },
        compositor: CompositorPref::Auto,
        gamepad: GamepadPref::Auto,
        bitrate_kbps,
        audio_channels: 2,
        audio_format: "opus".into(),
        preferred_codec: if low_power { yunhuan_core::quic::CODEC_H264 } else { 0 },
        exclude_codecs: 0,
        // 8-bit SDR only — a wall tile is small, and 10-bit/HDR would buy nothing.
        video_caps: 0,
        display_hdr: None,
        mic_enabled: false,
        echo_cancel: false,
        pad_haptics: false,
        pad_speaker: "off".into(),
        clipboard: false,
        // The wall's tiles stream as before (burst): paced delivery is a per-host setting
        // the wall's ad-hoc targets don't carry.
        delivery: None,
        relay: Default::default(),
        record_addr: None,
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
    };
    Ok(Tile {
        handle: pf_client_core::session::start(params),
        addr: host.addr.clone(),
        port: host.port,
        wg_mode: host.wg.is_some(),
        relay_stop,
        relay_thread,
        connector: None,
        connected: false,
        dead: false,
    })
}

/// Relay + session startup for every spec host — the windowed wall's front half (the
/// embedded wall spawns per-slot itself, keeping host indices aligned for `open`). A tile
/// whose relay or pin check fails is reported on stdout and skipped, never fatal to the
/// batch.
fn spawn_tiles(spec: &WallSpec, identity: &(String, String)) -> Vec<Tile> {
    let mut tiles: Vec<Tile> = Vec::new();
    for (i, host) in spec.hosts.iter().enumerate() {
        match spawn_tile(host, spec.bitrate_kbps, validated_fps(spec.fps), identity, spec.low_power) {
            Ok(tile) => tiles.push(tile),
            Err(e) => println!("{{\"tile\":{i},\"error\":{}}}", json_string(&e)),
        }
    }
    tiles
}

/// The SDL canvas loop: pump window events, drain every tile's event + frame channels,
/// upload new pictures, draw the grid. Runs at ~60 Hz; tiles with no picture yet render
/// as a dark cell so a connecting host is visible as a gap, not a hang.
///
/// `mode` routes operator input (see [`InputMode`]): single selects one tile per left-click
/// and prints the control contract lines; broadcast mirrors every gesture onto all live
/// tiles, with the hovered tile supplying the pointer's coordinate space.
fn render_loop(mut tiles: Vec<Tile>, mode: InputMode) -> u8 {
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
    let mut builder = video.window("电鳗云电脑 屏幕墙", 1280, 720);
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
    // single mode's control target; broadcast announces itself once at startup.
    let mut selected: Option<usize> = None;
    if mode == InputMode::Broadcast {
        println!("{{\"control\":\"broadcast\"}}");
    }
    // Keyboard grab state: held while single mode has a selection, or broadcast is focused —
    // so Alt+Tab & friends reach the host(s) instead of the local shell. Released on
    // deselect and before exit.
    let mut focused = true;
    let mut grabbed = false;

    'running: loop {
        // The window size heads the loop so input mapping and this frame's rendering share
        // the exact same layout inputs.
        let (ww, wh) = canvas.window().size();
        let n = tiles.len();
        for event in events.poll_iter() {
            use sdl3::event::Event;
            use sdl3::keyboard::Keycode;
            let frame_size = |i: usize| textures[i].as_ref().map(|(_, w, h)| (*w, *h));
            match event {
                Event::Quit { .. } => break 'running,
                Event::KeyDown {
                    keycode: Some(Keycode::Escape),
                    ..
                } => {
                    // Esc is always local: it backs out of the single-mode selection first,
                    // and only exits the wall when nothing is selected.
                    if mode == InputMode::Single && selected.take().is_some() {
                        println!("{{\"control\":\"off\"}}");
                    } else {
                        break 'running;
                    }
                }
                Event::KeyDown {
                    scancode: Some(sc), ..
                } => {
                    // Positional VKs (layout-independent), like the presenter sends; a key
                    // the wire contract doesn't cover is dropped, not guessed.
                    if let Some(vk) = pf_presenter::keymap_sdl::scancode_to_vk(sc) {
                        send_routed(&tiles, mode, selected, InputKind::KeyDown, vk as u32, 0, 0, 0);
                    }
                }
                Event::KeyUp {
                    scancode: Some(sc), ..
                } => {
                    if let Some(vk) = pf_presenter::keymap_sdl::scancode_to_vk(sc) {
                        send_routed(&tiles, mode, selected, InputKind::KeyUp, vk as u32, 0, 0, 0);
                    }
                }
                Event::MouseMotion { x, y, .. } => match mode {
                    InputMode::Single => {
                        // Movement maps through the SELECTED tile's frame, wherever the
                        // pointer is — a drag keeps flowing to its target.
                        if let Some(i) = selected {
                            if let Some((fw, fh)) = frame_size(i) {
                                if let Some((fx, fy)) = point_to_frame(x, y, i, n, ww, wh, fw, fh) {
                                    send_ev(&tiles[i], InputKind::MouseMoveAbs, 0, fx, fy, move_flags(fw, fh));
                                }
                            }
                        }
                    }
                    InputMode::Broadcast => {
                        // Hover picks the coordinate space: map through the tile under the
                        // pointer, then send that frame-relative point to every live tile —
                        // each host normalizes against its own screen via the fw/fh packed
                        // into flags, so mixed resolutions each map their own.
                        if let Some(i) = tile_at(x, y, n, ww, wh) {
                            if let Some((fw, fh)) = frame_size(i) {
                                if let Some((fx, fy)) = point_to_frame(x, y, i, n, ww, wh, fw, fh) {
                                    for tile in &tiles {
                                        send_ev(tile, InputKind::MouseMoveAbs, 0, fx, fy, move_flags(fw, fh));
                                    }
                                }
                            }
                        }
                    }
                    InputMode::Off => {}
                },
                Event::MouseButtonDown { mouse_btn, x, y, .. } => {
                    let Some(code) = wire_button(mouse_btn) else {
                        continue;
                    };
                    if mode == InputMode::Single && mouse_btn == sdl3::mouse::MouseButton::Left {
                        // Left-click picks the control target — only when it lands on actual
                        // content, so the letterbox bars never change the selection — and the
                        // press itself lands on the freshly selected tile (its release
                        // follows through the normal routed path).
                        if let Some(i) = tile_at(x, y, n, ww, wh) {
                            if let Some((fw, fh)) = frame_size(i) {
                                if point_to_frame(x, y, i, n, ww, wh, fw, fh).is_some() {
                                    if selected != Some(i) {
                                        selected = Some(i);
                                        println!("{{\"tile\":{i},\"control\":true}}");
                                    }
                                    send_ev(&tiles[i], InputKind::MouseButtonDown, code, 0, 0, 0);
                                }
                            }
                        }
                    } else {
                        send_routed(&tiles, mode, selected, InputKind::MouseButtonDown, code, 0, 0, 0);
                    }
                }
                Event::MouseButtonUp { mouse_btn, .. } => {
                    if let Some(code) = wire_button(mouse_btn) {
                        send_routed(&tiles, mode, selected, InputKind::MouseButtonUp, code, 0, 0, 0);
                    }
                }
                Event::MouseWheel { x, y, direction, .. } => {
                    // WHEEL_DELTA units (120 = one notch), positive = up / right, code 0
                    // vertical / 1 horizontal — the group-control vocabulary. A "flipped"
                    // (natural scrolling) direction negates.
                    let unit = if matches!(direction, sdl3::mouse::MouseWheelDirection::Flipped) {
                        -120.0
                    } else {
                        120.0
                    };
                    if y != 0.0 {
                        send_routed(&tiles, mode, selected, InputKind::MouseScroll, 0, (y * unit) as i32, 0, 0);
                    }
                    if x != 0.0 {
                        send_routed(&tiles, mode, selected, InputKind::MouseScroll, 1, (x * unit) as i32, 0, 0);
                    }
                }
                Event::Window { win_event, .. } => match win_event {
                    sdl3::event::WindowEvent::FocusGained => focused = true,
                    sdl3::event::WindowEvent::FocusLost => focused = false,
                    _ => {}
                },
                _ => {}
            }
        }

        // Re-assert the keyboard grab the current control state wants.
        let want_grab = match mode {
            InputMode::Single => selected.is_some(),
            InputMode::Broadcast => focused,
            InputMode::Off => false,
        };
        if grabbed != want_grab {
            canvas.window_mut().set_keyboard_grab(want_grab);
            grabbed = want_grab;
        }

        // Tile events → stdout contract lines. A tile is dead once Failed/Ended lands.
        let mut live = 0;
        for (i, tile) in tiles.iter_mut().enumerate() {
            while let Ok(ev) = tile.handle.events.try_recv() {
                on_tile_event(tile, i, ev, &mut ever_connected, &mut announced_ready);
            }
            if !tile.dead {
                live += 1;
            }
        }
        if live == 0 {
            break 'running;
        }

        // Frames: drain each channel to its NEWEST picture, upload, draw. (ww, wh) and n
        // come from the loop head — the same values input mapping used this iteration.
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
                // Letterbox the picture inside its cell, centered — `cell_content` is the
                // same layout the input hit-mapping reads, so a click always lands where
                // the picture is.
                if let Some((dx, dy, dw, dh)) = cell_content(i, n, ww, wh, *tw, *th) {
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
            // The single-mode selection highlight: a bright ~3px border around the tile's
            // content (its cell until the first frame lands).
            if mode == InputMode::Single && selected == Some(i) {
                let (bx, by, bw, bh) = match textures[i].as_ref() {
                    Some((_, tw, th)) => cell_content(i, n, ww, wh, *tw, *th)
                        .unwrap_or(((i % cols) as u32 * cell_w, (i / cols) as u32 * cell_h, cell_w, cell_h)),
                    None => ((i % cols) as u32 * cell_w, (i / cols) as u32 * cell_h, cell_w, cell_h),
                };
                canvas.set_draw_color(sdl3::pixels::Color::RGB(80, 200, 255));
                let t = 3.0;
                let (x, y, w, h) = (bx as f32, by as f32, bw as f32, bh as f32);
                let _ = canvas.fill_rects(&[
                    sdl3::render::FRect::new(x, y, w, t),
                    sdl3::render::FRect::new(x, y + h - t, w, t),
                    sdl3::render::FRect::new(x, y + t, t, h - 2.0 * t),
                    sdl3::render::FRect::new(x + w - t, y + t, t, h - 2.0 * t),
                ]);
            }
        }
        canvas.present();
        std::thread::sleep(Duration::from_millis(8));
    }

    // Drop the keyboard grab before the window goes away (the grab would die with it, but
    // the contract is to release on exit, not to leak it to the window teardown).
    if grabbed {
        canvas.window_mut().set_keyboard_grab(false);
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

/// Fold one tile event into the stdout contract lines + tile flags — THE SessionEvent
/// handling, shared by the windowed and embedded loops (ready/error/ended lines, trust
/// learning, the input-connector hand-off). Sets `ever_connected` and prints the one-shot
/// global `{"ready":true}` on the first connect.
pub(crate) fn on_tile_event(
    tile: &mut Tile,
    i: usize,
    ev: SessionEvent,
    ever_connected: &mut bool,
    announced_ready: &mut bool,
) {
    match ev {
        SessionEvent::Connected {
            connector,
            fingerprint,
            ..
        } => {
            tile.connected = true;
            *ever_connected = true;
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
            // The input channel for single/broadcast control.
            tile.connector = Some(connector);
            println!("{{\"tile\":{i},\"ready\":true}}");
            if !*announced_ready {
                *announced_ready = true;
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

/// Nearly-square grid for N tiles (same rule as the shell's multi-window wall).
fn grid_dims(n: usize) -> (usize, usize) {
    let cols = (n as f64).sqrt().ceil() as usize;
    (cols.max(1), n.div_ceil(cols.max(1)))
}

/// Tile `i`'s letterboxed content rect (dx, dy, dw, dh) inside the `ww`×`wh` window, given
/// its frame size — THE layout computation, shared by rendering and input hit-mapping so the
/// two can never drift apart. None for a zero-size frame (nothing drawn, nothing to hit).
fn cell_content(i: usize, n: usize, ww: u32, wh: u32, fw: u32, fh: u32) -> Option<(u32, u32, u32, u32)> {
    if fw == 0 || fh == 0 {
        return None;
    }
    let (cols, rows) = grid_dims(n);
    let (cell_w, cell_h) = (ww / cols as u32, wh / rows as u32);
    if cell_w == 0 || cell_h == 0 {
        return None;
    }
    let scale = (cell_w as f32 / fw as f32).min(cell_h as f32 / fh as f32);
    let (dw, dh) = ((fw as f32 * scale) as u32, (fh as f32 * scale) as u32);
    let (cx, cy) = ((i % cols) as u32 * cell_w, (i / cols) as u32 * cell_h);
    Some((cx + (cell_w - dw) / 2, cy + (cell_h - dh) / 2, dw, dh))
}

/// Which tile's grid CELL holds window point (px, py) — letterbox bars included; the last
/// row's empty cells (n not a multiple of the column count) belong to no tile.
fn tile_at(px: f32, py: f32, n: usize, ww: u32, wh: u32) -> Option<usize> {
    if px < 0.0 || py < 0.0 {
        return None;
    }
    let (cols, rows) = grid_dims(n);
    let (cell_w, cell_h) = (ww / cols as u32, wh / rows as u32);
    if cell_w == 0 || cell_h == 0 {
        return None;
    }
    let (cx, cy) = ((px as u32 / cell_w) as usize, (py as u32 / cell_h) as usize);
    if cx >= cols || cy >= rows {
        return None;
    }
    let i = cy * cols + cx;
    (i < n).then_some(i)
}

/// Map a window point onto tile `i`'s frame pixels. None in the cell's letterbox bars (or
/// off the content): black is not content, and a gesture there has no host coordinate to
/// carry. In-content points clamp into [0, fw]×[0, fh] — the host normalizes x/w, y/h onto
/// its own screen, so the frame edge landing exactly on fw/fh is intended.
fn point_to_frame(
    px: f32,
    py: f32,
    i: usize,
    n: usize,
    ww: u32,
    wh: u32,
    fw: u32,
    fh: u32,
) -> Option<(i32, i32)> {
    let (dx, dy, dw, dh) = cell_content(i, n, ww, wh, fw, fh)?;
    let (rx, ry) = (px - dx as f32, py - dy as f32);
    if rx < 0.0 || ry < 0.0 || rx >= dw as f32 || ry >= dh as f32 {
        return None;
    }
    let fx = (rx * fw as f32 / dw as f32).round().clamp(0.0, fw as f32) as i32;
    let fy = (ry * fh as f32 / dh as f32).round().clamp(0.0, fh as f32) as i32;
    Some((fx, fy))
}

/// Queue one input event onto a tile's host. Silently dropped when the tile is dead or has
/// no connector yet (still connecting) — and a failed send is ignored like the GUI's group
/// control does: one wedged host must not stall the wall.
pub(crate) fn send_ev(tile: &Tile, kind: InputKind, code: u32, x: i32, y: i32, flags: u32) {
    if tile.dead {
        return;
    }
    if let Some(connector) = &tile.connector {
        let _ = connector.send_input(&InputEvent {
            kind,
            _pad: [0; 3],
            code,
            x,
            y,
            flags,
        });
    }
}

/// Route a non-positional event (key / button / wheel) per the input mode: the single-mode
/// selection, or every live tile in broadcast.
fn send_routed(
    tiles: &[Tile],
    mode: InputMode,
    selected: Option<usize>,
    kind: InputKind,
    code: u32,
    x: i32,
    y: i32,
    flags: u32,
) {
    match mode {
        InputMode::Off => {}
        InputMode::Single => {
            if let Some(tile) = selected.and_then(|i| tiles.get(i)) {
                send_ev(tile, kind, code, x, y, flags);
            }
        }
        InputMode::Broadcast => {
            for tile in tiles {
                send_ev(tile, kind, code, x, y, flags);
            }
        }
    }
}

/// SDL mouse button → the wire's button id (1 left, 2 middle, 3 right — the vocabulary
/// `pf-presenter` and the GUI's group control both send). X1/X2 have no wire id.
fn wire_button(btn: sdl3::mouse::MouseButton) -> Option<u32> {
    use sdl3::mouse::MouseButton as B;
    match btn {
        B::Left => Some(1),
        B::Middle => Some(2),
        B::Right => Some(3),
        _ => None,
    }
}

/// `MouseMoveAbs`'s flags: the frame extent packed as `(fw << 16) | fh`. The host
/// normalizes x/w, y/h against it — that is what makes one broadcast point land correctly
/// on N hosts of different resolutions.
pub(crate) fn move_flags(fw: u32, fh: u32) -> u32 {
    ((fw & 0xffff) << 16) | (fh & 0xffff)
}

/// Minimal JSON string literal escaping for the tile `ended` line (the reason is a
/// host-supplied sentence).
pub(crate) fn json_string(s: &str) -> String {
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
    use super::{InputMode, cell_content, grid_dims, json_string, move_flags, point_to_frame, tile_at, validated_fps};

    /// The spec's fps rides per tile; a typo degrades to the 30 Hz default rather than a
    /// nonsense mode request.
    #[test]
    fn wall_fps_validates() {
        assert_eq!(validated_fps(30), 30);
        assert_eq!(validated_fps(15), 15);
        assert_eq!(validated_fps(1), 1);
        assert_eq!(validated_fps(120), 120);
        for bad in [0, 121, u32::MAX] {
            assert_eq!(validated_fps(bad), 30, "fps {bad}");
        }
    }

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

    #[test]
    fn input_mode_parsing_degrades_to_off() {
        assert_eq!(InputMode::parse(""), InputMode::Off);
        assert_eq!(InputMode::parse("off"), InputMode::Off);
        assert_eq!(InputMode::parse("single"), InputMode::Single);
        assert_eq!(InputMode::parse("broadcast"), InputMode::Broadcast);
        assert_eq!(InputMode::parse("everything"), InputMode::Off);
    }

    #[test]
    fn tile_hit_testing_covers_the_grid() {
        // 4 tiles in a 1280×720 window: a 2×2 grid of 640×360 cells.
        assert_eq!(tile_at(0.0, 0.0, 4, 1280, 720), Some(0));
        assert_eq!(tile_at(639.9, 359.9, 4, 1280, 720), Some(0));
        assert_eq!(tile_at(640.0, 0.0, 4, 1280, 720), Some(1));
        assert_eq!(tile_at(0.0, 360.0, 4, 1280, 720), Some(2));
        assert_eq!(tile_at(1279.9, 719.9, 4, 1280, 720), Some(3));
        // Off the window / off the tiled area.
        assert_eq!(tile_at(1280.0, 0.0, 4, 1280, 720), None);
        assert_eq!(tile_at(0.0, 720.0, 4, 1280, 720), None);
        assert_eq!(tile_at(-1.0, 10.0, 4, 1280, 720), None);
        // 5 tiles → 3 cols × 2 rows: the last row's third cell holds no tile.
        assert_eq!(tile_at(1000.0, 500.0, 5, 1280, 720), None);
        assert_eq!(tile_at(1000.0, 500.0, 6, 1280, 720), Some(5));
    }

    #[test]
    fn frame_mapping_fills_a_same_aspect_cell() {
        // Tile 0 of 4 in 1280×720 (cell 640×360), frame 1920×1080 — same 16:9 aspect, so
        // the content IS the cell, scaled 3×.
        assert_eq!(cell_content(0, 4, 1280, 720, 1920, 1080), Some((0, 0, 640, 360)));
        assert_eq!(point_to_frame(0.0, 0.0, 0, 4, 1280, 720, 1920, 1080), Some((0, 0)));
        assert_eq!(point_to_frame(320.0, 180.0, 0, 4, 1280, 720, 1920, 1080), Some((960, 540)));
        assert_eq!(point_to_frame(639.0, 359.0, 0, 4, 1280, 720, 1920, 1080), Some((1917, 1077)));
        // Just past the content's far edge is already the next cell / black.
        assert_eq!(point_to_frame(640.0, 180.0, 0, 4, 1280, 720, 1920, 1080), None);
    }

    #[test]
    fn frame_mapping_letterbox_bars_miss() {
        // A square 360×360 frame in tile 0's wide 640×360 cell: content centered at
        // (140, 0) with 140px side bars.
        assert_eq!(cell_content(0, 4, 1280, 720, 360, 360), Some((140, 0, 360, 360)));
        assert_eq!(point_to_frame(139.9, 100.0, 0, 4, 1280, 720, 360, 360), None); // left bar
        assert_eq!(point_to_frame(140.0, 100.0, 0, 4, 1280, 720, 360, 360), Some((0, 100)));
        assert_eq!(point_to_frame(499.4, 100.0, 0, 4, 1280, 720, 360, 360), Some((359, 100)));
        assert_eq!(point_to_frame(500.0, 100.0, 0, 4, 1280, 720, 360, 360), None); // right bar
        // The far edge rounds up and clamps to the frame extent (host maps x/w → 1.0).
        assert_eq!(point_to_frame(499.9, 100.0, 0, 4, 1280, 720, 360, 360), Some((360, 100)));
        // A tile with no frame yet has nothing to hit.
        assert_eq!(point_to_frame(10.0, 10.0, 0, 4, 1280, 720, 0, 0), None);
    }

    #[test]
    fn move_flags_pack_the_frame_extent() {
        assert_eq!(move_flags(1920, 1080), (1920 << 16) | 1080);
        assert_eq!(move_flags(640, 360), (640 << 16) | 360);
    }
}
