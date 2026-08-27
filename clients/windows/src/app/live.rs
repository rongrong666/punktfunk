//! In-process preview streams for the hosts grid: the screen wall WITHOUT its own window.
//! Each connectable saved host gets a small software-decoded session inside THIS process
//! (no spawned `punktfunk-session`); its newest frame lands in [`LiveTile::latest`] as BGRA,
//! and the tile's `animated_canvas` draws it — the grid cell IS the wall tile.
//!
//! Per tile: an optional stoppable WG relay (loopback pair from the batch allocation, so two
//! tiles never grab the same ports), one `session::start`, and two pump threads (events →
//! status, frames → convert+store). Conversion is the same `csc_rows` coefficients every
//! rung uses, run scalar — at preview sizes (≤ 640×360) that is a few hundred K-pixels per
//! frame, cheap next to the decode itself.
//!
//! Everything stops without process exit: the tile's `stop` flag unwinds the session pump,
//! the pumps, and (via `run_client_stoppable`) the relay, releasing its ports for the next
//! wall.

use pf_client_core::session::{LatchGrid, SessionEvent, SessionHandle, SessionParams};
use pf_client_core::trust;
use pf_client_core::video::{DecodedImage, csc_rows};
use punktfunk_core::config::{CompositorPref, GamepadPref, Mode};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows_reactor::*;

/// One decoded frame converted to tightly-packed opaque BGRA (what D2D's `create_bitmap`
/// wants; alpha pinned to 255, so premultiplied == straight).
pub(crate) struct Bgra {
    pub(crate) pixels: Vec<u8>,
    pub(crate) width: u32,
    pub(crate) height: u32,
}

/// One live preview tile: the session handle plus the slots its pumps and the canvas draw
/// callback communicate through.
pub(crate) struct LiveTile {
    pub(crate) name: String,
    /// The saved record's stable id (`KnownHost::id`, else addr:port) — the grid maps a card
    /// to its tile by this, and it's the group-control selection key: stable across the
    /// pending→real fingerprint learn a first connect performs, which fp_hex is not.
    pub(crate) host_id: String,
    /// "连接中…" → "已连接" → an error/ended reason — plain text, rendered as-is.
    pub(crate) status: Mutex<String>,
    pub(crate) dead: AtomicBool,
    /// Newest decoded frame (BGRA), taken by the canvas draw callback.
    pub(crate) latest: Mutex<Option<Bgra>>,
    /// Master stop: the relay, both pumps and the session all watch this (the session via
    /// its own handle flag, set together in [`stop_all`]).
    pub(crate) stop: Arc<AtomicBool>,
    pub(crate) session: Mutex<Option<SessionHandle>>,
    /// The live session's connector, stashed from the `Connected` event — group control
    /// sends input through it, and the enlarged view re-targets its bitrate through it
    /// (`SetBitrate`, no reconnect). `None` until connected.
    pub(crate) connector: Mutex<Option<Arc<punktfunk_core::client::NativeClient>>>,
    /// The converter's downsample cap, live-switchable: [`PREVIEW_WIDTH`] on the grid,
    /// [`ENLARGED_CAP`] while the tile is enlarged in the group-control overlay.
    pub(crate) cap: AtomicU32,
    /// The session's negotiated mode (from `Connected`) — the overlay's 30↔60 Hz switch
    /// re-requests it with a different refresh, never a reconnect.
    pub(crate) mode: Mutex<(u32, u32, u32)>,
    /// The pump's ~1 Hz stats window (fps / mbps / per-stage latencies / loss) — the
    /// overlay's diagnostic strip reads it; `None` until the first window lands.
    pub(crate) stats: Mutex<Option<pf_client_core::session::Stats>>,
    /// The enlarged view's letterbox mapping in VIEW px, rewritten by the fit canvas on
    /// every draw: (offset_x, offset_y, scale, frame_w, frame_h). The overlay's pointer
    /// handlers read it to map a view point back onto the host's frame coordinates.
    pub(crate) fit: Mutex<Option<(f64, f64, f64, u32, u32)>>,
}

/// I420 (tightly packed, per [`pf_client_core::video::CpuPlanarFrame`]) → opaque BGRA, with
/// the frame's own colour signalling driving the matrix (`csc_rows` — the same coefficients
/// the GPU CSC pass uses, so a tile's colours match a full session's). The tile requests the
/// host's REAL resolution now (so the host desktop is not re-flowed), so the converter
/// DOWNSAMPLES by an integer step to about [`PREVIEW_WIDTH`] across — nearest-neighbour on
/// the luma grid, which is exactly right for a monitoring tile and keeps the scalar pass at
/// its old 640×360 cost no matter the source size.
fn i420_to_bgra(frame: &pf_client_core::video::CpuPlanarFrame, cap: u32) -> Bgra {
    let (cw, ch) = frame.plane_dims(1);
    planes_to_bgra_scaled(
        frame.width,
        frame.height,
        frame.plane(0),
        frame.plane(1),
        frame.plane(2),
        cw as usize,
        ch as usize,
        frame.color,
        cap,
    )
}

/// The converter body over raw tightly-packed planes (split out so tests can drive it —
/// `CpuPlanarFrame`'s validating constructor is crate-private). Full-resolution; the live
/// path uses [`planes_to_bgra_scaled`] with its downsample cap.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn planes_to_bgra(
    w: u32,
    h: u32,
    y: &[u8],
    u: &[u8],
    v: &[u8],
    cw: usize,
    ch: usize,
    color: pf_client_core::video::ColorDesc,
) -> Bgra {
    planes_to_bgra_scaled(w, h, y, u, v, cw, ch, color, w.max(1))
}

/// [`planes_to_bgra`] with nearest-neighbour downsampling: when the source is wider than
/// `max_w` the output is exactly `max_w` across (height keeps the aspect), sampling the
/// source at fractional positions via integer math (`src = out * W / OUT`) — NO integer-step
/// restriction, so cap 1600 on a 2560-wide source yields 1600 (not a step=1 full-res pass,
/// which is what made the enlarged view's converter/upload cost explode).
#[allow(clippy::too_many_arguments)]
fn planes_to_bgra_scaled(
    w: u32,
    h: u32,
    y: &[u8],
    u: &[u8],
    v: &[u8],
    cw: usize,
    ch: usize,
    color: pf_client_core::video::ColorDesc,
    max_w: u32,
) -> Bgra {
    let (w, h) = (w as usize, h as usize);
    let (ow, oh) = if w > max_w.max(1) as usize {
        let ow = max_w as usize;
        (ow, (h * ow / w).max(1))
    } else {
        (w, h)
    };
    let m = csc_rows(color, 8, false);
    let mut out = Vec::with_capacity(ow * oh * 4);
    for orow in 0..oh {
        let row = orow * h / oh;
        let crow = (row / 2).min(ch.saturating_sub(1));
        for ocol in 0..ow {
            let col = ocol * w / ow;
            let ccol = (col / 2).min(cw.saturating_sub(1));
            // csc_rows works on NORMALIZED 0..1 samples (offsets are folded in on that
            // scale) and returns 0..1 RGB — mirror video_software's shader_rgb reference.
            let (fy, fu, fv) = (
                f32::from(y[row * w + col]) / 255.0,
                f32::from(u[crow * cw + ccol]) / 255.0,
                f32::from(v[crow * cw + ccol]) / 255.0,
            );
            // BGRA byte order: blue row first. Alpha pinned opaque.
            for i in 0..3 {
                let c = m[2 - i]; // B, then G, then R
                let x = c[0] * fy + c[1] * fu + c[2] * fv + c[3];
                out.push((x.clamp(0.0, 1.0) * 255.0).round() as u8);
            }
            out.push(255);
        }
    }
    Bgra {
        pixels: out,
        width: ow as u32,
        height: oh as u32,
    }
}

/// The stream resolution a tile asks for is the host's OWN (see [`start_tile`]); this is now
/// only the CONVERTER's output cap for GRID tiles (a tile never displays larger). The
/// enlarged group-control view runs its tile at [`ENLARGED_CAP`] instead.
pub(crate) const PREVIEW_WIDTH: u32 = 640;
/// The converter output cap for an ENLARGED tile (the overlay shows it ~1300+ px wide, so the
/// 640 grid cap reads soft). 1600 keeps the scalar CSC and the software decode affordable.
pub(crate) const ENLARGED_CAP: u32 = 1600;
/// The enlarged tile's stream bitrate: 10 Mbps, per the operator's spec — grid tiles stay on
/// the wall's clamped share.
pub(crate) const ENLARGED_BITRATE_KBPS: u32 = 10_000;

/// Start one host's preview session (+ its WG relay when the host is WG-mode; `relay` is the
/// pre-allocated consecutive loopback pair). `notify` fires (off the UI thread) whenever the
/// tile's status/dead changes — the shell bumps its re-render counter from it. Returns the
/// tile; connection proceeds in the background, surfacing through `status`/`dead`/`latest`.
pub(crate) fn start_tile(
    host: &crate::trust::KnownHost,
    relay: Option<(u16, u16)>,
    bitrate_kbps: u32,
    cap: u32,
    identity: (String, String),
    notify: Arc<dyn Fn() + Send + Sync>,
) -> std::result::Result<Arc<LiveTile>, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let (dial_addr, dial_port) = match (&host.wg, relay) {
        (Some(w), Some((lq, ld))) => {
            if ld != lq + 1 {
                return Err(format!("WG 中继端口 {lq}:{ld} 不连续"));
            }
            let server_addr = format!("{}:{}", host.addr, host.port)
                .parse::<std::net::SocketAddr>()
                .or_else(|_| {
                    std::net::ToSocketAddrs::to_socket_addrs(&(host.addr.as_str(), host.port))
                        .map_err(|e| e.into())
                        .and_then(|mut it| it.next().ok_or(std::io::Error::other("no address")))
                })
                .map_err(|e: std::io::Error| format!("解析 {} 失败：{e}", host.addr))?;
            let cfg = pf_wgtunnel::client::ClientConfig {
                server: server_addr,
                private_key: pf_wgtunnel::keys::parse_private_key(&w.client_priv)
                    .map_err(|e| format!("wg 客户端密钥：{e}"))?,
                server_public: pf_wgtunnel::keys::parse_public_key(&w.server_pub)
                    .map_err(|e| format!("wg 主机公钥：{e}"))?,
                listen_quic: ([127, 0, 0, 1], lq).into(),
                listen_data: ([127, 0, 0, 1], ld).into(),
                // The host-side service ports the gate dispatches on — always the standard pair.
                quic_target_port: 9777,
                data_target_port: 9778,
            };
            let stop_r = stop.clone();
            std::thread::Builder::new()
                .name(format!("wg-relay-{lq}"))
                .spawn(move || {
                    if let Err(e) = pf_wgtunnel::client::run_client_stoppable(cfg, stop_r) {
                        tracing::error!("wg relay {lq}: {e:#}");
                    }
                })
                .map_err(|e| format!("中继线程：{e}"))?;
            punktfunk_core::client::WG_RELAY_MODE.store(true, Ordering::SeqCst);
            ("127.0.0.1".to_string(), lq)
        }
        (Some(_), None) => return Err("WG 端口对耗尽".to_string()),
        (None, _) => (host.addr.clone(), host.port),
    };

    // The tile must show the host's REAL desktop, not re-flow it: request the mode the last
    // session actually ran at (learned into the record by the session's Welcome), capped to
    // 30 Hz for a preview. First-ever contact falls back to 1080p — a plain desktop mode
    // every host takes. (Requesting a small mode here used to RESIZE the host's virtual
    // display to 640×360, which is why the wall never showed the full desktop.)
    let tile_mode = match host.last_mode {
        Some((w, h, _)) if w >= 640 && h >= 360 => Mode {
            width: w,
            height: h,
            refresh_hz: 30,
        },
        _ => Mode {
            width: 1920,
            height: 1080,
            refresh_hz: 30,
        },
    };
    let tile = Arc::new(LiveTile {
        name: host.name.clone(),
        host_id: host.id.clone().unwrap_or_else(|| host.fp_hex.clone()),
        status: Mutex::new("连接中…".to_string()),
        dead: AtomicBool::new(false),
        latest: Mutex::new(None),
        stop,
        session: Mutex::new(None),
        connector: Mutex::new(None),
        cap: AtomicU32::new(cap),
        mode: Mutex::new((tile_mode.width, tile_mode.height, tile_mode.refresh_hz)),
        stats: Mutex::new(None),
        fit: Mutex::new(None),
    });
    let params = SessionParams {
        host: dial_addr,
        port: dial_port,
        mode: tile_mode,
        compositor: CompositorPref::Auto,
        gamepad: GamepadPref::Auto,
        bitrate_kbps,
        audio_channels: 2,
        audio_format: "opus".into(),
        // Prefer H.264: the native D3D11VA rung decodes H.264/H.265 in HARDWARE (AV1 is not
        // on that rung — preferring AV1 forced every tile onto rav1d's CPU threads, the
        // enlarged 60 Hz view could not hold cadence). No-GPU clients fall back to software
        // as before (allow_software_av1 keeps multithreaded rav1d available there).
        preferred_codec: punktfunk_core::quic::CODEC_H264,
        exclude_codecs: 0,
        // 8-bit SDR only — a preview tile is small, and 10-bit/HDR would buy nothing.
        video_caps: 0,
        display_hdr: None,
        mic_enabled: false,
        echo_cancel: false,
        pad_haptics: false,
        pad_speaker: "off".into(),
        clipboard: false,
        audio: false,
        // No local cursor rendering in a tile — the host composites the pointer.
        cursor_forward: false,
        // "auto" — hardware when the GPU has it (the D3d11 frames are read back to CPU BGRA
        // for the canvas; see hw_readback), software (rav1d/openh264) as the ladder's
        // fallback. Software-pinned tiles decoded every frame on CPU cores and the enlarged
        // 60 Hz/10M control view could not hold cadence (decode p50 hit the frame interval).
        decoder: "auto".into(),
        launch: None,
        vulkan: None,
        pin: trust::parse_hex32(&host.fp_hex),
        identity,
        connect_timeout: Duration::from_secs(10),
        force_software: Arc::new(AtomicBool::new(false)),
        profile: None,
        stats_verbosity: trust::StatsVerbosity::Off,
        phase_lock: false,
        latch_grid: Arc::new(LatchGrid::default()),
        // Tiles decode on the CPU: prefer AV1 (rav1d is multi-threaded; openh264 is
        // single-threaded and could not hold 1440p30 — the overlay lag). Hosts without
        // AV1 fall back to H.264 via resolve_codec as before.
        allow_software_av1: true,
            d3d11_cpu_readback: true,
    };
    let mut handle = pf_client_core::session::start(params);
    let events = handle.events.clone();
    let frames = handle.frames.clone();

    // Learn the WG host's TLS fingerprint + display name from the Welcome, like the
    // single-session binary does (the record was saved pin-less / address-named).
    let (learn_addr, learn_port, is_wg) = (host.addr.clone(), host.port, host.wg.is_some());

    // Events pump: status text + dead flag, then notify (the grid re-renders off the bump).
    {
        let tile = tile.clone();
        std::thread::Builder::new()
            .name(format!("tile-ev-{}", host.name))
            .spawn(move || {
                while let Ok(ev) = events.recv_blocking() {
                    match ev {
                        SessionEvent::Connected {
                            connector,
                            fingerprint,
                            mode,
                        } => {
                            if is_wg {
                                trust::learn_fp_by_addr(
                                    &learn_addr,
                                    learn_port,
                                    &trust::hex(&fingerprint),
                                );
                            }
                            if let Some(name) = connector.host_name() {
                                trust::learn_name_by_addr(&learn_addr, learn_port, name);
                            }
                            // The mode the host ACTUALLY runs at (a join admits at the live
                            // display's mode) — refresh the record so later tiles and the
                            // full session keep requesting the host's real resolution.
                            trust::learn_mode_by_addr(
                                &learn_addr,
                                learn_port,
                                (mode.width, mode.height, mode.refresh_hz),
                            );
                            // Group control + the enlarged view's live quality switch both
                            // drive the session through the stashed connector.
                            *tile.mode.lock().unwrap() =
                                (mode.width, mode.height, mode.refresh_hz);
                            *tile.connector.lock().unwrap() = Some(connector.clone());
                            *tile.status.lock().unwrap() = "已连接".to_string();
                        }
                        // The pump's ~1 Hz stats window — the overlay's diagnostic strip reads
                        // it (fps / mbps / per-stage latency / loss). Bump so the strip moves.
                        SessionEvent::Stats(s) => {
                            *tile.stats.lock().unwrap() = Some(s);
                        }
                        SessionEvent::Failed { msg, .. } => {
                            *tile.status.lock().unwrap() = msg;
                            tile.dead.store(true, Ordering::SeqCst);
                            notify();
                            return;
                        }
                        SessionEvent::Ended(reason) => {
                            *tile.status.lock().unwrap() =
                                reason.unwrap_or_else(|| "会话已结束".into());
                            tile.dead.store(true, Ordering::SeqCst);
                            notify();
                            return;
                        }
                        // A tile streams software-only — the fallback retry belongs to the
                        // single-session presenter; report and stop this tile.
                        SessionEvent::CodecFallback { msg, .. } => {
                            *tile.status.lock().unwrap() = msg;
                            tile.dead.store(true, Ordering::SeqCst);
                            notify();
                            return;
                        }
                        _ => {}
                    }
                    notify();
                }
                // Channel closed without an outcome: the session died.
                if !tile.dead.load(Ordering::SeqCst) {
                    *tile.status.lock().unwrap() = "已断开".to_string();
                    tile.dead.store(true, Ordering::SeqCst);
                    notify();
                }
            })
            .map_err(|e| format!("事件线程：{e}"))?;
    }

    // Frames pump: block on the queue until a frame arrives, drain to the newest queued one
    // (bounded(2), newest-wins producer), convert, publish. Exits on a closed channel (the
    // session's stop drops the sender). recv_blocking, not sleep-polling: polling added up to
    // half its sleep quantum of dead latency to every single frame.
    {
        let tile = tile.clone();
        std::thread::Builder::new()
            .name(format!("tile-fb-{}", tile.name))
            .spawn(move || {
                loop {
                    let mut newest = match frames.recv_blocking() {
                        Ok(f) => f,
                        Err(_) => return, // channel closed — the session is gone
                    };
                    loop {
                        match frames.try_recv() {
                            Ok(f) => newest = f,
                            Err(e) if e.is_closed() => return,
                            Err(_) => break,
                        }
                    }
                    if tile.stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let cap = tile.cap.load(Ordering::Relaxed);
                    match newest.image {
                        DecodedImage::Cpu(planar) => {
                            *tile.latest.lock().unwrap() = Some(i420_to_bgra(&planar, cap));
                        }
                        // Hardware decode (the "auto" ladder's D3D11VA rung): the slot texture
                        // is already BGRA — read it back, downsampled to the same cap.
                        #[cfg(windows)]
                        DecodedImage::D3d11(d) => {
                            if let Some(b) = hw_readback::to_bgra(&d, cap) {
                                *tile.latest.lock().unwrap() = Some(b);
                            }
                        }
                        _ => {}
                    }
                }
            })
            .map_err(|e| format!("帧线程：{e}"))?;
    }

    // `handle.thread` is the session's pump JoinHandle — left unjoined by design (stop is
    // flag-driven; joining would block the UI thread on teardown).
    let _ = handle.thread.take();
    *tile.session.lock().unwrap() = Some(handle);
    Ok(tile)
}

/// Stop one tile: session pump, both tile pumps, and the WG relay all watch these flags.
/// Teardown is asynchronous — the threads unwind themselves within ~250 ms.
pub(crate) fn stop_tile(tile: &LiveTile) {
    tile.stop.store(true, Ordering::SeqCst);
    if let Some(h) = tile.session.lock().unwrap().as_ref() {
        h.stop.store(true, Ordering::SeqCst);
    }
    tile.dead.store(true, Ordering::SeqCst);
}

/// Queue one input event toward this tile's host (group control). `false` when the tile is
/// not connected yet (or the queue is gone) — the caller treats that as a no-op, not an
/// error worth surfacing per event.
pub(crate) fn send_input(tile: &LiveTile, ev: &punktfunk_core::input::InputEvent) -> bool {
    tile.connector
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|c| c.send_input(ev).is_ok())
}

/// Live-switch a tile's stream quality WITHOUT a reconnect (the group-control overlay's
/// enlarge/close): `SetBitrate` re-targets the host's encoder mid-stream and the converter
/// cap changes on the next frame. Instant — the picture never drops.
pub(crate) fn set_quality(tile: &LiveTile, bitrate_kbps: u32, cap: u32) {
    tile.cap.store(cap, Ordering::Relaxed);
    if let Some(c) = tile.connector.lock().unwrap().as_ref() {
        let _ = c.set_bitrate(bitrate_kbps);
    }
}

/// Live-switch the stream's refresh rate (`request_mode` — no reconnect; the host answers
/// with an IDR at the new rate). The enlarged control view runs at 60 Hz, halving the
/// 30 Hz grid's frame-pacing latency; closing returns to 30.
pub(crate) fn set_refresh(tile: &LiveTile, hz: u32) {
    let (w, h, cur) = *tile.mode.lock().unwrap();
    if cur == hz {
        return;
    }
    let ok = tile
        .connector
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|c| {
            c.request_mode(Mode {
                width: w,
                height: h,
                refresh_hz: hz,
            })
            .is_ok()
        });
    if ok {
        *tile.mode.lock().unwrap() = (w, h, hz);
    }
}

#[cfg(test)]
mod tests {
    /// The converter maps BT.709 limited-range grey to grey (chroma-neutral) and keeps the
    /// opaque alpha — the two properties a wrong row order or a dropped alpha would break.
    #[test]
    fn grey_stays_grey_and_opaque() {
        use pf_client_core::video::ColorDesc;
        // 4×2 (even, so chroma exists): luma mid-grey 128, chroma neutral 128.
        let (w, h) = (4u32, 2u32);
        let y = vec![128u8; (w * h) as usize];
        let u = vec![128u8; (w * h / 4) as usize];
        let v = vec![128u8; (w * h / 4) as usize];
        let bgra = super::planes_to_bgra(
            w,
            h,
            &y,
            &u,
            &v,
            (w / 2) as usize,
            (h / 2) as usize,
            ColorDesc {
                primaries: 1,
                transfer: 1,
                matrix: 1,
                full_range: false,
            },
        );
        assert_eq!((bgra.width, bgra.height), (4, 2));
        for px in bgra.pixels.chunks_exact(4) {
            // Limited-range 128 maps to ~130 on every channel (±1 float rounding is fine);
            // alpha is 255.
            assert!((117..=139).contains(&px[0]), "B {}", px[0]);
            assert!(px[0].abs_diff(px[1]) <= 1, "B {} G {}", px[0], px[1]);
            assert!(px[1].abs_diff(px[2]) <= 1, "G {} R {}", px[1], px[2]);
            assert_eq!(px[3], 255);
        }
    }

    /// Limited-range black (Y=16) lands near 0, full-range white (Y=235) near 255 — a
    /// range-scale slip reads as washed-out video, which this pins.
    #[test]
    fn limited_range_endpoints_stretch() {
        use pf_client_core::video::ColorDesc;
        let color = ColorDesc {
            primaries: 1,
            transfer: 1,
            matrix: 1,
            full_range: false,
        };
        for (luma, want) in [(16u8, 0u8), (235u8, 255u8)] {
            let y = vec![luma; 4];
            let u = vec![128u8; 1];
            let v = vec![128u8; 1];
            let out = super::planes_to_bgra(2, 2, &y, &u, &v, 1, 1, color);
            let got = out.pixels[0];
            assert!(
                (got as i16 - want as i16).abs() <= 6,
                "luma {luma}: got {got}, want ~{want}"
            );
        }
    }
}

// ── The card face: live video on a per-frame D2D canvas ────────────────────────────────

/// Shared draw body: take the newest published BGRA, (re)create the GPU bitmap when it
/// changed, and draw it ASPECT-FIT (letterboxed) inside the canvas — the tile must always
/// show the host's WHOLE screen, so a non-16:9 source gets bars, never a crop or a squash.
/// When `record_fit` is set (the enlarged group-control view), the letterbox mapping is
/// published into it for the overlay's pointer handlers.
fn draw_tile(
    t: &Arc<LiveTile>,
    cache: &std::cell::RefCell<Option<(windows_canvas::Bitmap, u32, u32)>>,
    cx: &windows_reactor::DrawContext<'_>,
    record_fit: bool,
) -> windows_reactor::Result<()> {
    if let Some(b) = t.latest.lock().unwrap().take() {
        if let Ok(bmp) = cx.create_bitmap(&b.pixels, b.width, b.height) {
            *cache.borrow_mut() = Some((bmp, b.width, b.height));
        }
    }
    cx.clear(windows_canvas::ColorF::new(0.05, 0.05, 0.07, 1.0));
    if let Some((bmp, bw, bh)) = cache.borrow().as_ref() {
        // The draw context works in f32; the published fit map is f64 (reactor layout and
        // PointerEventInfo coordinates are f64).
        let (bw32, bh32) = (*bw as f32, *bh as f32);
        let scale = (cx.width / bw32).min(cx.height / bh32);
        let (dw, dh) = (bw32 * scale, bh32 * scale);
        let (ox, oy) = ((cx.width - dw) / 2.0, (cx.height - dh) / 2.0);
        if record_fit {
            *t.fit.lock().unwrap() = Some((
                f64::from(ox),
                f64::from(oy),
                f64::from(scale),
                *bw,
                *bh,
            ));
        }
        cx.draw_bitmap(
            bmp,
            &windows_canvas::Rect::from_xywh(ox, oy, dw, dh),
            1.0,
        );
    }
    Ok(())
}

/// A card's face while its wall tile is live: the newest decoded frame, redrawn by the
/// composition clock. Frame DELIVERY runs off the UI thread (the tile's frames pump);
/// this callback only takes the published BGRA, (re)creates the GPU bitmap when it changed,
/// and draws it aspect-fit to the cell. Called on the UI thread, every frame.
/// Each tile canvas owns its D2D device (a process-wide shared device isn't `Send`/`Sync`,
/// so it can't live in a static).
pub(crate) fn live_face(tile: &Arc<LiveTile>, video_h: f64) -> Element {
    let t = tile.clone();
    let cache: std::rc::Rc<std::cell::RefCell<Option<(windows_canvas::Bitmap, u32, u32)>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    windows_reactor::animated_canvas(move |cx| draw_tile(&t, &cache, cx, false))
        .height(video_h)
        .into()
}

/// The enlarged group-control view's face: the same aspect-fit draw at a caller-chosen
/// size, plus the letterbox mapping published into the tile's `fit` slot so the overlay's
/// pointer handlers can map view coordinates onto the host's frame.
pub(crate) fn live_face_fit(tile: &Arc<LiveTile>, w: f64, h: f64) -> Element {
    let t = tile.clone();
    let cache: std::rc::Rc<std::cell::RefCell<Option<(windows_canvas::Bitmap, u32, u32)>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    windows_reactor::animated_canvas(move |cx| draw_tile(&t, &cache, cx, true))
        .width(w)
        .height(h)
        .into()
}

/// The card's face with no live tile: a dark 16:9 placeholder the name strip overlays.
/// Slightly lifted from pure black (28,28,34) so the tile still reads as a card against
/// the page's dark backdrop, with a faint screen glyph marking it as a video area.
pub(crate) fn placeholder_face(video_h: f64) -> Element {
    border(
        text_block("🖥".to_string())
            .font_size(22.0)
            .opacity(0.25)
            .horizontal_alignment(HorizontalAlignment::Center)
            .vertical_alignment(VerticalAlignment::Center),
    )
    .background(Color {
        a: 255,
        r: 28,
        g: 28,
        b: 34,
    })
    .height(video_h)
    .into()
}

// ── Hardware-decode → CPU readback (zh-wg) ────────────────────────────────────────────
//
// Tiles run the "auto" decoder ladder now, so a capable client GPU decodes AV1/H.264 in
// hardware (rav1d/openh264 stay as the fallback rungs). The D3D11VA rung delivers its frame
// as an NT shared HANDLE to a slot texture that is ALREADY BGRA8 sRGB (the rung's video
// processor did the CSC) — this module opens that handle, takes the slot's keyed mutex
// (key 0, the ring's own convention), copies to a staging texture and maps the rows out.
// One device per tile pump thread (thread_local: D3D11 immediate contexts are not
// thread-safe to share). Failure answers None — the frame drops and the next one retries.
#[cfg(windows)]
mod hw_readback {
    use super::Bgra;
    use pf_client_core::video::D3d11Frame;
    use windows::Win32::d3d11::*;
    use windows::Win32::d3dcommon::D3D_DRIVER_TYPE_HARDWARE;
    use windows::Win32::dxgi::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC, IDXGIKeyedMutex};
    use windows::Win32::winnt::HANDLE;
    use windows::core::Interface;

    struct Rb {
        device: ID3D11Device1,
        ctx: ID3D11DeviceContext,
        /// The staging texture, keyed by the size it was created for (stream resizes rebuild).
        staging: Option<(ID3D11Texture2D, u32, u32)>,
    }

    std::thread_local! {
        static RB: std::cell::RefCell<Option<Option<Rb>>> = const { std::cell::RefCell::new(None) };
    }

    /// Read the slot back at at most `cap` pixels across (the same fractional nearest
    /// sampling the I420 path uses — a grid tile never uploads full-res pixels to its
    /// canvas).
    pub(super) fn to_bgra(frame: &D3d11Frame, cap: u32) -> Option<Bgra> {
        // The HDR pass-through ring is RGB10A2 — tiles negotiate 8-bit SDR (video_caps 0),
        // so it never occurs here; refuse rather than misread it as BGRA8.
        if frame.rgb10 {
            return None;
        }
        RB.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                *slot = Some(Rb::new());
            }
            slot.as_mut()?.as_mut()?.read(frame, cap)
        })
    }

    impl Rb {
        fn new() -> Option<Rb> {
            // SAFETY: a plain D3D11CreateDevice call over live stack out-params.
            unsafe {
                let mut dev: Option<ID3D11Device> = None;
                let mut ctx: Option<ID3D11DeviceContext> = None;
                let hr = D3D11CreateDevice(
                    None,
                    D3D_DRIVER_TYPE_HARDWARE,
                    Default::default(),
                    0,
                    None,
                    D3D11_SDK_VERSION as u32,
                    Some(&mut dev),
                    None,
                    Some(&mut ctx),
                );
                if hr.is_err() {
                    return None;
                }
                Some(Rb {
                    device: dev?.cast().ok()?,
                    ctx: ctx?,
                    staging: None,
                })
            }
        }

        fn read(&mut self, frame: &D3d11Frame, cap: u32) -> Option<Bgra> {
            let (w, h) = (frame.width, frame.height);
            // SAFETY: every call is a documented D3D11/DXGI API over values that are live for
            // the call: the NT handle names the ring slot (its owner keeps the texture alive;
            // the keyed mutex synchronises our read against the decoder's next write), the
            // staging texture is ours, and the mapped range is read row-bounded and unmapped
            // before return.
            unsafe {
                let tex: ID3D11Texture2D = self
                    .device
                    .OpenSharedResource1(HANDLE(frame.handle as *mut core::ffi::c_void))
                    .ok()?;
                let need_new =
                    !matches!(&self.staging, Some((_, sw, sh)) if *sw == w && *sh == h);
                if need_new {
                    let desc = D3D11_TEXTURE2D_DESC {
                        Width: w,
                        Height: h,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                        SampleDesc: DXGI_SAMPLE_DESC {
                            Count: 1,
                            Quality: 0,
                        },
                        Usage: D3D11_USAGE_STAGING,
                        BindFlags: 0,
                        CPUAccessFlags: D3D11_CPU_ACCESS_READ as u32,
                        MiscFlags: 0,
                    };
                    let mut st: Option<ID3D11Texture2D> = None;
                    if self.device.CreateTexture2D(&desc, None, Some(&mut st)).is_err() {
                        return None;
                    }
                    self.staging = Some((st?, w, h));
                }
                let (staging, ..) = self.staging.as_ref()?;
                // The ring's keyed-mutex contract (key 0, both sides — the decode-side
                // acquire is video_d3d11's own): hold it across the copy so the read never
                // races the decoder's next VideoProcessorBlt into the same slot.
                let mutex: IDXGIKeyedMutex = tex.cast().ok()?;
                if mutex.AcquireSync(0, 16).is_err() {
                    return None;
                }
                self.ctx.CopyResource(staging, &tex);
                let _ = mutex.ReleaseSync(0);
                let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                if self
                    .ctx
                    .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                    .is_err()
                {
                    return None;
                }
                // Fractional nearest-neighbour downsample to ≤ cap across (same sampling the
                // I420 converter uses), straight out of the mapped rows.
                let (w, h) = (w as usize, h as usize);
                let (ow, oh) = if w > cap.max(1) as usize {
                    let ow = cap as usize;
                    (ow, (h * ow / w).max(1))
                } else {
                    (w, h)
                };
                let mut pixels = vec![0u8; ow * oh * 4];
                let src = mapped.pData as *const u8;
                let pitch = mapped.RowPitch as usize;
                let mut dst = pixels.as_mut_ptr();
                for orow in 0..oh {
                    let srow = src.add(orow * h / oh * pitch);
                    for ocol in 0..ow {
                        let v = (srow.add(ocol * w / ow * 4) as *const u32).read_unaligned();
                        (dst as *mut u32).write_unaligned(v);
                        dst = dst.add(4);
                    }
                }
                self.ctx.Unmap(staging, 0);
                Some(Bgra {
                    pixels,
                    width: ow as u32,
                    height: oh as u32,
                })
            }
        }
    }
}
