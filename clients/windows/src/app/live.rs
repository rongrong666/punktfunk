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
use std::sync::atomic::{AtomicBool, Ordering};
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
    /// The saved record's fingerprint key — the hosts grid maps a card to its tile by this.
    pub(crate) fp_hex: String,
    /// "连接中…" → "已连接" → an error/ended reason — plain text, rendered as-is.
    pub(crate) status: Mutex<String>,
    pub(crate) dead: AtomicBool,
    /// Newest decoded frame (BGRA), taken by the canvas draw callback.
    pub(crate) latest: Mutex<Option<Bgra>>,
    /// Master stop: the relay, both pumps and the session all watch this (the session via
    /// its own handle flag, set together in [`stop_all`]).
    pub(crate) stop: Arc<AtomicBool>,
    pub(crate) session: Mutex<Option<SessionHandle>>,
}

/// I420 (tightly packed, per [`pf_client_core::video::CpuPlanarFrame`]) → opaque BGRA, with
/// the frame's own colour signalling driving the matrix (`csc_rows` — the same coefficients
/// the GPU CSC pass uses, so a tile's colours match a full session's).
fn i420_to_bgra(frame: &pf_client_core::video::CpuPlanarFrame) -> Bgra {
    let (cw, ch) = frame.plane_dims(1);
    planes_to_bgra(
        frame.width,
        frame.height,
        frame.plane(0),
        frame.plane(1),
        frame.plane(2),
        cw as usize,
        ch as usize,
        frame.color,
    )
}

/// The converter body over raw tightly-packed planes (split out so tests can drive it —
/// `CpuPlanarFrame`'s validating constructor is crate-private).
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
    let (w, h) = (w as usize, h as usize);
    let m = csc_rows(color, 8, false);
    let mut out = Vec::with_capacity(w * h * 4);
    for row in 0..h {
        let crow = (row / 2).min(ch.saturating_sub(1));
        for col in 0..w {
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
        width: w as u32,
        height: h as u32,
    }
}

/// The stream resolution every tile asks for: small enough that N software decodes and the
/// shared uplink stay cheap, big enough to read a desktop at tile size.
pub(crate) const PREVIEW_WIDTH: u32 = 640;
pub(crate) const PREVIEW_HEIGHT: u32 = 360;

/// Start one host's preview session (+ its WG relay when the host is WG-mode; `relay` is the
/// pre-allocated consecutive loopback pair). `notify` fires (off the UI thread) whenever the
/// tile's status/dead changes — the shell bumps its re-render counter from it. Returns the
/// tile; connection proceeds in the background, surfacing through `status`/`dead`/`latest`.
pub(crate) fn start_tile(
    host: &crate::trust::KnownHost,
    relay: Option<(u16, u16)>,
    bitrate_kbps: u32,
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

    let tile = Arc::new(LiveTile {
        name: host.name.clone(),
        fp_hex: host.fp_hex.clone(),
        status: Mutex::new("连接中…".to_string()),
        dead: AtomicBool::new(false),
        latest: Mutex::new(None),
        stop,
        session: Mutex::new(None),
    });

    let params = SessionParams {
        host: dial_addr,
        port: dial_port,
        mode: Mode {
            width: PREVIEW_WIDTH,
            height: PREVIEW_HEIGHT,
            refresh_hz: 30,
        },
        compositor: CompositorPref::Auto,
        gamepad: GamepadPref::Auto,
        bitrate_kbps,
        audio_channels: 2,
        audio_format: "opus".into(),
        preferred_codec: 0,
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
        // Software on purpose: N hardware decoders would contend for one GPU, and the tile
        // sizes keep the CPU cost modest.
        decoder: "software".into(),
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
                            ..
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
                            *tile.status.lock().unwrap() = "已连接".to_string();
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

    // Frames pump: block on the queue (bounded(2), newest-wins on the producer side),
    // convert, publish. Exits on the stop flag or a closed channel.
    {
        let tile = tile.clone();
        let stop = tile.stop.clone();
        std::thread::Builder::new()
            .name(format!("tile-fb-{}", tile.name))
            .spawn(move || {
                loop {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    // Drain to the newest queued frame (bounded(2), newest-wins producer);
                    // sleep briefly when idle. Exits on the stop flag or a closed channel.
                    let mut newest = None;
                    loop {
                        match frames.try_recv() {
                            Ok(f) => newest = Some(f),
                            Err(e) if e.is_closed() => return,
                            Err(_) => break,
                        }
                    }
                    if let Some(frame) = newest {
                        if let DecodedImage::Cpu(planar) = frame.image {
                            *tile.latest.lock().unwrap() = Some(i420_to_bgra(&planar));
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(15));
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

/// A card's face while its wall tile is live: the newest decoded frame, redrawn by the
/// composition clock. Frame DELIVERY runs off the UI thread (the tile's frames pump);
/// this callback only takes the published BGRA, (re)creates the GPU bitmap when it changed,
/// and draws it stretched to the cell. Called on the UI thread, every frame.
/// Each tile canvas owns its D2D device (a process-wide shared device isn't `Send`/`Sync`,
/// so it can't live in a static).
pub(crate) fn live_face(tile: &Arc<LiveTile>, video_h: f64) -> Element {
    let t = tile.clone();
    let cache: std::rc::Rc<std::cell::RefCell<Option<windows_canvas::Bitmap>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    windows_reactor::animated_canvas(move |cx| {
        if let Some(b) = t.latest.lock().unwrap().take() {
            if let Ok(bmp) = cx.create_bitmap(&b.pixels, b.width, b.height) {
                *cache.borrow_mut() = Some(bmp);
            }
        }
        cx.clear(windows_canvas::ColorF::new(0.05, 0.05, 0.07, 1.0));
        if let Some(bmp) = cache.borrow().as_ref() {
            cx.draw_bitmap(
                bmp,
                &windows_canvas::Rect::from_xywh(0.0, 0.0, cx.width, cx.height),
                1.0,
            );
        }
        Ok(())
    })
    .height(video_h)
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
