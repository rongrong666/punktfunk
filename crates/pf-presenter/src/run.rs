//! The session lifecycle loop: one SDL context on the caller's main thread driving the
//! window, the Vulkan presenter, input capture, the pumped gamepad service, and the
//! shared session pump's event/frame channels.
//!
//! Two modes over one loop: **single** (`run_session` — one `--connect` stream, exit on
//! end; the shell↔session contract) and **browse** (`run_browse` — the console library
//! idles between streams; overlay actions launch sessions, session end returns to the
//! library; the app quits only on B/window-close).
//!
//! Stdout is the machine interface (the shell↔session contract): one `{"ready":true}`
//! line after the first presented frame, `stats: …` lines once per window while the
//! overlay tier isn't Off (Ctrl+Alt+Shift+S toggles Off ⇄ Compact; the stdout line
//! always carries the full Detailed text so parsers see a stable shape). Logs go to
//! stderr (the binary configures tracing so).
//!
//! In-stream chords all share the Ctrl+Alt+Shift prefix: Q release/engage, M mouse model,
//! D disconnect, S stats tier, V microphone mute.

use crate::input::{Capture, FingerPhase};
use crate::overlay::{
    FrameCtx, MenuModel, Overlay, OverlayAction, OverlayFrame, PointerButton, PointerInput,
    SessionPhase,
};
use crate::present_pace::{
    Cadence, CadenceProbe, FrameStore, LatchClock, PresentGate, SourcePacer, MARGIN_MAX_NS,
    MARGIN_STEP_NS,
};
use crate::touch::Abs;
use crate::backend::Presenter;
use crate::vk::FrameInput;
use anyhow::{Context as _, Result};
use pf_client_core::gamepad::GamepadService;
use pf_client_core::session::{self, SessionEvent, SessionHandle, SessionParams, Stats};
use pf_client_core::trust::{MouseMode, PresentPriority, StatsVerbosity, TouchMode};
use pf_client_core::video::VulkanDecodeDevice;
use pf_client_core::video::{DecodedFrame, DecodedImage};
use yunhuan_core::client::NativeClient;
use yunhuan_core::config::{CompositorPref, Mode};
use sdl3::event::{Event, WindowEvent};
use sdl3::keyboard::Mod;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// [`SessionOpts::on_connected`]'s callback: the host's certificate fingerprint, then the
/// management-API port from its `Welcome` (`0` = it advertised none), then its advertised display
/// name (`None` = it advertised none), then the session's negotiated mode — the value the
/// known-hosts store learns so the screen wall's tiles can request the host's real resolution
/// instead of forcing a small one.
///
/// A named type rather than the inline `Box<dyn FnMut(...)>` because adding the second parameter
/// tipped it over `clippy::type_complexity` — factoring it out is what that lint asks for, and it
/// gives the positional arguments somewhere to be documented.
pub type ConnectedFn = Box<dyn FnMut([u8; 32], u16, Option<String>, (u32, u32, u32))>;

pub struct SessionOpts {
    pub window_title: String,
    /// Live title-base override: the session's `on_connected` writes the host's advertised
    /// display name here when the launch-time label is just the raw address (manually-added /
    /// WG hosts). The present loop picks it up on its next tick and re-titles the window.
    pub title_slot: Option<std::sync::Arc<std::sync::Mutex<String>>>,
    /// Start fullscreen (gamescope / `--fullscreen`).
    pub fullscreen: bool,
    /// The window's top-left in desktop coordinates; `None` = centered on the primary
    /// display. The shells pass their own window's position so the stream opens on the
    /// SAME monitor (and the shell⇄session visibility handoff reads as one window
    /// changing content, not a window jumping displays). Fullscreen follows the display
    /// this lands on.
    pub window_pos: Option<(i32, i32)>,
    /// Stats overlay tier at start — gates the OSD panel AND the stdout `stats:` lines
    /// (Ctrl+Alt+Shift+S toggles Off ⇄ Compact live; only the Compact tier ships).
    pub stats_verbosity: StatsVerbosity,
    /// Touchscreen input model (Deck/tablet): `Trackpad` (relative cursor + gestures),
    /// `Pointer` (absolute cursor), or `Touch` (real multi-touch passthrough). Latched per
    /// session — a mouse-only client leaves this at the default and never sees a finger.
    pub touch_mode: TouchMode,
    /// Physical-mouse model: `Capture` (pointer lock + relative, the default) or `Desktop`
    /// (uncaptured absolute pointer — design/remote-desktop-sweep.md M1). Ctrl+Alt+Shift+M
    /// flips it live; silently resolves to capture on hosts without absolute injection
    /// (gamescope).
    pub mouse_mode: MouseMode,
    /// Reverse the scroll direction sent to the host ([`Settings::invert_scroll`]).
    pub invert_scroll: bool,
    /// Send system chords (Alt+Tab, the Windows key / Super) to the host while input is
    /// captured ([`Settings::inhibit_shortcuts`], default on). Off keeps them local — the
    /// work profile that streams on a second screen and still Alt-Tabs here. Never applies
    /// under the `desktop` mouse model, which is something you Alt-Tab *away* from.
    pub inhibit_shortcuts: bool,
    /// Presentation intent ([`Settings::present_priority`] resolved): `Latency` keeps the
    /// shipped arrival pacing (newest-wins, present the moment a frame can go out);
    /// `Smooth { buffer }` runs the smoothing FIFO drained one frame per latch slot
    /// (design/desktop-presentation-rebuild.md). `YUNHUAN_PRESENTER=arrival` overrides
    /// the whole engine back to the legacy drain for field A/B without a rebuild.
    pub present_priority: PresentPriority,
    /// Tear-free presentation ([`Settings::vsync`], default on). Off asks for a tearing
    /// present mode for the lowest possible latch — best-effort, and the mode that
    /// actually took is named in the stats line.
    pub vsync: bool,
    /// Let a variable-refresh display follow the stream cadence ([`Settings::allow_vrr`],
    /// default on) — prefers the present mode that drives VRR panels directly when the
    /// session starts fullscreen.
    pub allow_vrr: bool,
    /// Emit the `{"ready":true}` stdout line after the first presented frame.
    pub json_status: bool,
    /// Called once on `Connected` with the host's fingerprint and the management-API port the
    /// host reported in its `Welcome` (`0` = it advertised none). Trust persistence is the
    /// binary's business — this loop stays store-agnostic.
    ///
    /// The port rides along because this is the one moment a client is guaranteed to have it
    /// WITHOUT mDNS: the session it just authenticated carries it. A client that saves it here
    /// can browse the library of a host it has only ever reached by address.
    pub on_connected: Option<ConnectedFn>,
    /// The console-UI overlay (§6.1) — `None` is the Skia-free power-user build (stats
    /// stay stdout-only). An overlay whose `init` fails degrades to `None` with a
    /// warning rather than killing the session. Browse mode requires one.
    pub overlay: Option<Box<dyn Overlay>>,
    /// The window's starting logical size; `None` = the 1280×720 default. The binary
    /// passes the persisted last-window size under the Match-window policy so the first
    /// connect's mode already matches what the user will be looking at.
    pub window_size: Option<(u32, u32)>,
    /// Match-window resolution policy (design/midstream-resolution-resize.md D1/D2):
    /// `Some` = the stream mode follows the window. At session start the params' mode
    /// w/h are replaced by the window's physical pixel size; a mid-session resize sends
    /// a debounced `Reconfigure` so the host's virtual display + encoder follow. The
    /// callback receives the window's logical size at each resize-end — the binary
    /// persists it for the next launch. `None` = never auto-resize (Auto-native /
    /// Explicit keep today's behavior).
    pub match_window: Option<Box<dyn FnMut(u32, u32)>>,
    /// Render-resolution multiplier applied to the window pixel size under Match-window (the
    /// fixed-mode path scales in the binary's `session_params`). `> 1` supersamples (host renders
    /// larger, the presenter downscales); `1.0` = the window's native pixels. See
    /// [`yunhuan_core::render_scale`].
    pub render_scale: f64,
    /// The codec's per-axis ceiling for the render-scale clamp (4096 for H.264, else 8192).
    pub render_scale_max_dim: u32,
}

pub enum Outcome {
    /// The session ran and ended: `None` = deliberate exit (user quit), `Some` = the
    /// reason the pump reported (host ended, transport error…).
    Ended(Option<String>),
    ConnectFailed {
        msg: String,
        trust_rejected: bool,
    },
}

/// What the session binary decided about an overlay action (browse mode).
pub enum ActionOutcome {
    /// Consumed binary-side (a Retry respawned the fetch, …).
    Handled,
    /// Start this session (a Launch action; `force_software` from the callback args is
    /// wired into these params). Boxed: SessionParams is large next to the unit variants.
    Start(Box<SessionParams>),
    /// Quit the launcher.
    Quit,
}

/// One `--connect` stream session; returns when it ends (the shell↔session contract).
pub fn run_session<F>(opts: SessionOpts, build_params: F) -> Result<Outcome>
where
    F: FnOnce(&GamepadService, Mode, Arc<AtomicBool>, Option<VulkanDecodeDevice>) -> SessionParams,
{
    let mut build = Some(build_params);
    run_inner(
        opts,
        ModeCtl::Single(Box::new(move |gp, native, fs, vk| {
            (build.take().expect("single build runs once"))(gp, native, fs, vk)
        })),
    )
    .map(|o| o.expect("single mode always yields an outcome"))
}

/// Browse mode: the console library idles between streams. `on_action` receives every
/// overlay action (Launch/Retry/Quit) plus what a launch needs to build its params —
/// the gamepad service (`auto_pref`), the native display mode, and a fresh
/// per-session `force_software` flag.
pub fn run_browse<F>(opts: SessionOpts, on_action: F) -> Result<()>
where
    F: FnMut(
        OverlayAction,
        &GamepadService,
        Mode,
        Arc<AtomicBool>,
        Option<VulkanDecodeDevice>,
    ) -> ActionOutcome,
{
    anyhow::ensure!(
        opts.overlay.is_some(),
        "--browse needs the console UI (a build with the `ui` feature)"
    );
    run_inner(opts, ModeCtl::Browse(Box::new(on_action))).map(|_| ())
}

/// Params builder for the one single-mode session (called exactly once, post-setup).
type BuildParams<'a> = Box<
    dyn FnMut(&GamepadService, Mode, Arc<AtomicBool>, Option<VulkanDecodeDevice>) -> SessionParams
        + 'a,
>;
/// The browse-mode action callback (Launch → params, Retry/Quit → outcome).
type OnAction<'a> = Box<
    dyn FnMut(
            OverlayAction,
            &GamepadService,
            Mode,
            Arc<AtomicBool>,
            Option<VulkanDecodeDevice>,
        ) -> ActionOutcome
        + 'a,
>;

/// The two run modes, type-erased so one loop serves both.
enum ModeCtl<'a> {
    Single(BuildParams<'a>),
    Browse(OnAction<'a>),
}

/// The custom SDL event a decoded frame's arrival pushes (see [`StreamState::new`]):
/// pure wake-up — the loop drains the frame channel regardless of why it woke.
struct FrameWake;

/// A decoded frame and when the source cadence says it is due on glass — the pair the
/// intent store holds, so the due time is decided from the arrival process the store SAW
/// rather than from whatever survived it.
struct Paced {
    frame: DecodedFrame,
    /// In `session::now_ns`'s domain (`DecodedFrame::decoded_ns` is the same clock, which
    /// is what lets this path run with no conversion in it). `0` under the latency intent,
    /// which never asks.
    due_ns: i64,
}

/// Everything one stream session accumulates — created at session start, dropped at
/// session end (browse mode cycles through several per process lifetime).
struct StreamState {
    handle: SessionHandle,
    /// Decoded frames, re-queued by the wake forwarder (newest-wins, like the pump's
    /// own queue). The loop drains THIS, never `handle.frames` — the forwarder is that
    /// channel's one consumer.
    frames: async_channel::Receiver<DecodedFrame>,
    connector: Option<Arc<NativeClient>>,
    connected_at: Option<Instant>,
    capture: Option<Capture>,
    force_software: Arc<AtomicBool>,
    /// The user canceled this connect from the console — never engage the stream
    /// (skip capture/attach on a late `Connected`) and route its end back silently.
    canceled: bool,
    ready_announced: bool,
    /// Loss probe → relay fallback accumulation (`None` once decided). See
    /// [`RelayProbeState`].
    relay_probe: Option<RelayProbeState>,
    /// Rolling re-evaluation after the probe (`None` once switched / off). See
    /// [`REEVAL_WINDOW`].
    relay_reeval: Option<ReEvalState>,
    mode_line: String,
    /// Window title base (host label) — starts as `opts.window_title`, replaced live when the
    /// host's advertised name arrives via `title_slot`.
    title_base: String,
    title_slot: Option<std::sync::Arc<std::sync::Mutex<String>>>,
    /// The settings profile this session resolved with, for the stats overlay's first line
    /// ("which profile am I on?"). `None` = the global defaults, and nothing is shown.
    profile: Option<String>,
    /// The latch grid the pump's PhaseReports read (see `session::LatchGrid`), written by
    /// the 1 Hz present-timing fold. `None` = the session didn't advertise phase lock
    /// (no present-wait, or an embedder that opted out).
    latch_grid: Option<Arc<session::LatchGrid>>,
    /// Live host↔client clock offset handle (None until Connected): loaded per present so
    /// mid-stream re-syncs keep the end-to-end number honest after an NTP step / drift.
    clock_offset: Option<Arc<std::sync::atomic::AtomicI64>>,
    /// Where the audio plane reads the video leg it must land with (ns). Published on every
    /// presented frame; see the two `e2e` sites. The presenter deliberately knows nothing about
    /// audio beyond writing this number.
    video_e2e: Option<Arc<std::sync::atomic::AtomicU64>>,
    hdr: bool,
    /// The presented lane shows a PQ stream RAW — no tone-map pass ran — so the OSD badge
    /// reads `HDR→SDR (raw)` instead of claiming one that never did.
    ///
    /// Nothing sets it since M8. It used to mark the software lane, which arrived as
    /// swscale RGBA and skipped the CSC pass entirely; that lane now uploads planes into
    /// the same planar CSC pass as the hardware lanes and tone-maps in mode 1 like them.
    /// Kept — not deleted — because the badge's distinction is real and the next lane that
    /// bypasses the pass must be able to say so rather than quietly claim a tone-map.
    hdr_untonemapped: bool,
    // Presenter-side 1 s window (design/stats-unification.md): end-to-end
    // capture→displayed (host-clock corrected) p50+p95, display = decoded→displayed p50.
    win_e2e_us: Vec<u64>,
    win_disp_us: Vec<u64>,
    /// The display stage's two halves (present-timing sessions only): decoded→submit and
    /// submit→on-glass. See [`PresentedWindow::pace_ms`].
    win_pace_us: Vec<u64>,
    win_latch_us: Vec<u64>,
    win_start: Instant,
    presented: PresentedWindow,
    /// The intent engine (design/desktop-presentation-rebuild.md WP2): the decoded-frame
    /// store between the wake channel and the present call — a newest-wins slot under
    /// the latency intent (behaviorally the shipped drain), the smoothing FIFO under
    /// smoothness. NOTE: a smoothing store holds decoder-pool frames (Vulkan-Video
    /// AVFrames) up to `buffer` deep on top of the depth-2 wake channels — within pool
    /// headroom for 1..=3, but any deeper store must revisit pool sizing.
    store: FrameStore<Paced>,
    /// The panel latch grid (present-wait glass stamps; submit-anchored fallback) — the
    /// smoothness slot clock, and the values published to the host-facing `latch_grid`.
    clock: LatchClock,
    /// Plays smoothness frames out on the SOURCE's cadence instead of on their arrival
    /// instant — inert under latency, which never folds a frame into it.
    pacer: SourcePacer,
    /// The SOURCE's nominal frame interval: the negotiated STREAM mode's refresh, never
    /// the panel's. It is the cushion's ceiling, so it has to describe the cadence the host
    /// produces — on a 120 fps stream shown on a 60 Hz panel the panel's period would
    /// license twice the hold the source's own cadence can justify.
    source_interval_ns: i64,
    /// The FIFO glass budget (one undisplayed present in flight) — inert off FIFO modes
    /// or without present timing.
    gate: PresentGate,
    /// Is variable refresh actually live? Measured from the same on-glass stamps (no
    /// portable query exists) — see [`CadenceProbe`].
    cadence: CadenceProbe,
    /// The DISPLAY MODE's refresh period — the vblank grid presents quantize to when
    /// VRR is off, and so the cadence probe's reference. Deliberately not the learned
    /// period (see the probe's call site).
    mode_period_ns: u64,
    /// Smoothness slot-pick margin: starts 0 (a fixed lead is pure display tax —
    /// measured on Android), widens +500 µs per >2-miss window toward 2.5 ms.
    margin_ns: u64,
    /// This window's latch misses (a present that reached glass > 1.5 latch periods
    /// after submit) — the adaptive margin's error signal.
    win_misses: u32,
    /// Host repeats taken in this window (`USER_FLAG_REPEAT`): shown on arrival, kept
    /// out of the cadence clock.
    win_repeats: u32,
    /// This window's peak undisplayed-presents-in-flight (present timing only).
    win_out_max: usize,
    /// One-shot log latch: smoothness was requested but a PyroWave stream collapsed the
    /// store to latency (its plane-ring retirement assumes the newest-wins hand-off).
    #[cfg(all(any(target_os = "linux", windows), feature = "pyrowave"))]
    pyro_latency_forced: bool,
    // Hardware-path health: a failure streak (or a device with no import support at
    // all) demotes the decoder to software via the shared flag — once per session.
    dmabuf_demoted: bool,
    /// PyroWave present has no demote rung (nothing else decodes the codec), so a
    /// persistent non-device-lost present failure would warn on every frame. Latch it:
    /// warn on the first failure of a streak, then stay quiet until a present succeeds.
    #[cfg(all(any(target_os = "linux", windows), feature = "pyrowave"))]
    pyro_present_warned: bool,
    /// The same latch for the SOFTWARE lane, which since M8 has real failure modes (three
    /// plane images + their allocations and views, rebuilt on every size change, plus a
    /// render pass) and — being the ladder's LAST rung — nothing left to demote to.
    cpu_present_warned: bool,
    hw_fails: u32,
    /// The OSD's text (multi-line; rebuilt each Stats window and on a live tier cycle).
    osd_text: String,
    /// The last pump window, kept so a Ctrl+Alt+Shift+S tier cycle can re-render the
    /// OSD immediately instead of waiting up to 1 s for the next Stats event.
    last_stats: Option<Stats>,
    /// Match-window (D2) debounce state: the last resize event's stamp. `Some` = a
    /// resize is pending; the tick fires the request once ~400 ms pass with no further
    /// size events (never per drag-frame — each accepted switch is a full host rebuild).
    resize_pending: Option<Instant>,
    /// When the last `Reconfigure` was sent — the ≥ 1 s spacing between requests (D2).
    /// The accept ack round-trips in milliseconds (it precedes the host's rebuild), so
    /// this spacing also serializes: at most ~one request is ever outstanding.
    resize_sent_at: Option<Instant>,
    /// The last size actually requested. Each distinct size is requested at most once:
    /// this both implements "don't re-request a rejected size until it changes" (D2) and
    /// keeps a host-side rollback (accept ack, rebuild failed, corrective ack restored
    /// the old mode) from looping request → rollback → request forever.
    resize_requested: Option<(u32, u32)>,
    /// The connector mode last shown in the HUD/title — a change (an accepted switch's
    /// ack, or a corrective rollback) refreshes both.
    shown_mode: Option<Mode>,
    /// Resize-in-progress overlay (scrim + spinner) — armed by [`resize_tick`] when it
    /// requests a switch, cleared when a decoded frame reaches the target (or on timeout).
    resize_overlay: ResizeIndicator,
    /// The last presented frame's video dimensions — the source rect touch passthrough
    /// maps a finger into (the video is letterboxed within the window, so a finger's
    /// window-normalized position must be re-based onto the content rect). `None` until
    /// the first frame; touches before then have nothing to map onto and are dropped.
    last_video: Option<(u32, u32)>,
    /// Client-side cursor rendering (M2 cursor channel) — created with the connector; inert
    /// when the host didn't negotiate the channel.
    cursor_chan: Option<crate::cursor::CursorChannel>,
    /// Last observed `relative_hint` (M3): the auto-flip fires on CHANGES only, so it never
    /// fights a user who chorded away from the hinted model.
    last_hint: Option<bool>,
    /// The user flipped the model manually (⌃⌥⇧M) — the standing hint stops driving until
    /// the HOST's intent next changes (a fresh hint edge clears this and applies).
    hint_override: bool,
    /// Last `CursorRenderMode.client_draws` told to the host (§8 mid-stream render flip);
    /// `None` = nothing sent yet. Edge-detected each iteration from the live mouse model, so
    /// the chord, the M3 auto-flip, and engage/release all reconcile through one path.
    sent_client_draws: Option<bool>,
    /// The session's effective access (per-client access §7): the Welcome's advert, then
    /// every mid-session `AccessUpdate` (latest wins). Drives the capture gating, the
    /// overlay chip, and which held state a live edit flushes. The default — full
    /// control, permanent, what every old host decodes to — renders today's look
    /// unchanged: no chip, everything enabled.
    access: pf_client_core::access::SessionAccess,
    /// A transient access toast ("Access is now Controller only", "Access ends in 5 m")
    /// and when it went up — cleared after [`ACCESS_NOTICE_S`]. Rides the hint-pill slot
    /// with priority: an access change outranks "click to capture" for a few seconds.
    access_notice: Option<(String, Instant)>,
    /// The params this session was started with, kept so a codec fallback can re-dial
    /// with `exclude_codecs` widened — see [`SessionEvent::CodecFallback`]. Cloned once
    /// per session start, so anything the SESSION changed after launch (an accepted mode
    /// switch) is not in here and the retry re-reads it from the connector.
    ///
    /// The latch grid rides along by `Arc` on purpose — it is the presenter's, not the
    /// session's. `force_software` does NOT: it is a per-session demote latch, and the
    /// retry replaces it (a fallback would otherwise open on software).
    params: SessionParams,
}

/// Loss probe → relay fallback: stats-window accumulation while the probe is
/// live. Armed at connect when the session carries a relay endpoint AND a WG
/// retarget handle; decided once (switch or stay), never re-armed — and a
/// session that already switched never probes again (the shared
/// `relay.active` in params survives the re-dial).
struct RelayProbeState {
    /// When the probe armed — the age cap's zero (a still desktop can take the
    /// full 8 s to gather a 60-AU sample).
    started: Instant,
    /// Counted stats windows, ≈ seconds of coverage.
    coverage: Duration,
    frames: u64,
    lost: u64,
}

/// The probe coverage before a verdict (~2.5 s of video).
const RELAY_PROBE_COVERAGE: Duration = Duration::from_millis(2500);
/// The probe's hard age cap: at 8 s the verdict runs on whatever sample
/// exists (a still desktop's repeat-only AUs accumulate slowly). Below the
/// minimum sample with no loss evidence, the answer is "stay direct".
const RELAY_PROBE_MAX_AGE: Duration = Duration::from_secs(8);
/// Connected but no frame presented: try the relay before blaming the decoder.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(4);

fn first_frame_timeout(
    active: bool,
    on_relay: bool,
    has_video: bool,
    connected_for: Duration,
    has_route: bool,
) -> bool {
    !active && !on_relay && !has_video && has_route && connected_for >= FIRST_FRAME_TIMEOUT
}

/// Fewest counted AUs before a verdict may trip. AU-level, not fresh-frame
/// level (the stillness fix): repeat/keepalive AUs are samples too — the wire
/// carries them and the link drops them the same way — so a still desktop's
/// loss still trips the switch; 60 keeps the early-exit quick on live video.
const RELAY_PROBE_MIN_FRAMES: u64 = 60;

/// `YUNHUAN_RELAY_LOSS_PPM`: the windowed unrecoverable-frame share that
/// switches the session to the relay. Default 3 % (30 000 ppm).
fn relay_loss_threshold_ppm() -> u32 {
    std::env::var("YUNHUAN_RELAY_LOSS_PPM")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(30_000)
}

/// The probe verdict: enough samples ON THE WIRE, and the loss share at/over the
/// threshold. `lost`/`frames` are AU counts over the probe coverage. The sample gate
/// counts frames+lost — a catastrophic link delivers almost nothing, so gating on
/// received frames alone would read exactly the worst links as "no evidence, stay
/// direct" (271 lost / 35 received really happened in the field).
fn relay_probe_verdict(lost: u64, frames: u64, threshold_ppm: u32) -> bool {
    frames + lost >= RELAY_PROBE_MIN_FRAMES
        && lost.saturating_mul(1_000_000)
            >= (frames + lost).saturating_mul(u64::from(threshold_ppm))
}

/// Rolling re-evaluation (B): after the connect-time probe, the link is judged over a
/// sliding aggregate of recent 10 s windows — a link that degrades mid-session (or one
/// whose loss arrives in bursts that never string K consecutive 30 s windows together)
/// must still switch. Sparse windows (too few AUs — a still desktop's repeat-only
/// trickle) are skipped so they neither dilute nor fabricate evidence.
const REEVAL_WINDOW: Duration = Duration::from_secs(10);
const REEVAL_K: u32 = 3;

/// The re-eval verdict over a window sequence (oldest → newest): true when the LAST
/// `k` non-sparse windows' AGGREGATE loss share reaches the threshold. Aggregate, not
/// consecutive: a link that loses 20 % in every other window is exactly the one that
/// must switch, and a per-window streak rule never fires on it.
fn reeval_verdict(windows: &[(u64, u64)], threshold_ppm: u32, min_frames: u64, k: u32) -> bool {
    let mut frames = 0u64;
    let mut lost = 0u64;
    let mut counted = 0u32;
    for &(f, l) in windows.iter().rev() {
        if f + l < min_frames {
            continue;
        }
        frames += f;
        lost += l;
        counted += 1;
        if counted == k {
            break;
        }
    }
    counted == k
        && lost.saturating_mul(1_000_000) >= (frames + lost).saturating_mul(u64::from(threshold_ppm))
}

/// One open re-eval window plus the last K closed ones (the verdict reads them
/// through [`reeval_verdict`]).
struct ReEvalState {
    win_start: Instant,
    win_frames: u64,
    win_lost: u64,
    windows: std::collections::VecDeque<(u64, u64)>,
}

impl ReEvalState {
    fn new() -> ReEvalState {
        ReEvalState {
            win_start: Instant::now(),
            win_frames: 0,
            win_lost: 0,
            windows: std::collections::VecDeque::new(),
        }
    }

    /// Close the open window onto the history (capped at K+1 — the verdict only
    /// reads the tail) and answer it.
    fn close(&mut self, threshold_ppm: u32) -> bool {
        self.win_start = Instant::now();
        let frames = std::mem::take(&mut self.win_frames);
        let lost = std::mem::take(&mut self.win_lost);
        self.windows.push_back((frames, lost));
        while self.windows.len() > (REEVAL_K + 1) as usize {
            self.windows.pop_front();
        }
        let seq: Vec<(u64, u64)> = self.windows.iter().copied().collect();
        reeval_verdict(&seq, threshold_ppm, RELAY_PROBE_MIN_FRAMES, REEVAL_K)
    }
}

impl RelayProbeState {
    fn arm(params: &SessionParams) -> Option<RelayProbeState> {
        let armed = !params.relay.via.is_empty()
            && params.relay.retarget.is_some()
            && !params.relay.active.load(Ordering::Relaxed);
        armed.then(|| RelayProbeState {
            started: Instant::now(),
            coverage: Duration::ZERO,
            frames: 0,
            lost: 0,
        })
    }
}

impl StreamState {
    /// `wake`: pushes a [`FrameWake`] SDL event as each decoded frame lands, via a tiny
    /// forwarder thread that owns the pump's frame channel. This is what lets the run
    /// loop BLOCK in `wait_event_timeout` (instead of a 1 ms poll — measured as a full
    /// core burned at any frame rate) yet still present a frame the instant it arrives:
    /// input events and frames both wake the same wait. The forwarder exits when the
    /// pump drops its sender (session end/shutdown).
    fn new(
        params: SessionParams,
        force_software: Arc<AtomicBool>,
        wake: sdl3::event::EventSender,
        priority: PresentPriority,
        native_refresh_hz: u32,
        title_base: String,
        title_slot: Option<std::sync::Arc<std::sync::Mutex<String>>>,
    ) -> StreamState {
        let profile = params.profile.clone();
        // The rate we ASKED for, until the Welcome resolves it (`Connected` below). No
        // frames flow before that, so this only ever has to be sane, not right.
        let source_interval_ns = frame_interval_ns(params.mode.refresh_hz, native_refresh_hz);
        // The presenter's half of phase-locked capture: it writes the latch grid the
        // pump reads (see `LatchGrid`), so keep the Arc before the params move. `None`
        // when the session didn't advertise the cap — the 1 Hz fold then skips the work.
        let latch_grid = params.phase_lock.then(|| params.latch_grid.clone());
        // Kept for a codec-fallback re-dial (`SessionEvent::CodecFallback`).
        let retry_params = params.clone();
        let relay_probe = RelayProbeState::arm(&params);
        // Re-evaluate direct links and relay nodes alike. Manual direct is the only latched
        // state; on a relay, a second configured node remains available for one failover.
        let relay_reeval = if params.relay.via.is_empty()
            || params.relay.retarget.is_none()
            || (params.relay.active.load(Ordering::Relaxed)
                && !params.relay.on_relay.load(Ordering::Relaxed))
            || (params.relay.on_relay.load(Ordering::Relaxed)
                && params.relay.node_failover_used.load(Ordering::Relaxed))
        {
            None
        } else {
            Some(ReEvalState::new())
        };
        let handle = session::start(params);
        let (wake_tx, wake_rx) = async_channel::bounded(2);
        let pump_rx = handle.frames.clone();
        let _ = std::thread::Builder::new()
            .name("pf-frame-wake".into())
            .spawn(move || {
                while let Ok(f) = pump_rx.recv_blocking() {
                    let _ = wake_tx.force_send(f); // newest wins, like the pump's queue
                    let _ = wake.push_custom_event(FrameWake);
                }
            });
        StreamState {
            handle,
            frames: wake_rx,
            connector: None,
            connected_at: None,
            capture: None,
            cursor_chan: None,
            access: pf_client_core::access::SessionAccess::default(),
            access_notice: None,
            last_hint: None,
            hint_override: false,
            sent_client_draws: None,
            force_software,
            canceled: false,
            ready_announced: false,
            relay_probe,
            relay_reeval,
            mode_line: String::new(),
            title_base,
            title_slot,
            profile,
            latch_grid,
            clock_offset: None,
            video_e2e: None,
            hdr: false,
            hdr_untonemapped: false,
            win_e2e_us: Vec::with_capacity(256),
            win_disp_us: Vec::with_capacity(256),
            win_pace_us: Vec::with_capacity(256),
            win_latch_us: Vec::with_capacity(256),
            win_start: Instant::now(),
            presented: PresentedWindow::default(),
            store: FrameStore::new(usize::from(priority.fifo_capacity())),
            clock: LatchClock::new(native_refresh_hz),
            pacer: SourcePacer::new(),
            source_interval_ns,
            gate: PresentGate::default(),
            cadence: CadenceProbe::new(),
            mode_period_ns: 1_000_000_000 / u64::from(native_refresh_hz.max(1)),
            margin_ns: 0,
            win_misses: 0,
            win_repeats: 0,
            win_out_max: 0,
            #[cfg(all(any(target_os = "linux", windows), feature = "pyrowave"))]
            pyro_latency_forced: false,
            dmabuf_demoted: false,
            #[cfg(all(any(target_os = "linux", windows), feature = "pyrowave"))]
            pyro_present_warned: false,
            cpu_present_warned: false,
            hw_fails: 0,
            osd_text: String::new(),
            last_stats: None,
            resize_pending: None,
            resize_sent_at: None,
            resize_requested: None,
            shown_mode: None,
            resize_overlay: ResizeIndicator::default(),
            last_video: None,
            params: retry_params,
        }
    }

    /// Stop the pump and JOIN its thread — required before any device-wide idle or
    /// teardown (the pump submits decode work to the shared device). Quick: the pump
    /// notices `stop` within its 20 ms receive timeout, and on a normal end it's
    /// already returning.
    fn shutdown(mut self) {
        self.handle.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.handle.thread.take() {
            let _ = t.join();
        }
    }

    /// Deliberate user exit (chord / window close): release capture, close with
    /// QUIT_CLOSE_CODE so the host tears down instead of lingering, stop the pump.
    /// The pump then emits `Ended(None)` — the loop's normal end path picks it up.
    fn request_quit(&mut self) {
        if let Some(cap) = &mut self.capture {
            cap.release(true);
        }
        if let Some(c) = &self.connector {
            c.disconnect_quit();
        }
        self.handle.stop.store(true, Ordering::SeqCst);
    }

    /// The event-loop wait bound: a smoothness stream with a frame in hand sleeps only to
    /// the pass that can still serve it; everything else keeps the 15 ms housekeeping tick
    /// (frames, input, and present completions all wake the loop early anyway).
    ///
    /// ⚠ This is the present decision's mirror and has to stay one — it answers "when does
    /// that decision first say yes?", so a rule changed on one side and not the other
    /// oversleeps a smooth stream straight past its own due time.
    fn wake_timeout(&self) -> Duration {
        const TICK: Duration = Duration::from_millis(15);
        if !self.store.is_smoothing() {
            return TICK;
        }
        let Some(p) = self.store.front() else {
            return TICK;
        };
        // Free-running presents at the due time itself. Snapping presents once the slot the
        // frame is aimed at is the next one still reachable — one period, less the submit
        // lead, before it. Before the first on-glass stamp there is no grid and
        // `next_slot_after` answers "one period from the query" instead, so the decision's
        // slot moves with `now` and the frame is servable a period sooner; mirror that too,
        // or a session's opening frames sit in the store for a refresh they never owed.
        let lead_ns = self.clock.period_ns() as i64 + self.margin_ns as i64;
        let wake_ns = if self.pacer.free_running() {
            p.due_ns
        } else if self.clock.anchor_ns() == 0 {
            p.due_ns - lead_ns
        } else {
            self.clock.next_slot_after(p.due_ns.max(0) as u64) as i64 - lead_ns
        };
        Duration::from_nanos(wake_ns.saturating_sub(session::now_ns() as i64).max(0) as u64)
            .clamp(Duration::from_millis(1), TICK)
    }
}

/// One frame at `refresh_hz`, in ns — the SOURCE's nominal interval, and so the cadence
/// cushion's ceiling.
///
/// The negotiated stream mode's refresh is the only source-rate signal a client has, and it
/// is the right one: it is the rate the host's virtual output runs at, so it bounds the
/// cadence the capture can produce. The MEASURED fps would be the tempting alternative and
/// is the wrong answer — it sags exactly when the transport is struggling, which is when a
/// ceiling derived from it would start licensing a bigger hold.
///
/// `0` = the mode asked for "native", which the host resolves to the display this client
/// reported; that display's rate is therefore what it will produce. Neither known falls
/// back to 60 Hz, the same last resort [`native_mode`]'s caller takes.
fn frame_interval_ns(refresh_hz: u32, fallback_hz: u32) -> i64 {
    let hz = match (refresh_hz, fallback_hz) {
        (0, 0) => 60,
        (0, f) => f,
        (r, _) => r,
    };
    1_000_000_000 / i64::from(hz)
}

/// Whether a present error is `VK_ERROR_DEVICE_LOST` anywhere in its chain. A lost
/// device is unrecoverable by spec — every object on it (decoder frames, swapchain,
/// the Skia context) is dead, and the demote-to-software path would rebuild the
/// decoder against that same dead device (observed live 2026-07-09: the decode lane wedges
/// inside the rebuild, the decode thread never returns, and the client zombies with
/// the pump flushing a never-draining backlog every 2 s). The only correct response
/// is to fail the session loudly and let the shell relaunch.
fn device_lost(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|c| c.downcast_ref::<ash::vk::Result>() == Some(&ash::vk::Result::ERROR_DEVICE_LOST))
}

fn build_session_window(
    video: &sdl3::VideoSubsystem,
    opts: &SessionOpts,
    with_vulkan: bool,
) -> Result<sdl3::video::Window> {
    let (ww, wh) = opts.window_size.unwrap_or((1280, 720));
    let mut b = video.window(&opts.window_title, ww.max(320), wh.max(200));
    match opts.window_pos {
        Some((x, y)) => b.position(x, y),
        None => b.position_centered(),
    };
    b.resizable().high_pixel_density();
    if with_vulkan {
        b.vulkan();
    }
    if opts.fullscreen {
        b.fullscreen();
    }
    b.build().context("SDL window")
}

#[cfg(windows)]
fn create_presenter(
    video: &sdl3::VideoSubsystem,
    opts: &SessionOpts,
) -> Result<(sdl3::video::Window, Presenter)> {
    let pref = crate::vk::PresentPref {
        vsync: opts.vsync,
        allow_vrr: opts.allow_vrr,
        fullscreen: opts.fullscreen,
        ..Default::default()
    };
    let forced = std::env::var_os("YUNHUAN_FORCE_D3D11").is_some_and(|v| v == "1");
    if !forced {
        match build_session_window(video, opts, true) {
            Ok(window) => match Presenter::new_vulkan(&window, pref) {
                Ok(p) => return Ok((window, p)),
                Err(e) => tracing::warn!(
                    error = %format!("{e:#}"),
                    "Vulkan presenter unavailable — switching to D3D11 compatibility mode"
                ),
            },
            Err(e) => tracing::warn!(
                error = %format!("{e:#}"),
                "Vulkan window creation failed — switching to D3D11 compatibility mode"
            ),
        }
    } else {
        tracing::warn!("YUNHUAN_FORCE_D3D11=1 — using the D3D11 compatibility presenter");
    }
    let window = build_session_window(video, opts, false)?;
    let presenter = Presenter::new_d3d11(&window, opts.vsync)?;
    println!("{{\"presenter\":\"d3d11\"}}");
    Ok((window, presenter))
}

#[cfg(not(windows))]
fn create_presenter(
    video: &sdl3::VideoSubsystem,
    opts: &SessionOpts,
) -> Result<(sdl3::video::Window, Presenter)> {
    let window = build_session_window(video, opts, true)?;
    let presenter = Presenter::new_vulkan(
        &window,
        crate::vk::PresentPref {
            vsync: opts.vsync,
            allow_vrr: opts.allow_vrr,
            fullscreen: opts.fullscreen,
            ..Default::default()
        },
    )
    .context("vulkan presenter")?;
    Ok((window, presenter))
}

fn run_inner(mut opts: SessionOpts, mut mode: ModeCtl) -> Result<Option<Outcome>> {
    // Before any window exists: unpackaged runs adopt the shell's AppUserModelID so the
    // shell⇄session windows group as one taskbar app (win32.rs; MSIX identity wins).
    #[cfg(windows)]
    crate::win32::set_app_user_model_id();
    sdl3::hint::set("SDL_JOYSTICK_THREAD", "1");
    // Alt+F4 must be a forwarded key and nothing more: SDL's default answers a captured
    // WM_SYSKEYDOWN F4 with a synthetic window-close request, which is a LOCAL effect of a key
    // the user aimed at the host. Off means the stream window never interprets it (the app's own
    // close paths — Event::Quit, the chords — are untouched).
    sdl3::hint::set("SDL_WINDOWS_CLOSE_ON_ALT_F4", "0");
    // Hold SDL's Valve HIDAPI drivers off BEFORE SDL_Init: the Deck driver clears the pad's
    // digital mappings at *enumeration*, which is part of bringing the gamepad subsystem up, so a
    // hint set after `sdl.gamepad()` — where this used to live, inside GamepadService::pumped —
    // only detached a driver that had already killed the built-in trackpad-mouse system-wide. The
    // symptom was the Deck losing its trackpad cursor at the start of every session until the
    // firmware watchdog restored lizard mode. They are still enabled for an attached session.
    pf_client_core::gamepad::preinit_disable_valve_hidapi();
    // A touchscreen (the Deck's glass) is forwarded as REAL touch passthrough below — so
    // suppress SDL's default synthesis of mouse events from touch. Left on, every touch
    // ALSO warps a synthetic mouse to the touch point, which under the stream's relative
    // mouse lock becomes a large positive delta that walks the host cursor into the
    // bottom-right corner (the reported bug). The menu/library is keyboard+gamepad-driven
    // and consumes no mouse, so nothing wanted these synthetic events anyway.
    sdl3::hint::set("SDL_TOUCH_MOUSE_EVENTS", "0");
    // The Wayland `app_id` (and X11 WM_CLASS) — compositors match it against
    // io.unom.Punktfunk.desktop for the window/taskbar icon. Without it SDL uses a generic
    // identity and the session window gets the default-Wayland icon (the Linux analog of
    // the AppUserModelID adoption above).
    sdl3::hint::set("SDL_APP_ID", "io.unom.Punktfunk");
    // `YUNHUAN_DRM_CARD=<n>` → SDL's KMSDRM device index, for a compositor-less (kiosk/embedded)
    // run. SDL enumerates /dev/dri/card* and takes the first one it can open, which on a
    // multi-GPU box is regularly the WRONG one: measured on a two-card machine it chose the card
    // a live compositor already held DRM master on and failed at swapchain creation, while the
    // idle card with the connected display sat unused. There is no reliable way to pick from
    // inside the process (detecting "already mastered" needs the ioctl that taking master IS), so
    // this stays an explicit operator choice rather than fragile auto-detection.
    // Ignored unless the kmsdrm backend is actually in use.
    if let Ok(card) = std::env::var("YUNHUAN_DRM_CARD") {
        if card.chars().all(|c| c.is_ascii_digit()) && !card.is_empty() {
            tracing::info!(
                card,
                "YUNHUAN_DRM_CARD: pinning SDL's KMSDRM device index"
            );
            sdl3::hint::set("SDL_KMSDRM_DEVICE_INDEX", &card);
        } else {
            tracing::warn!(
                card,
                "YUNHUAN_DRM_CARD must be a card NUMBER (e.g. 0) — ignoring"
            );
        }
    }
    let sdl = sdl3::init().context("SDL init")?;
    let video = sdl.video().context("SDL video")?;
    let events = sdl.event().context("SDL events")?;
    events
        .register_custom_event::<FrameWake>()
        .map_err(|e| anyhow::anyhow!("register FrameWake event: {e}"))?;
    events
        .register_custom_event::<crate::transfer::TransferNotice>()
        .map_err(|e| anyhow::anyhow!("register TransferNotice event: {e}"))?;
    let command_connection = crate::command::shared_connection();
    if let Err(e) = crate::command::spawn_stdin(command_connection.clone()) {
        tracing::warn!(error = %e, "command stdin thread did not spawn");
    }
    let (mut window, mut presenter) = create_presenter(&video, &opts)?;
    // The exe-embedded icon onto the title bar/taskbar/Alt-Tab (SDL's class icon is the
    // generic default); a no-op for exes that embed none.
    #[cfg(windows)]
    crate::win32::stamp_window_icon(&window);
    // A valid black frame immediately — the window is honest while the connect runs.
    presenter.present(&window, FrameInput::Redraw, None)?;

    // `YUNHUAN_PRESENTER=arrival` — the legacy drain, the intent engine's field-A/B
    // kill switch (the Android sysprop pattern: no rebuild to bisect a pacing suspicion).
    let arrival_override = std::env::var("YUNHUAN_PRESENTER").ok().as_deref() == Some("arrival");
    let present_priority = if arrival_override {
        tracing::info!("YUNHUAN_PRESENTER=arrival — presentation pacing disabled");
        PresentPriority::Latency
    } else {
        opts.present_priority
    };
    let pacing_active = !arrival_override;
    let present_debug = std::env::var_os("YUNHUAN_PRESENT_DEBUG").is_some();
    // Present completions wake the loop exactly like decoded frames: a glass-gate
    // reopen or a smoothness slot must not wait out the event timeout.
    {
        let sender = events.event_sender();
        presenter.set_present_wake(Box::new(move || {
            let _ = sender.push_custom_event(FrameWake);
        }));
    }
    // Browse mode is "ready" the moment the library window presents — there may never be
    // a stream. (Single mode announces on the first VIDEO frame instead, further down, so
    // a shell only yields to a window that actually shows the stream.)
    if opts.json_status && matches!(mode, ModeCtl::Browse(_)) {
        println!("{{\"ready\":true}}");
    }

    // Operator preference on top of the display's own DPI scale — for a TV across the room, or to
    // shrink chrome that a compositor reports an aggressive scale for. Read once (a preference,
    // not session state); the DPI part is re-read per frame.
    let osd_scale_pref = std::env::var("YUNHUAN_OSD_SCALE")
        .ok()
        .and_then(|s| s.trim().parse::<f32>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(1.0);

    let mut overlay = opts.overlay.take();
    if presenter.is_compatibility() {
        tracing::warn!("D3D11 compatibility mode: Vulkan overlay and HDR are disabled");
        overlay = None;
    } else if let Some(o) = overlay.as_mut() {
        let device = presenter.shared_device().expect("Vulkan presenter has a device");
        if let Err(e) = o.init(&device) {
            if matches!(mode, ModeCtl::Browse(_)) {
                return Err(e).context("console UI init (required for --browse)");
            }
            tracing::warn!(error = %format!("{e:#}"),
                "console-UI overlay init failed — continuing without it");
            overlay = None;
        }
    }

    let gamepad_subsystem = sdl.gamepad().context("SDL gamepad")?;
    let (gamepad, mut pump) = GamepadService::pumped(gamepad_subsystem);
    let escape_rx = gamepad.escape_events();
    let disconnect_rx = gamepad.disconnect_events();
    let menu_rx = gamepad.menu_events();
    if matches!(mode, ModeCtl::Browse(_)) {
        // Menu mode for the launcher's lifetime (an attached session supersedes
        // translation automatically — the GTK launcher never turned it off either).
        gamepad.set_menu_mode(true);
    }
    // Gaming Mode's Steam menu / QAM drive the SAME physical pad we forward, and gamescope
    // never takes our X focus away (it resolves focus per Xwayland ctx, and we are alone in
    // ours), so SDL's own background-input gate cannot fire there. `None` everywhere else,
    // where window focus IS the signal — see the FocusLost/FocusGained arms below.
    #[cfg(target_os = "linux")]
    let overlay_focus = pf_client_core::overlay_focus::OverlayFocus::start();
    // Two independent reasons the pad is not ours — window focus and the gamescope overlay —
    // OR'd into ONE value that is pushed to the service on an edge. Kept as separate inputs
    // rather than one flag each source writes: either would otherwise clear the other's mask
    // (a focus-loss mask undone by the next overlay poll saying "no overlay", and vice versa).
    let mut focus_lost = false;
    let mut mask_applied = false;

    // The native display mode — the `0 = native` fallback for the requested stream mode
    // (the GTK client reads the monitor under its window; same idea).
    let native = window
        .get_display()
        .and_then(|d| d.get_mode())
        .map(|m| native_mode(m.w, m.h, m.pixel_density, m.refresh_rate))
        .ok()
        // A zero-sized mode is as useless as no mode at all — only `Err` used to reach
        // the fallback, so a display that reported 0×0 streamed a 0×0 request.
        .filter(|m: &Mode| m.width > 0 && m.height > 0)
        .unwrap_or(Mode {
            width: 1920,
            height: 1080,
            refresh_hz: 60,
        });

    let mut stream: Option<StreamState> = match &mut mode {
        ModeCtl::Single(build) => {
            let force_software = Arc::new(AtomicBool::new(false));
            let mut params = build(
                &gamepad,
                native,
                force_software.clone(),
                presenter.vulkan_decode(),
            );
            if presenter.is_compatibility() {
                params.video_caps = 0;
            }
            if opts.match_window.is_some() {
                apply_match_window(
                    &mut params,
                    &window,
                    opts.render_scale,
                    opts.render_scale_max_dim,
                );
            }
            Some(StreamState::new(
                params,
                force_software,
                events.event_sender(),
                present_priority,
                native.refresh_hz,
                opts.window_title.clone(),
                opts.title_slot.clone(),
            ))
        }
        ModeCtl::Browse(_) => None,
    };

    let mut event_pump = sdl
        .event_pump()
        .map_err(|e| anyhow::anyhow!("SDL event pump: {e}"))?;
    let mouse = sdl.mouse();

    let mut fullscreen = opts.fullscreen;
    // Latched for the loop's life, like the other input models: `opts` is borrowed mutably
    // for its callbacks at several of the `apply_capture` sites.
    let inhibit_shortcuts = opts.inhibit_shortcuts;
    let mut stats_verbosity = opts.stats_verbosity;
    // The user's explicit mouse-model choice (the M chord), remembered across in-process
    // session REBUILDS (codec-fallback / menu codec redial): a fresh `Capture` is built per
    // `Connected`, and without this it would silently revert to the launch-time settings —
    // the field report's "game entry flipped my desktop mode to capture and exiting never
    // restored it". `None` = no manual choice yet — the launch settings rule. The M3
    // host-hint still outranks it after a rebuild (its edge re-fires off the fresh
    // `last_hint`; the menu's auto-flip never writes here — it is temporary by design.
    let mut user_mouse_desktop: Option<bool> = None;
    let mut transfer_notice = String::new();
    let mut switch_notice = String::new();
    let mut overlay_frame: Option<OverlayFrame> = None;
    // SDL text input tracks the overlay's editing state (started = IME/`TextInput`
    // events on desktop, and the door Steam's on-screen keyboard types through under
    // gamescope). Toggled edge-wise — start/stop are not free on Wayland.
    let mut text_input_on = false;
    // The stream control menu's VIRTUAL cursor, in window pixels: while the pointer is
    // captured-relative (locked + hidden, mouse events carry only deltas) this is what
    // aims at the menu's button. Re-synced to the window center whenever the real cursor
    // is free — SDL's relative mode warps the real cursor to the center on engage, so
    // the center is where the virtual one picks up from.
    let mut menu_cursor = (0.0f32, 0.0f32);
    // One-shot latches for the menu diagnostics (INFO — the client log doesn't carry
    // debug): the virtual-cursor source at the 0xD0 sync site, and the first
    // captured-relative click's route + verdict in the MouseButtonDown arm.
    let mut menu_sync_logged = false;
    let mut menu_sync_sample_logged = false;
    let mut menu_click_logged = false;
    // The menu panel's auto mouse-model flip (open = press M for the user, close = flip
    // back): `menu_auto_desktop` = WE put the session into the desktop model when the
    // panel opened; `menu_auto_released` = we RELEASED capture instead (the abs_ok=false
    // fallback). Both restore only if the state is still ours (a mid-panel M/Q from the
    // user wins and is left alone).
    let mut menu_open_prev = false;
    let mut menu_auto_desktop = false;
    let mut menu_auto_released = false;

    let outcome = 'main: loop {
        // --- SDL events (input, window, gamepads) ---------------------------------------
        // Block in SDL's own wait: input/window events AND decoded frames (the wake
        // forwarder's FrameWake) all land in this one queue, so the loop wakes exactly
        // when there is work — a short-timeout poll here burned a full core (measured;
        // the timeout only bounds stop-flag/pump-tick latency now). In browse-idle the
        // per-iteration FIFO present vsync-throttles the loop anyway. A smoothness
        // stream tightens the bound to its next latch-slot deadline.
        let timeout = stream
            .as_ref()
            .map_or(Duration::from_millis(15), |st| st.wake_timeout());
        let first = event_pump.wait_event_timeout(timeout);
        let mut queued: Vec<Event> = Vec::new();
        if let Some(e) = first {
            queued.push(e);
        }
        while let Some(e) = event_pump.poll_event() {
            queued.push(e);
        }
        for event in queued {
            // The console UI sees input first: a consumed event (the library's keyboard
            // navigation, a menu) never reaches capture/forwarding.
            if let Some(o) = overlay.as_mut() {
                if o.handle_event(&event) {
                    continue;
                }
                // …and the same for mouse/touch, which the console hit-tests in its own
                // pixel space. Consumed while the console is up; ignored while streaming,
                // where these belong to `Capture` below.
                //
                // Except: in captured-relative mode SDL's MOUSE x/y are frozen garbage
                // (the locked position — typically the window center), so this routing
                // would hit-test a cursor that isn't there — and with the menu panel
                // open, the junk-coordinate click lands OUTSIDE the panel, closing and
                // consuming it before the synthesized virtual-cursor click in the
                // MouseButtonDown arm below ever runs (field report: chip clicks dead in
                // capture mode). So captured-relative mouse input reaches the overlay
                // ONLY through that synthesized path. Fingers keep routing (their
                // coordinates are real); uncaptured and desktop-model paths are
                // unchanged (their coordinates are meaningful).
                let junk_mouse_coords = stream
                    .as_ref()
                    .and_then(|st| st.capture.as_ref())
                    .is_some_and(|cap| cap.captured() && !cap.desktop())
                    && matches!(
                        event,
                        Event::MouseMotion { .. }
                            | Event::MouseButtonDown { .. }
                            | Event::MouseButtonUp { .. }
                            | Event::MouseWheel { .. }
                    );
                if !junk_mouse_coords {
                    if let Some(input) = overlay_pointer(&event, &window) {
                        if o.handle_pointer(input) {
                            continue;
                        }
                    }
                }
            }
            match event {
                Event::Quit { .. } => {
                    // Window close / SIGINT: deliberate exit, host teardown now.
                    if let Some(st) = &mut stream {
                        st.request_quit();
                    }
                    break 'main Some(Outcome::Ended(None));
                }
                Event::Window { win_event, .. } => match win_event {
                    WindowEvent::FocusLost => {
                        if let Some(cap) = stream.as_mut().and_then(|s| s.capture.as_mut()) {
                            if cap.release(false) {
                                apply_capture(
                                    &mut window,
                                    &mouse,
                                    false,
                                    false,
                                    inhibit_shortcuts,
                                    0,
                                );
                                tracing::info!("focus lost — input released");
                            }
                        }
                        // Controllers go with the keyboard and mouse. SDL already stops
                        // delivering their PRESSES here, but nothing zeroed what the host
                        // still believes is held — so a stick deflected at the moment focus
                        // went away kept steering. Masking flushes it neutral.
                        focus_lost = true;
                    }
                    WindowEvent::FocusGained => {
                        // Unlike capture, the controller mask has no "the user meant it"
                        // variant to respect — it exists only to mirror who owns the pad —
                        // so regaining focus always lifts its half.
                        focus_lost = false;
                        // An auto-release (Alt-Tab) undoes itself; a chord release
                        // stays released until the user opts back in.
                        if let Some(cap) = stream.as_mut().and_then(|s| s.capture.as_mut()) {
                            if cap.should_reengage() && cap.engage() {
                                apply_capture(
                                    &mut window,
                                    &mouse,
                                    true,
                                    cap.desktop(),
                                    inhibit_shortcuts,
                                    cap.grants(),
                                );
                                tracing::info!("focus gained — input recaptured");
                            }
                        }
                    }
                    WindowEvent::PixelSizeChanged(..) | WindowEvent::Resized(..) => {
                        presenter.recreate_swapchain(&window)?;
                        presenter.present(&window, FrameInput::Redraw, overlay_frame.as_ref())?;
                        // Match-window (D2): (re)stamp the debounce — the request fires
                        // once ~400 ms pass with no further size events, never per
                        // drag-frame (each accepted switch is a full host rebuild).
                        if opts.match_window.is_some() {
                            if let Some(st) = stream.as_mut() {
                                st.resize_pending = Some(Instant::now());
                            }
                        }
                    }
                    // Dragged to another monitor (or the mode changed under us): the
                    // latch grid and the VRR verdict both belong to the OLD panel. The
                    // refresh rate used to be read once at startup and never revisited,
                    // so a 60 Hz-seeded clock would keep pacing a 144 Hz panel.
                    WindowEvent::DisplayChanged(..) => {
                        let hz = window
                            .get_display()
                            .and_then(|d| d.get_mode())
                            .map(|m| m.refresh_rate.round().max(0.0) as u32)
                            .unwrap_or(0);
                        if let Some(st) = stream.as_mut() {
                            if hz > 0 {
                                st.clock = LatchClock::new(hz);
                                st.mode_period_ns = 1_000_000_000 / u64::from(hz);
                            }
                            st.cadence.reset();
                            // The estimate was built against a panel this stream is no
                            // longer on, and the verdict its cushion policy came from has
                            // just been thrown away with it. Re-anchoring costs one frame;
                            // the measured jitter survives, because that describes the link.
                            st.pacer.reset();
                            tracing::info!(
                                refresh_hz = hz,
                                "display changed — relearning the latch grid"
                            );
                        }
                    }
                    WindowEvent::Exposed => {
                        presenter.present(&window, FrameInput::Redraw, overlay_frame.as_ref())?;
                    }
                    _ => {}
                },
                Event::KeyDown {
                    scancode: Some(sc),
                    keymod,
                    repeat: false,
                    ..
                } => {
                    let chord = keymod.intersects(Mod::LCTRLMOD | Mod::RCTRLMOD)
                        && keymod.intersects(Mod::LALTMOD | Mod::RALTMOD)
                        && keymod.intersects(Mod::LSHIFTMOD | Mod::RSHIFTMOD);
                    use sdl3::keyboard::Scancode;
                    if chord && sc == Scancode::Q {
                        if let Some(cap) = stream.as_mut().and_then(|s| s.capture.as_mut()) {
                            if cap.captured() {
                                cap.release(true);
                                apply_capture(
                                    &mut window,
                                    &mouse,
                                    false,
                                    false,
                                    inhibit_shortcuts,
                                    0,
                                );
                            } else if cap.engage() {
                                apply_capture(
                                    &mut window,
                                    &mouse,
                                    true,
                                    cap.desktop(),
                                    inhibit_shortcuts,
                                    cap.grants(),
                                );
                            }
                            tracing::info!(captured = cap.captured(), "chord: release/engage");
                        }
                        continue;
                    }
                    // Mouse model flip (capture ⇄ desktop) — applies immediately when
                    // engaged; a released stream just changes what the next engage does.
                    if chord && sc == Scancode::M {
                        if let Some(st) = stream.as_mut() {
                            let mut flipped = false;
                            if let Some(cap) = st.capture.as_mut() {
                                match cap.toggle_desktop() {
                                    Some(desktop) => {
                                        if cap.captured() {
                                            apply_capture(
                                                &mut window,
                                                &mouse,
                                                true,
                                                desktop,
                                                inhibit_shortcuts,
                                                cap.grants(),
                                            );
                                        }
                                        flipped = true;
                                        // The user's standing choice — rebuilt sessions
                                        // (a redial builds a fresh `Capture` at
                                        // `Connected`) re-apply it instead of the
                                        // launch-time setting.
                                        user_mouse_desktop = Some(desktop);
                                        tracing::info!(desktop, "chord: mouse mode");
                                    }
                                    None => tracing::info!(
                                        "chord: mouse mode — host has no absolute pointer \
                                         (gamescope), staying captured"
                                    ),
                                }
                            }
                            // A manual flip outranks the standing hint until the host's
                            // intent next CHANGES (M3 — the hint edge clears this).
                            if flipped {
                                st.hint_override = true;
                            }
                        }
                        continue;
                    }
                    if chord && sc == Scancode::D {
                        if let Some(st) = &mut stream {
                            tracing::info!("chord: disconnect");
                            st.request_quit();
                            apply_capture(&mut window, &mouse, false, false, inhibit_shortcuts, 0);
                            // The pump emits Ended(None); the end path routes per mode.
                        }
                        continue;
                    }
                    if chord && sc == Scancode::S {
                        bump_stats_tier(&mut stats_verbosity, &mut stream, &presenter);
                        tracing::info!(tier = ?stats_verbosity, "chord: stats verbosity");
                        continue;
                    }
                    // Mic mute (B4) — "V" for voice; M and S are taken. Per session and never
                    // persisted: this is the doorbell/cough key, not a settings change. The
                    // uplink keeps running while muted (see `MicStreamer::spawn`); only the
                    // sending stops. A session streaming no mic says so instead of silently
                    // swallowing the chord — the overlay would have nothing to show either.
                    if chord && sc == Scancode::V {
                        if let Some(st) = &stream {
                            match st.handle.mic.toggle() {
                                Some(muted) => tracing::info!(muted, "chord: microphone mute"),
                                None => tracing::info!(
                                    "chord: microphone mute — this session streams no \
                                     microphone (turn it on in Settings)"
                                ),
                            }
                        }
                        continue;
                    }
                    // Ctrl+Alt+Enter only — plain F11 is deliberately NOT a fullscreen toggle
                    // (operator request; some keyboards' Fn layer sends a media key for
                    // plain F11, which made the toggle fire on an unrelated keypress).
                    if fullscreen_chord(sc, keymod) {
                        fullscreen = !fullscreen;
                        tracing::debug!(fullscreen, "fullscreen toggle");
                        if let Err(e) = window.set_fullscreen(fullscreen) {
                            tracing::warn!(error = %e, fullscreen, "failed to toggle fullscreen");
                        }
                        continue;
                    }
                    // Ctrl+Alt+End (the RDP convention): the client's Ctrl+Alt+Del — the real
                    // SAS is taken by Winlogon below every user-mode hook, so this alias sends
                    // the host a SecureAttention request instead. Deliberately NOT the
                    // Ctrl+Alt+Shift prefix (that's the client's own chord family), and it fires
                    // captured or not: as a command chord it always targets the host.
                    let ctrl_alt = keymod.intersects(Mod::LCTRLMOD | Mod::RCTRLMOD)
                        && keymod.intersects(Mod::LALTMOD | Mod::RALTMOD);
                    if ctrl_alt && !chord && sc == Scancode::End {
                        if let Some(cap) = stream.as_ref().and_then(|s| s.capture.as_ref()) {
                            cap.send_secure_attention();
                            tracing::info!("chord: Ctrl+Alt+End — sent SecureAttention (SAS) to the host");
                        }
                        continue;
                    }
                    if let Some(cap) = stream.as_mut().and_then(|s| s.capture.as_mut()) {
                        cap.on_key_down(sc);
                    }
                }
                Event::KeyUp {
                    scancode: Some(sc), ..
                } => {
                    if let Some(cap) = stream.as_mut().and_then(|s| s.capture.as_mut()) {
                        cap.on_key_up(sc);
                    }
                }
                Event::MouseMotion {
                    x, y, xrel, yrel, ..
                } => {
                    if let Some(st) = stream.as_mut() {
                        let video = st.last_video;
                        if let Some(cap) = st.capture.as_mut() {
                            if cap.desktop() {
                                // Desktop model: the cursor's window position through the
                                // letterbox (same mapping as a pointer-mode finger).
                                // Before the first decoded frame there is nothing to map
                                // onto — dropped, like touch.
                                if let Some(video) = video {
                                    let (lw, lh) = window.size();
                                    let nx = x / lw.max(1) as f32;
                                    let ny = y / lh.max(1) as f32;
                                    let (ax, ay, aw, ah) =
                                        finger_to_content(window.size_in_pixels(), video, nx, ny);
                                    cap.on_motion_abs(Abs {
                                        x: ax,
                                        y: ay,
                                        w: aw,
                                        h: ah,
                                    });
                                }
                            } else {
                                // The menu's virtual cursor tracks the same deltas while
                                // captured-relative — the real cursor is locked/hidden, so
                                // this is the position the overlay draws its software
                                // cursor at while the panel is open, and the coordinate
                                // the synthesized clicks hit-test against.
                                if cap.captured() {
                                    menu_cursor = menu_cursor_integrate(
                                        menu_cursor,
                                        xrel,
                                        yrel,
                                        window.size_in_pixels(),
                                    );
                                }
                                // While the menu panel is open in CAPTURED-RELATIVE mode,
                                // pointer motion is the menu's and is NOT forwarded — but
                                // note the panel's auto-flip (below, the reconcile) puts the
                                // session into the desktop model on open, so this state is
                                // only reachable when the host can't do absolute input (or
                                // the user M-flipped back mid-panel). On the desktop model
                                // motion MUST keep forwarding — the host cursor in the video
                                // is the user's aiming cursor and must track the hand.
                                // (`on_motion` is a no-op uncaptured, so gating on
                                // `cap.captured()` too keeps the free-cursor path
                                // byte-identical.)
                                let menu_owns_motion = cap.captured()
                                    && !cap.desktop()
                                    && overlay.as_ref().is_some_and(|o| o.stream_menu_open());
                                if !menu_owns_motion {
                                    cap.on_motion(xrel, yrel);
                                }
                            }
                        }
                    }
                }
                Event::MouseButtonDown { mouse_btn, .. } => {
                    if let Some(cap) = stream.as_mut().and_then(|s| s.capture.as_mut()) {
                        if !cap.captured() {
                            // The engaging click is suppressed toward the host. `engage`
                            // refuses on a session whose access covers neither pointer nor
                            // keyboard — the click then does nothing, which is the honest
                            // rendering of "there is nothing to capture for".
                            if cap.engage() {
                                apply_capture(
                                    &mut window,
                                    &mouse,
                                    true,
                                    cap.desktop(),
                                    inhibit_shortcuts,
                                    cap.grants(),
                                );
                            }
                        } else {
                            // Captured-relative (locked/hidden cursor, deltas only): offer
                            // the click to the overlay at the menu's VIRTUAL cursor first,
                            // exactly as the real-coordinate routing above does — the
                            // menu's hit-test works against its drawn rects unchanged. (The
                            // desktop model keeps the real cursor, so it needs none of
                            // this.) A consumed click is the menu's and never reaches the
                            // host.
                            let consumed = !cap.desktop()
                                && overlay.as_mut().is_some_and(|o| {
                                    o.handle_pointer(PointerInput::Down {
                                        x: menu_cursor.0,
                                        y: menu_cursor.1,
                                        button: PointerButton::Primary,
                                        touch: false,
                                    })
                                });
                            // DIAG: the first captured-relative click's route + verdict
                            // (debug — the INFO-level panel toggle lines cover "did it
                            // open"; this is the hit-test detail under it).
                            if !menu_click_logged && !cap.desktop() {
                                menu_click_logged = true;
                                tracing::debug!(
                                    ?menu_cursor,
                                    consumed,
                                    "menu: first captured-relative click (synthesized)"
                                );
                            }
                            if consumed {
                                continue;
                            }
                            cap.on_button_down(mouse_btn);
                        }
                    }
                }
                Event::MouseButtonUp { mouse_btn, .. } => {
                    if let Some(cap) = stream.as_mut().and_then(|s| s.capture.as_mut()) {
                        // The synthesized gesture's matching up, offered the same way.
                        // Consumed or not, the up is forwarded to the host exactly as
                        // today — and a down the menu swallowed left nothing in
                        // `held_buttons`, so its up is a wire no-op anyway.
                        if cap.captured() && !cap.desktop() {
                            if let Some(o) = overlay.as_mut() {
                                o.handle_pointer(PointerInput::Up {
                                    x: menu_cursor.0,
                                    y: menu_cursor.1,
                                    button: PointerButton::Primary,
                                });
                            }
                        }
                        cap.on_button_up(mouse_btn);
                    }
                }
                Event::MouseWheel { x, y, .. } => {
                    if let Some(cap) = stream.as_mut().and_then(|s| s.capture.as_mut()) {
                        cap.on_wheel(x, y);
                    }
                }
                // Touchscreen fingers (the Deck's glass) → the session's touch model
                // (Trackpad/Pointer mouse, or real Touch passthrough), routed by `Capture`.
                // `x`/`y` are window-normalized (0..1); the dispatcher gets physical window
                // pixels AND the letterbox mapping. Only DIRECT devices (touchscreens) — an
                // INDIRECT trackpad drives the mouse and must not be mistaken for one. A
                // three-finger tap returns `cycle` → bump the stats tier, same as Ctrl+⌥+⇧+S.
                Event::FingerDown {
                    touch_id,
                    finger_id,
                    x,
                    y,
                    timestamp,
                    ..
                } => {
                    if is_direct_touch(touch_id)
                        && dispatch_finger(
                            FingerPhase::Down,
                            &window,
                            &mut stream,
                            finger_id,
                            x,
                            y,
                            timestamp,
                        )
                    {
                        bump_stats_tier(&mut stats_verbosity, &mut stream, &presenter);
                    }
                }
                Event::FingerMotion {
                    touch_id,
                    finger_id,
                    x,
                    y,
                    timestamp,
                    ..
                } => {
                    if is_direct_touch(touch_id)
                        && dispatch_finger(
                            FingerPhase::Move,
                            &window,
                            &mut stream,
                            finger_id,
                            x,
                            y,
                            timestamp,
                        )
                    {
                        bump_stats_tier(&mut stats_verbosity, &mut stream, &presenter);
                    }
                }
                Event::FingerUp {
                    touch_id,
                    finger_id,
                    x,
                    y,
                    timestamp,
                    ..
                } => {
                    if is_direct_touch(touch_id)
                        && dispatch_finger(
                            FingerPhase::Up,
                            &window,
                            &mut stream,
                            finger_id,
                            x,
                            y,
                            timestamp,
                        )
                    {
                        bump_stats_tier(&mut stats_verbosity, &mut stream, &presenter);
                    }
                }
                // The wake forwarder's FrameWake (and any other user event): pure
                // wake-up — the frame drain below runs this iteration either way. A
                // TransferNotice updates independent stream chrome; it is not a reconnect.
                Event::User { .. } => {
                    if let Some(text) = crate::transfer::take_notice() {
                        transfer_notice = text;
                    }
                }
                // Everything else (gamepad add/remove/button/axis/touchpad/sensor…) is
                // the pumped gamepad worker's — it ignores what it doesn't know.
                other => pump.handle_event(other),
            }
        }
        // Who owns the pad right now: window focus, plus Gaming Mode's overlay signal where it
        // exists (one relaxed atomic load; `None` off gamescope). Edge-triggered — the service
        // hears only about CHANGES, so an open QAM doesn't re-flush the pads every iteration.
        #[cfg(target_os = "linux")]
        let overlay_now = overlay_focus.as_ref().is_some_and(|of| of.is_open());
        #[cfg(not(target_os = "linux"))]
        let overlay_now = false;
        let want_mask = focus_lost || overlay_now;
        if want_mask != mask_applied {
            mask_applied = want_mask;
            gamepad.set_masked(want_mask);
        }
        pump.tick();
        // One coalesced MouseMove per iteration — pure motion must reach the host
        // without waiting for a click/key to flush it.
        if let Some(cap) = stream.as_mut().and_then(|s| s.capture.as_mut()) {
            cap.flush_motion();
        }
        // Cursor channel (M2): drain forwarded shape/state and drive the local OS cursor —
        // only meaningful in the desktop mouse model (capture's relative lock hides it).
        if let Some(st) = stream.as_mut() {
            // Host-framebuffer px → window px: the aspect-fit factor the video is drawn at
            // (same `min(surface/content)` as `finger_to_content`). The forwarded pointer is
            // resampled by it so a high-DPI host's oversized bitmap lands sized to the streamed
            // desktop rather than ballooning. 1:1 until the first frame gives `last_video`.
            let fit_scale = st.last_video.map_or(1.0, |(vw, vh)| {
                let (pw, ph) = window.size_in_pixels();
                (pw as f32 / vw.max(1) as f32).min(ph as f32 / vh.max(1) as f32)
            });
            if let (Some(chan), Some(c)) = (st.cursor_chan.as_mut(), st.connector.as_ref()) {
                let desktop_active = st
                    .capture
                    .as_ref()
                    .is_some_and(|cap| cap.captured() && cap.desktop());
                // `desktop_active` deliberately does NOT know about the menu: with the
                // panel open in captured-relative mode the pointer stays relative-locked
                // (SDL hides the OS cursor — and pump's !desktop_active path only
                // re-installs a system arrow if desktop mode had installed one), so no OS
                // cursor appears; the overlay's arrow owns the screen.
                chan.pump(c, &mouse, desktop_active, fit_scale);
                // §8 mid-stream render flip: tell the host who renders the pointer whenever the
                // local model changes. The host may composite one ONLY while we hold a grabbed,
                // hidden pointer — the capture model, engaged — because that is the one state
                // with no local cursor on screen. Note this is deliberately NOT `desktop_active`:
                // a RELEASED pointer leaves the ordinary window cursor visible over the video,
                // and a host-composited pointer then sits UNDER it as a second cursor that never
                // moves (released forwards no motion), which reads on glass as a frozen
                // duplicate. Released therefore counts as "we draw it" — the host stops
                // compositing and keeps forwarding shape/state, so re-engaging is seamless.
                // One edge-detected reconciler covers the chord, the M3 auto-flip, and
                // engage/release alike.
                //
                // `menu_open` joins the "we draw it" side: while the menu panel is open in
                // captured-relative mode the host stops compositing its (motion-suppressed,
                // frozen) cursor into the video, and the menu's software arrow is the ONLY
                // cursor on glass. On close this flips back and the host composites again.
                // A non-negotiated host (no HOST_CAP_CURSOR) keeps the frozen duplicate —
                // accepted degradation; the panel still works.
                let menu_open = overlay.as_ref().is_some_and(|o| o.stream_menu_open());
                let client_draws = match st.capture.as_ref() {
                    Some(cap) => !cap.captured() || cap.desktop() || menu_open,
                    None => true,
                };
                if chan.negotiated() && st.sent_client_draws != Some(client_draws) {
                    st.sent_client_draws = Some(client_draws);
                    let _ = c.set_cursor_render(client_draws);
                }
            }
            // The virtual cursor's ground truth, synced once per iteration: the user aims
            // by the cursor they SEE, and with the cursor channel negotiated that position
            // arrives on the 0xD0 plane in host-framebuffer pixels — so track it instead of
            // free-running on integrated deltas (field report: click-the-button misses from
            // drift between the two). The per-motion integration in the MouseMotion arm
            // stays as the within-frame responsiveness layer. Skipped while the menu panel
            // is open: motion forwarding is suppressed then (the host position is frozen),
            // and syncing would pin the arrow mid-panel. Without a negotiated channel
            // nothing changes — integration free-runs and the full-width top-strip click
            // zone forgives the drift.
            let captured_relative = st
                .capture
                .as_ref()
                .is_some_and(|cap| cap.captured() && !cap.desktop());
            let menu_open = overlay.as_ref().is_some_and(|o| o.stream_menu_open());
            // One-shot, at INFO (the client log doesn't carry debug), and OUTSIDE any
            // frame/channel precondition: the field report's sessions had no cursor
            // channel at all, and "which aim path is this" must be visible regardless.
            if captured_relative && !menu_sync_logged {
                menu_sync_logged = true;
                let negotiated = st
                    .cursor_chan
                    .as_ref()
                    .is_some_and(|ch| ch.negotiated());
                tracing::info!(
                    negotiated,
                    path = if negotiated {
                        "host 0xD0 sync"
                    } else {
                        "integrated deltas"
                    },
                    "menu: virtual cursor source (captured-relative)"
                );
            }
            // The virtual cursor's ground truth, synced once per iteration: the user aims
            // by the cursor they SEE, and with the cursor channel negotiated that position
            // arrives on the 0xD0 plane in host-framebuffer pixels — so track it instead of
            // free-running on integrated deltas (field report: click-the-button misses from
            // drift between the two). The per-motion integration in the MouseMotion arm
            // stays as the within-frame responsiveness layer. Skipped while the menu panel
            // is open: by then the auto-flip has put the session in the desktop model (real
            // coordinates), so captured-relative is false here anyway. Without a negotiated
            // channel nothing changes — integration free-runs and the full-width top-strip
            // click zone forgives the drift.
            let captured_relative = st
                .capture
                .as_ref()
                .is_some_and(|cap| cap.captured() && !cap.desktop());
            let menu_open = overlay.as_ref().is_some_and(|o| o.stream_menu_open());
            // One-shot diagnostic: which aim path this session's menu uses.
            if captured_relative && !menu_sync_logged {
                menu_sync_logged = true;
                let negotiated = st.cursor_chan.as_ref().is_some_and(|ch| ch.negotiated());
                tracing::debug!(
                    negotiated,
                    path = if negotiated {
                        "host 0xD0 sync"
                    } else {
                        "integrated deltas"
                    },
                    "menu: virtual cursor source (captured-relative)"
                );
            }
            if captured_relative && !menu_open {
                if let (Some(chan), Some(video)) = (st.cursor_chan.as_ref(), st.last_video) {
                    if chan.negotiated() {
                        if let Some(cs) = chan.state() {
                            menu_cursor = content_to_window_px(
                                video,
                                window.size_in_pixels(),
                                cs.x as f32,
                                cs.y as f32,
                            );
                            // One sample per run loop: if a click still misbehaves on
                            // glass, this shows whether the host's reported x/y are in
                            // the host-framebuffer space we assumed.
                            if !menu_sync_sample_logged {
                                menu_sync_sample_logged = true;
                                tracing::debug!(
                                    host_x = cs.x,
                                    host_y = cs.y,
                                    ?video,
                                    surface = ?window.size_in_pixels(),
                                    ?menu_cursor,
                                    "menu: cursor sync sample (host 0xD0 plane)"
                                );
                            }
                        }
                    }
                }
            }
            // M3 — host-driven mode flip: `relative_hint` set = a host app grabbed/hid the
            // pointer (run captured relative, like a game expects); clear = the desktop is
            // back (return to absolute, local cursor reappearing at the host's position).
            // Edge-triggered so a user's manual chord isn't fought: the override latch
            // holds until the HOST's intent next changes.
            let hint_state = st.cursor_chan.as_ref().and_then(|ch| ch.state());
            if let Some(hs) = hint_state {
                let hint = hs.relative_hint();
                if st.last_hint != Some(hint) {
                    st.last_hint = Some(hint);
                    st.hint_override = false;
                }
                if !st.hint_override {
                    let video = st.last_video;
                    if let Some(cap) = st.capture.as_mut() {
                        // Desired model: hint ⇒ capture (desktop off); clear ⇒ desktop on.
                        if cap.captured() && cap.set_desktop(!hint) {
                            apply_capture(
                                &mut window,
                                &mouse,
                                true,
                                cap.desktop(),
                                inhibit_shortcuts,
                                cap.grants(),
                            );
                            if cap.desktop() {
                                // Reappear where the host last had the pointer, so the
                                // hand-back is seamless (Parsec's positionX/Y idea).
                                if let Some(video) = video {
                                    let (wx, wy) = content_to_window(
                                        window.size(),
                                        window.size_in_pixels(),
                                        video,
                                        hs.x,
                                        hs.y,
                                    );
                                    mouse.warp_mouse_in_window(&window, wx, wy);
                                }
                            }
                            tracing::info!(
                                desktop = cap.desktop(),
                                "host cursor hint: mouse model flipped"
                            );
                        }
                    }
                }
            }
        }

        // Text input follows the overlay's editing state (edge-triggered).
        let want_text = overlay.as_ref().is_some_and(|o| o.text_input_active());
        if want_text != text_input_on {
            text_input_on = want_text;
            let ti = video.text_input();
            if want_text {
                ti.start(&window);
            } else {
                ti.stop(&window);
            }
        }

        // Controller escape chord: release capture (+ leave fullscreen on desktop — under
        // a `--fullscreen` gamescope launch there is nothing to release into). Only
        // emitted while a session is attached.
        while escape_rx.try_recv().is_ok() {
            if let Some(cap) = stream.as_mut().and_then(|s| s.capture.as_mut()) {
                if cap.release(true) {
                    apply_capture(&mut window, &mouse, false, false, inhibit_shortcuts, 0);
                }
            }
            if fullscreen && !opts.fullscreen {
                fullscreen = false;
                let _ = window.set_fullscreen(false);
            }
        }
        // Escape chord held past the threshold: the controller's Ctrl+Alt+Shift+D.
        if disconnect_rx.try_recv().is_ok() {
            if let Some(st) = &mut stream {
                tracing::info!("controller chord: disconnect");
                st.request_quit();
                apply_capture(&mut window, &mouse, false, false, inhibit_shortcuts, 0);
            }
        }

        // --- Stream control menu: virtual cursor re-sync + panel mouse-model reconcile ----
        // Re-sync the virtual cursor whenever the real one is free (not captured-relative)
        // — SDL's relative mode warps the real cursor to the window center on engage, so
        // the center is where the virtual one picks up from. While captured-relative it
        // integrates motion deltas (the MouseMotion arm); its ONLY consumer is the opening
        // click's hit-test at the top strip — the panel itself always runs with a real
        // cursor (see the flip just below).
        let captured_relative = stream
            .as_ref()
            .and_then(|st| st.capture.as_ref())
            .is_some_and(|cap| cap.captured() && !cap.desktop());
        if !captured_relative {
            let (pw, ph) = window.size_in_pixels();
            menu_cursor = (pw as f32 / 2.0, ph as f32 / 2.0);
        }
        // The panel's mouse-model reconcile (edge-triggered on `stream_menu_open`): the
        // menu can't be aimed with a locked/hidden cursor, so OPENING it while
        // captured-relative presses M for the user — flip to the desktop model through
        // exactly the M-chord's path, `hint_override` included so the M3 host-hint can't
        // drag it back mid-panel. CLOSING flips back — but only if the state is still
        // ours: a user M or Q mid-panel wins and is left alone (the restore guards test
        // the live state, so a redial's fresh `Capture` also refuses). Hosts without an
        // absolute pointer (`abs_ok == false`, gamescope) can't flip — there the panel
        // releases capture for its span (the Q path) and re-engages on close.
        let menu_open = overlay.as_ref().is_some_and(|o| o.stream_menu_open());
        if menu_open != menu_open_prev {
            menu_open_prev = menu_open;
            if let Some(st) = stream.as_mut() {
                if let Some(cap) = st.capture.as_mut() {
                    if menu_open {
                        if cap.captured() && !cap.desktop() {
                            if cap.abs_ok() {
                                if cap.set_desktop(true) {
                                    apply_capture(
                                        &mut window,
                                        &mouse,
                                        true,
                                        true,
                                        inhibit_shortcuts,
                                        cap.grants(),
                                    );
                                    menu_auto_desktop = true;
                                    st.hint_override = true;
                                    tracing::info!("menu: auto-switched to desktop mode for panel");
                                }
                            } else if cap.release(false) {
                                apply_capture(
                                    &mut window,
                                    &mouse,
                                    false,
                                    false,
                                    inhibit_shortcuts,
                                    0,
                                );
                                menu_auto_released = true;
                                tracing::info!(
                                    "menu: host has no absolute pointer — released capture for panel"
                                );
                            }
                        }
                        // Uncaptured / desktop-model opens record nothing — nothing to restore.
                    } else {
                        if menu_auto_desktop {
                            menu_auto_desktop = false;
                            if cap.captured() && cap.desktop() {
                                cap.set_desktop(false);
                                apply_capture(
                                    &mut window,
                                    &mouse,
                                    true,
                                    false,
                                    inhibit_shortcuts,
                                    cap.grants(),
                                );
                                tracing::info!("menu: restored capture mouse model (panel closed)");
                            }
                        }
                        if menu_auto_released {
                            menu_auto_released = false;
                            if !cap.captured() && cap.engage() {
                                apply_capture(
                                    &mut window,
                                    &mouse,
                                    true,
                                    cap.desktop(),
                                    inhibit_shortcuts,
                                    cap.grants(),
                                );
                                tracing::info!("menu: re-engaged capture (panel closed)");
                            }
                        }
                    }
                }
            }
        }

        // --- Browse: menu navigation + overlay actions (console visible only) ------------
        if let ModeCtl::Browse(on_action) = &mut mode {
            // Menu events flow while no stream is engaged — including a connect in
            // flight (connector still None), so B can cancel the dial. Once attached,
            // the gamepad worker forwards raw input instead of translating.
            if stream.as_ref().is_none_or(|s| s.connector.is_none()) {
                while let Ok(ev) = menu_rx.try_recv() {
                    if let Some(o) = overlay.as_mut() {
                        if let Some(pulse) = o.handle_menu(ev) {
                            gamepad.menu_rumble(pulse);
                        }
                    }
                }
            }
            if let Some(action) = overlay.as_mut().and_then(|o| o.take_action()) {
                match action {
                    OverlayAction::CancelConnect => {
                        if let Some(st) = &mut stream {
                            if st.connector.is_none() && !st.canceled {
                                tracing::info!("connect canceled from the console");
                                st.canceled = true;
                                st.handle.stop.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                    // The console already toasted "Link copied"; a clipboard SDL refuses is
                    // worth a log line but not worth contradicting the toast over.
                    OverlayAction::CopyText(text) => {
                        if let Err(e) = video.clipboard().set_clipboard_text(&text) {
                            tracing::warn!(error = %e, "copying to the clipboard");
                        }
                    }
                    // The stream control menu's actions (its top-center 功能 button draws
                    // over browse-mode streams too). They must never reach the wildcard
                    // below — `on_action` would misread one as a session start — so they
                    // are handled here through the same helper the mode-independent drain
                    // further down uses.
                    action @ (OverlayAction::SetStatsOverlay(_)
                    | OverlayAction::SetCodec(_)
                    | OverlayAction::SetTransport { .. }
                    | OverlayAction::UploadFiles
                    | OverlayAction::FetchFiles
                    | OverlayAction::ToggleFullscreen) => {
                        menu_action(
                            action,
                            &mut stream,
                            &mut switch_notice,
                            &mut stats_verbosity,
                            &mut fullscreen,
                            &mut window,
                            &mouse,
                            inhibit_shortcuts,
                            &presenter,
                            &gamepad,
                            &mut overlay,
                            &events,
                            present_priority,
                            native.refresh_hz,
                            &opts,
                        );
                    }
                    action => {
                        let force_software = Arc::new(AtomicBool::new(false));
                        match on_action(
                            action,
                            &gamepad,
                            native,
                            force_software.clone(),
                            presenter.vulkan_decode(),
                        ) {
                            ActionOutcome::Handled => {}
                            ActionOutcome::Start(mut params) => {
                                switch_notice.clear();
                                if opts.match_window.is_some() {
                                    apply_match_window(
                                        &mut params,
                                        &window,
                                        opts.render_scale,
                                        opts.render_scale_max_dim,
                                    );
                                }
                                // Adopt the tier this launch RESOLVED (globals or the host's
                                // profile) instead of keeping the one the process started on.
                                // `opts.stats_verbosity` only ever seeds the loop: the console
                                // outlives every stream, so without this a settings change
                                // reached the file and the settings row and nothing else until
                                // the app was restarted.
                                //
                                // Deliberately HERE and not in `StreamState::new`: the
                                // codec-fallback retry rebuilds the state from a clone of these
                                // params mid-stream, and doing it there would snap the overlay
                                // back every time a session fell down the codec ladder, undoing
                                // a cycle the user had just made with the chord.
                                stats_verbosity = params.stats_verbosity;
                                // A live pump here would be DETACHED by the assignment
                                // below — `StreamState` has no `Drop`, so its thread
                                // would keep decoding onto the shared Vulkan device that
                                // gets destroyed at exit. The console normally gates the
                                // launch behind `in_stream`/`connecting`, but M8's
                                // Reconnecting phase is the first state that is neither
                                // while the stream is still alive. Every other
                                // replacement site takes-and-shuts-down; so does this
                                // one.
                                if let Some(prev) = stream.take() {
                                    tracing::warn!(
                                        "launch while a session was still attached — \
                                         stopping it first"
                                    );
                                    prev.shutdown();
                                }
                                stream = Some(StreamState::new(
                                    *params,
                                    force_software,
                                    events.event_sender(),
                                    present_priority,
                                    native.refresh_hz,
                                    opts.window_title.clone(),
                                    opts.title_slot.clone(),
                                ));
                                if let Some(o) = overlay.as_mut() {
                                    o.session_phase(SessionPhase::Connecting);
                                }
                            }
                            ActionOutcome::Quit => break Some(Outcome::Ended(None)),
                        }
                    }
                }
            }
        }

        // --- Stream control menu actions (EVERY mode) ----------------------------------
        // The menu (pf-console-ui's top-center 功能 button) raises these in single mode
        // too, where there is no shell and the Browse block above never runs — hence a
        // drain of its own. In browse mode the block above pops actions first (its match
        // handles the menu's through the same helper); anything left over lands here.
        while let Some(action) = overlay.as_mut().and_then(|o| o.take_action()) {
            if !menu_action(
                action,
                &mut stream,
                &mut switch_notice,
                &mut stats_verbosity,
                &mut fullscreen,
                &mut window,
                &mouse,
                inhibit_shortcuts,
                &presenter,
                &gamepad,
                &mut overlay,
                &events,
                present_priority,
                native.refresh_hz,
                &opts,
            ) {
                // A shell action the Browse block's one-per-iteration drain left behind —
                // two console clicks inside one SDL event batch. The Overlay trait offers
                // no re-queue, so log it rather than drop it silently.
                tracing::warn!("overlay action dropped: the shell outpaced the browse drain");
            }
        }

        // --- Session events --------------------------------------------------------------
        // `stream` may become None mid-drain (browse-mode session end) — re-borrow each
        // event, act, and stop draining on the terminal ones.
        while let Some(st) = stream.as_mut() {
            let Ok(ev) = st.handle.events.try_recv() else {
                break;
            };
            match ev {
                SessionEvent::Connected {
                    connector: c,
                    mode: m,
                    fingerprint,
                } => {
                    if st.canceled {
                        // The dial won the race against the cancel: quit-close the host
                        // side now; the stop flag (already set) ends the pump and the
                        // Ended path routes back to the console without ever engaging.
                        c.disconnect_quit();
                        continue;
                    }
                    switch_notice.clear();
                    st.connected_at = Some(Instant::now());
                    st.mode_line = format!("{}×{}@{}", m.width, m.height, m.refresh_hz);
                    // The RESOLVED rate — a `0 = native` request becomes a real number
                    // here, and this is the last moment before frames start arriving.
                    st.source_interval_ns = frame_interval_ns(m.refresh_hz, native.refresh_hz);
                    tracing::info!(mode = %st.mode_line, "connected");
                    window
                        .set_title(&format!("{} · {}", st.title_base, st.mode_line))
                        .ok();
                    gamepad.attach(c.clone());
                    st.clock_offset = Some(c.clock_offset_shared());
                    st.video_e2e = Some(c.video_e2e_shared());
                    // gamescope's EIS grants only a relative pointer — absolute sends
                    // would be dropped, so the desktop model is pinned off there. Auto
                    // (an older host that didn't say) stays allowed: Windows hosts and
                    // pre-Welcome-compositor Linux hosts both take absolute.
                    let abs_ok = c.resolved_compositor != CompositorPref::Gamescope;
                    // The user's mid-session M-chord choice outranks the launch-time
                    // setting when a rebuild (codec fallback / menu codec switch) lands a
                    // fresh `Capture` here — otherwise every rebuild silently reverts to
                    // capture (the game-entry field report). The M3 host-hint can still
                    // override after this: the fresh StreamState's `last_hint` is None, so
                    // the host's CURRENT intent applies as an edge right below.
                    let mouse_mode = match user_mouse_desktop {
                        Some(true) => MouseMode::Desktop,
                        Some(false) => MouseMode::Capture,
                        None => opts.mouse_mode,
                    };
                    if mouse_mode == MouseMode::Desktop && !abs_ok {
                        tracing::info!(
                            "desktop mouse mode unavailable on a gamescope host \
                             (relative-only input) — using capture"
                        );
                    }
                    // The session's access truth, straight off the Welcome (the pump's
                    // Access event lands in this same drain, but the capture below must
                    // be built gated, not re-gated a beat later).
                    st.access = pf_client_core::access::SessionAccess::from_connector(&c);
                    let mut cap = Capture::new(
                        c.clone(),
                        opts.touch_mode,
                        opts.invert_scroll,
                        mouse_mode,
                        abs_ok,
                        st.access.grants,
                    );
                    // The flip chain on glass, answerable from the log alone: what model
                    // this (re)built capture runs, and whether it is the user's remembered
                    // choice or the launch-time setting.
                    tracing::info!(
                        desktop = cap.desktop(),
                        restored_choice = user_mouse_desktop.is_some(),
                        "capture: mouse model for this session"
                    );
                    // Capture engages when the stream starts (ui_stream parity) — unless
                    // this session's access covers neither pointer nor keyboard (view-only
                    // / controller-only), where `engage` refuses and the pointer stays
                    // free over the stream (§7 "not capture what can't land").
                    if cap.engage() {
                        apply_capture(
                            &mut window,
                            &mouse,
                            true,
                            cap.desktop(),
                            inhibit_shortcuts,
                            cap.grants(),
                        );
                    }
                    st.capture = Some(cap);
                    st.cursor_chan = Some(crate::cursor::CursorChannel::new(&c));
                    // Read the mgmt port + advertised host name BEFORE `c` is moved into `st` —
                    // the Welcome's answers to "where is this host's library" and "what is it
                    // called", which the binary persists so both survive without ever needing an
                    // mDNS advert.
                    let mgmt_port = c.mgmt_port();
                    let host_name = c.host_name().map(str::to_owned);
                    // Welcome-carried hub (host's --wg-register): the LAST relay_via source
                    // (argv > spec > record > Welcome). Arms the same probe when nothing
                    // configured one at launch — `st.params` is the clone the probe and a
                    // later redial both read, so the hub lands there, not in a side channel.
                    if st.relay_probe.is_none()
                        && st.params.relay.via.is_empty()
                        && st.params.relay.retarget.is_some()
                        && !st.params.relay.active.load(Ordering::Relaxed)
                    {
                        if let Some(hub) = c
                            .hub_addr()
                            .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
                        {
                            tracing::info!(relay = %hub, "host advertises a hub — arming the loss probe");
                            st.params.relay.via = vec![hub];
                            st.relay_probe = Some(RelayProbeState {
                                started: Instant::now(),
                                coverage: Duration::ZERO,
                                frames: 0,
                                lost: 0,
                            });
                            // The rolling re-evaluation rides with it.
                            st.relay_reeval = Some(ReEvalState::new());
                        }
                    }
                    crate::command::set_connection(&command_connection, c.connection());
                    st.connector = Some(c);
                    if let Some(f) = opts.on_connected.as_mut() {
                        f(fingerprint, mgmt_port, host_name, (m.width, m.height, m.refresh_hz));
                    }
                    if let Some(o) = overlay.as_mut() {
                        o.session_phase(SessionPhase::Streaming);
                    }
                }
                SessionEvent::Stats(s) => {
                    st.osd_text = match stats_verbosity {
                        StatsVerbosity::Off => String::new(),
                        // Only the Compact tier ships: a stored Normal/Detailed from an older
                        // config renders compact too (the OSD is one style, top-right,
                        // Chinese labels).
                        _ => compact_osd_text(
                            &s,
                            &st.presented,
                            st.profile.as_deref(),
                            st.params.relay.on_relay.load(Ordering::Relaxed),
                        ),
                    };
                    if stats_verbosity != StatsVerbosity::Off {
                        // The stdout line is the machine interface (shell status card,
                        // scripts) — always the full Detailed text, whatever the OSD tier.
                        let full = stats_text(
                            StatsVerbosity::Detailed,
                            &st.mode_line,
                            &s,
                            &st.presented,
                            st.hdr,
                            presenter.hdr_active(),
                            st.hdr_untonemapped,
                            st.profile.as_deref(),
                        );
                        println!("stats: {}", full.replace('\n', " | "));
                    }
                    // Loss probe → relay fallback: AU-level accumulation — every stats
                    // window counts (repeat/keepalive AUs are wire samples too; the old
                    // fps<1 skip starved the probe on a still desktop, where a bad link
                    // needs it most). Verdict runs EARLY once coverage and the minimum
                    // sample are both in, or at the 8 s age cap on whatever exists —
                    // below the sample with no loss evidence that reads as "stay direct".
                    let mut switch_to_relay: Option<u32> = None;
                    if let Some(probe) = &mut st.relay_probe {
                        probe.coverage += Duration::from_secs(1);
                        probe.frames += s.fps.round() as u64;
                        probe.lost += u64::from(s.lost);
                        let ready = probe.coverage >= RELAY_PROBE_COVERAGE
                            && probe.frames >= RELAY_PROBE_MIN_FRAMES;
                        let timed_out = probe.started.elapsed() >= RELAY_PROBE_MAX_AGE;
                        if ready || timed_out {
                            let (lost, frames) = (probe.lost, probe.frames);
                            let threshold = relay_loss_threshold_ppm();
                            if relay_probe_verdict(lost, frames, threshold) {
                                switch_to_relay =
                                    Some((lost.saturating_mul(1_000_000) / (frames + lost).max(1))
                                        as u32);
                            } else {
                                tracing::info!(
                                    lost,
                                    frames,
                                    threshold_ppm = threshold,
                                    timed_out,
                                    "relay probe: link is clean — staying direct"
                                );
                            }
                            st.relay_probe = None; // decided either way
                        }
                    }
                    // Rolling re-evaluation: direct loss selects the preferred relay; relay
                    // loss selects the next node once. Sparse windows remain neutral.
                    if st.relay_probe.is_none() {
                        if let Some(re) = &mut st.relay_reeval {
                            re.win_frames += s.fps.round() as u64;
                            re.win_lost += u64::from(s.lost);
                            if re.win_start.elapsed() >= REEVAL_WINDOW {
                                let threshold = relay_loss_threshold_ppm();
                                let (frames, lost) = (re.win_frames, re.win_lost);
                                let sparse = frames + lost < RELAY_PROBE_MIN_FRAMES;
                                let tripped = re.close(threshold);
                                if tripped || !sparse {
                                    tracing::debug!(
                                        frames,
                                        lost,
                                        sparse,
                                        tripped,
                                        "relay re-eval window"
                                    );
                                }
                                if tripped {
                                    let ppm = (lost.saturating_mul(1_000_000)
                                        / (frames + lost).max(1))
                                        as u32;
                                    tracing::info!(
                                        frames,
                                        lost,
                                        threshold_ppm = threshold,
                                        on_relay = st.params.relay.on_relay.load(Ordering::Relaxed),
                                        "relay re-eval: sustained loss — switching route"
                                    );
                                    switch_to_relay = Some(ppm);
                                    st.relay_reeval = None; // decided
                                }
                            }
                        }
                    }
                    st.last_stats = Some(s);
                    let first_frame_timed_out = first_frame_timeout(
                        st.params.relay.active.load(Ordering::Relaxed),
                        st.params.relay.on_relay.load(Ordering::Relaxed),
                        st.last_video.is_some(),
                        st.connected_at.map_or(Duration::ZERO, |at| at.elapsed()),
                        st.params.relay.current().is_some()
                            && st.params.relay.retarget.is_some(),
                    );
                    if first_frame_timed_out {
                        switch_to_relay = Some(0);
                    }
                    if let Some(ppm) = switch_to_relay {
                        let was_on_relay = st.params.relay.on_relay.load(Ordering::Relaxed);
                        let via = if was_on_relay {
                            st.params.relay.failover_node()
                        } else {
                            st.params.relay.current()
                        };
                        let Some(via) = via else {
                            st.relay_reeval = None;
                            continue;
                        };
                        let retarget = st.params.relay.retarget.clone().expect("armed probe has one");
                        let reason = if first_frame_timed_out {
                            "first-frame-timeout"
                        } else if was_on_relay {
                            "relay-loss"
                        } else {
                            "loss"
                        };
                        tracing::info!(
                            relay = %via,
                            loss_ppm = ppm,
                            reason,
                            "switching transport route"
                        );
                        // Machine interface for the platform (k3): one line, only
                        // on an actual switch.
                        println!("{{\"relay\":true,\"reason\":\"{reason}\",\"via\":\"{via}\",\"loss_ppm\":{ppm}}}");
                        retarget(via);
                        st.params.relay.active.store(true, Ordering::Relaxed);
                        st.params.relay.on_relay.store(true, Ordering::Relaxed);
                        let mut params = st.params.clone();
                        params.bitrate_kbps = pf_client_core::session::RELAY_BITRATE_KBPS;
                        let msg = if first_frame_timed_out {
                            "首帧等待超时，正在切换至中继线路…"
                        } else if was_on_relay {
                            "当前中继丢包过高，正在切换备用节点…"
                        } else {
                            "丢包过高，正在切换至中继线路…"
                        };
                        switch_notice = msg.to_string();
                        redial(
                            &mut stream,
                            params,
                            msg,
                            &gamepad,
                            &mut window,
                            &mouse,
                            inhibit_shortcuts,
                            &opts,
                            &mut overlay,
                            &events,
                            present_priority,
                            native.refresh_hz,
                        );
                        break;
                    }
                }
                // The session's access — the Welcome's advert first, then every
                // mid-session AccessUpdate (design §7). Re-gate the live capture to the
                // new mask: a removed POINTER/KEYBOARD bit releases the pointer lock /
                // keyboard grab it backed, and with neither class left the capture drops
                // entirely (auto-release, so a later re-grant re-engages on click).
                // Courtesy chrome — the host enforces the mask regardless.
                SessionEvent::Access { access, notice } => {
                    st.access = access;
                    if let Some(n) = notice {
                        tracing::info!(notice = %n, "session access changed");
                        st.access_notice = Some((n, Instant::now()));
                    }
                    if let Some(cap) = st.capture.as_mut() {
                        cap.set_grants(access.grants);
                        if cap.captured() {
                            if cap.can_capture() {
                                apply_capture(
                                    &mut window,
                                    &mouse,
                                    true,
                                    cap.desktop(),
                                    inhibit_shortcuts,
                                    cap.grants(),
                                );
                            } else {
                                cap.release(false);
                                apply_capture(
                                    &mut window,
                                    &mouse,
                                    false,
                                    false,
                                    inhibit_shortcuts,
                                    0,
                                );
                            }
                        }
                    }
                }
                SessionEvent::Failed {
                    msg,
                    trust_rejected,
                } => match &mode {
                    ModeCtl::Single(_) => {
                        break 'main Some(Outcome::ConnectFailed {
                            msg,
                            trust_rejected,
                        })
                    }
                    ModeCtl::Browse(_) => {
                        switch_notice.clear();
                        tracing::warn!(%msg, "connect failed — back to the console");
                        let canceled = st.canceled;
                        if let Some(st) = stream.take() {
                            st.shutdown();
                        }
                        apply_capture(&mut window, &mouse, false, false, inhibit_shortcuts, 0);
                        if let Some(o) = overlay.as_mut() {
                            // A user-canceled dial ends silently — no error scene.
                            if canceled {
                                o.session_phase(SessionPhase::Ended(None));
                            } else {
                                o.session_phase(SessionPhase::Failed(&msg));
                            }
                        }
                        break;
                    }
                },
                SessionEvent::Ended(reason) => {
                    // A lost control connection is also a route verdict. Direct loss may use
                    // the preferred relay; relay loss may use the next node exactly once.
                    let on_relay = st.params.relay.on_relay.load(Ordering::Relaxed);
                    let can_failover = reason.as_deref() == Some("连接已丢失")
                        && st.params.relay.retarget.is_some()
                        && (if on_relay {
                            !st.params.relay.node_failover_used.load(Ordering::Relaxed)
                        } else {
                            !st.params.relay.active.load(Ordering::Relaxed)
                        });
                    let via = can_failover.then(|| {
                        if on_relay {
                            st.params.relay.failover_node()
                        } else {
                            st.params.relay.current()
                        }
                    });
                    if let Some(Some(via)) = via {
                        let retarget = st.params.relay.retarget.clone().unwrap();
                        tracing::info!(relay = %via, on_relay, "connection lost — switching route");
                        println!("{{\"relay\":true,\"reason\":\"connection-lost\",\"via\":\"{via}\",\"loss_ppm\":0}}");
                        retarget(via);
                        st.params.relay.active.store(true, Ordering::Relaxed);
                        st.params.relay.on_relay.store(true, Ordering::Relaxed);
                        let mut params = st.params.clone();
                        params.bitrate_kbps = pf_client_core::session::RELAY_BITRATE_KBPS;
                        let msg = if on_relay {
                            "当前中继连接丢失，正在切换备用节点…"
                        } else {
                            "直连连接丢失，正在切换至中继线路…"
                        };
                        switch_notice = msg.to_string();
                        redial(
                            &mut stream,
                            params,
                            msg,
                            &gamepad,
                            &mut window,
                            &mouse,
                            inhibit_shortcuts,
                            &opts,
                            &mut overlay,
                            &events,
                            present_priority,
                            native.refresh_hz,
                        );
                        break;
                    }
                    gamepad.detach();
                    if let Some(cap) = &mut st.capture {
                        cap.release(true);
                    }
                    apply_capture(&mut window, &mouse, false, false, inhibit_shortcuts, 0);
                    match &mode {
                        ModeCtl::Single(_) => break 'main Some(Outcome::Ended(reason)),
                        ModeCtl::Browse(_) => {
                            switch_notice.clear();
                            window.set_title(&st.title_base).ok();
                            let canceled = st.canceled;
                            if let Some(st) = stream.take() {
                                st.shutdown();
                            }
                            if let Some(o) = overlay.as_mut() {
                                // A canceled connect's end carries no reason strip.
                                o.session_phase(SessionPhase::Ended(if canceled {
                                    None
                                } else {
                                    reason.as_deref()
                                }));
                            }
                            break;
                        }
                    }
                }
                // M8's HEVC path, as a first-class flow rather than a dead session: the
                // negotiated codec ran out of decode rungs, so re-dial the SAME host with
                // that codec removed from the advertised caps and let the host pick
                // again. The pump computed the retry (never re-offering the failed codec,
                // and — when the CODEC is what has no CPU rung — never offering one
                // without a CPU rung either) and left nothing of its own running before
                // sending this: the mid-stream site joins the audio/pad/clipboard threads
                // and drops the connector, the construction-time site never spawned them.
                // So starting the new session here is a clean start, not an overlap.
                //
                // Applies in BOTH modes. In single (`--connect`) mode there is no console
                // to fall back to, which is exactly where limping-on-software used to be
                // the only option; browse mode gets the same retry plus a toast.
                SessionEvent::CodecFallback {
                    exclude_codecs,
                    retry_caps,
                    msg,
                } => {
                    tracing::warn!(
                        %msg,
                        exclude_codecs,
                        retry_caps,
                        "decode ladder exhausted — reconnecting with reduced codec caps"
                    );
                    // Widen the exclusion rather than replace it: a second fallback in the
                    // same run must not re-offer what the first one already ruled out.
                    let mut params = st.params.clone();
                    params.exclude_codecs |= exclude_codecs;
                    switch_notice.clear();
                    redial(
                        &mut stream,
                        params,
                        &msg,
                        &gamepad,
                        &mut window,
                        &mouse,
                        inhibit_shortcuts,
                        &opts,
                        &mut overlay,
                        &events,
                        present_priority,
                        native.refresh_hz,
                    );
                    break;
                }
            }
        }

        // HUD/title follow the live mode slot on ANY accepted switch — also when the
        // match-window follower is off (a switch can come from elsewhere, e.g. the
        // YUNHUAN_DEBUG_RECONFIGURE lever, or a host-side corrective rollback).
        if let Some(st) = stream.as_mut() {
            hud_mode_tick(st, &mut window);
        }
        // --- Match-window (D2): debounced mode-follow ----
        if let Some(persist) = opts.match_window.as_mut() {
            if let Some(st) = stream.as_mut() {
                resize_tick(
                    st,
                    &mut window,
                    persist.as_mut(),
                    opts.render_scale,
                    opts.render_scale_max_dim,
                );
            }
        }
        // Resize overlay timeout: a switch the host rejected/capped never delivers the exact
        // target frame — drop the scrim so it can't linger. A no-op unless one is showing.
        if let Some(st) = stream.as_mut() {
            st.resize_overlay.tick(Instant::now());
        }

        // Access toast expiry — before the overlay borrows the stream immutably.
        if let Some(st) = stream.as_mut() {
            if st
                .access_notice
                .as_ref()
                .is_some_and(|(_, at)| at.elapsed() >= Duration::from_secs(ACCESS_NOTICE_S))
            {
                st.access_notice = None;
            }
        }

        // --- Console UI: damage-driven overlay re-render for this iteration --------------
        if let Some(o) = overlay.as_mut() {
            let (pw, ph) = window.size_in_pixels();
            let (stats, hint) = match &stream {
                Some(st) if st.connector.is_some() => {
                    // The released-capture hint line ("点击串流画面捕获输入 · …") was removed at
                    // the user's request — the bottom pill stays empty when released.
                    (
                        (stats_verbosity != StatsVerbosity::Off && !st.osd_text.is_empty())
                            .then_some(st.osd_text.as_str()),
                        None,
                    )
                }
                _ => (None, None),
            };
            // The access chip (design §7 "say what this session is"): a small standing
            // pill — "Controller only · ends in 1 h 58 m" — in the same overlay family as
            // the stats HUD, at every stats tier including Off. `None` (and so exactly
            // today's look) for a full-control permanent session, which is every session
            // against an old host. The countdown re-derives per pass; the overlay's
            // damage gate turns its once-a-minute text change into a redraw.
            let access_chip = match &stream {
                Some(st) if st.connector.is_some() => st.access.chip_text(Instant::now()),
                _ => None,
            };
            let access_notice = stream
                .as_ref()
                .filter(|st| st.connector.is_some())
                .and_then(|st| st.access_notice.as_ref().map(|(n, _)| n.as_str()));
            let pad = gamepad.active();
            let pads = gamepad.pads();
            let resizing = stream
                .as_ref()
                .is_some_and(|st| st.connector.is_some() && st.resize_overlay.active());
            // Read live from the session's control rather than mirrored into StreamState: the
            // pump is what knows whether an uplink exists (it may have failed to open), and a
            // mirrored copy would be the thing that goes stale at session end.
            let mic_muted = stream.as_ref().is_some_and(|st| st.handle.mic.muted());
            // The stream control menu (the top-center drop-down button): shown whenever
            // the stream is live — including while the pointer is captured, when the
            // virtual cursor (`menu_cursor` above the event loop) aims the clicks.
            // Derived like `hint` above; wall tiles never reach this code path
            // (in-process previews never call run_session).
            let menu = stream.as_ref().and_then(|st| {
                let c = st.connector.as_ref()?;
                st.capture.as_ref()?; // no capture, no menu — the button would be unclickable
                // The video content's top edge in swapchain pixels — the same centered
                // aspect-fit origin `finger_to_content`/`content_to_window_px` use. The
                // button anchors to it rather than the window border: on a letterboxed
                // window the black-bar band above the content is dead space the
                // host-reported cursor can never enter (field report: the button up
                // there was unclickable). 0 until the first frame lands.
                let content_top = st.last_video.map_or(0.0, |(vw, vh)| {
                    let (pw, ph) = window.size_in_pixels();
                    let fit = (pw as f32 / vw.max(1) as f32).min(ph as f32 / vh.max(1) as f32);
                    (ph as f32 - vh as f32 * fit) / 2.0
                });
                Some(MenuModel {
                    codec: c.codec,
                    stats_on: stats_verbosity != StatsVerbosity::Off,
                    fullscreen,
                    content_top,
                    via_relay: st.params.relay.on_relay.load(Ordering::Relaxed),
                    // Enabled with a known relay endpoint — or while already ON it
                    // (switching back to direct needs no endpoint).
                    relay_available: !st.params.relay.via.is_empty()
                        || st.params.relay.on_relay.load(Ordering::Relaxed),
                })
            });
            // The software-cursor position the overlay draws while the menu panel is open
            // in captured-relative mode — the same coordinate the synthesized clicks
            // hit-test at. `None` in real-pointer modes (uncaptured / desktop model): the
            // OS cursor serves there. Recomputed HERE rather than copied from the re-sync
            // block above — the menu-action drain in between can flip the mouse model.
            let menu_cursor_pos = stream
                .as_ref()
                .and_then(|st| st.capture.as_ref())
                .filter(|cap| cap.captured() && !cap.desktop())
                .map(|_| menu_cursor);
            let ctx = FrameCtx {
                width: pw,
                height: ph,
                // Re-read per frame, not once at startup: dragging the window to a second monitor
                // with a different scale (or changing the scale setting live) updates this, and the
                // overlay's damage gate picks the new value up on the next redraw.
                scale: overlay_scale(window.display_scale(), osd_scale_pref),
                stats,
                hint,
                access: access_chip.as_deref(),
                notice: access_notice,
                switching: (!switch_notice.is_empty()).then_some(switch_notice.as_str()),
                transfer: (!transfer_notice.is_empty()).then_some(transfer_notice.as_str()),
                mic_muted,
                resizing,
                pad: pad.as_ref().map(|p| p.name.as_str()),
                pad_pref: pad.as_ref().map(|p| p.pref),
                pads: &pads,
                menu,
                menu_cursor: menu_cursor_pos,
            };
            match o.frame(&ctx) {
                Ok(f) => overlay_frame = f,
                Err(e) => {
                    if matches!(mode, ModeCtl::Browse(_)) {
                        return Err(e).context("console UI frame (required for --browse)");
                    }
                    tracing::warn!(error = %format!("{e:#}"),
                        "overlay frame failed — disabling the console UI");
                    overlay = None;
                    overlay_frame = None;
                }
            }
        }

        // --- Frames: drain to the newest, upload + present -------------------------------
        let mut presented_video = false;
        if let Some(st) = &mut stream {
            // Mastering metadata (0xCE) → the presentation engine, ahead of the frame
            // that needs it. Low-rate (session start + mastering changes / keyframes).
            if let Some(c) = &st.connector {
                while let Ok(m) = c.next_hdr_meta(Duration::ZERO) {
                    presenter.set_hdr_metadata(m);
                }
            }
            // Present-wait completions drive the latch clock, the glass gate, and the
            // host-facing grid — drained every pass (a 1 Hz batch would starve all
            // three; the waiter's SDL wake pairs with this so completions never wait
            // out the event timeout).
            if presenter.present_timing_active() {
                let samples = presenter.take_presented_samples();
                if !samples.is_empty() {
                    let clock_offset_ns = st
                        .clock_offset
                        .as_ref()
                        .map_or(0, |o| o.load(Ordering::Relaxed));
                    let period = st.clock.period_ns();
                    let mut stamps = Vec::with_capacity(samples.len());
                    for s in &samples {
                        let e2e = (s.displayed_ns as i128 + clock_offset_ns as i128
                            - s.pts_ns as i128)
                            .max(0) as u64;
                        if e2e > 0 && e2e < 10_000_000_000 {
                            st.win_e2e_us.push(e2e / 1000);
                            // Hand the audio plane the figure it has to hit. This is the TRUE
                            // on-glass branch, so it is the best reference we can offer.
                            if let Some(c) = st.video_e2e.as_ref() {
                                c.store(e2e, Ordering::Relaxed);
                            }
                        }
                        st.win_disp_us
                            .push(s.displayed_ns.saturating_sub(s.decoded_ns) / 1000);
                        // The display split (WP4): our pipeline vs the vsync latch. Only
                        // meaningful with true glass stamps, which is exactly when this
                        // branch runs.
                        st.win_pace_us
                            .push(s.submitted_ns.saturating_sub(s.decoded_ns) / 1000);
                        st.win_latch_us
                            .push(s.displayed_ns.saturating_sub(s.submitted_ns) / 1000);
                        // Latch miss (the adaptive margin's error signal): glass later
                        // than one panel period past submit, PLUS the lead we already
                        // applied — i.e. the slot we aimed at was missed. Measuring the
                        // real latch rather than the store's own evictions is the
                        // Android 0.23.0 correction: policy drops happen whenever the
                        // stream out-runs the panel and say nothing about the latch, and
                        // widening on them walked the margin to its ceiling on healthy
                        // devices, re-imposing the very display latency it had removed.
                        if st.store.is_smoothing()
                            && s.displayed_ns.saturating_sub(s.submitted_ns) > period + st.margin_ns
                        {
                            st.win_misses += 1;
                        }
                        stamps.push(s.displayed_ns);
                    }
                    st.clock.note_batch(&stamps);
                    // Same stamps answer "is VRR live" — the panel either quantizes them
                    // to its grid or follows our cadence. Evidence only counts from a
                    // window whose presents were flowing normally: a distressed pipeline
                    // (stale force-opens) smears spacings for reasons that have nothing
                    // to do with the panel, and on glass that flapped the verdict.
                    //
                    // ⚠ The reference is the DISPLAY MODE's period, NOT the learned one.
                    // The learned grid comes from our own present spacings, and a stream
                    // running below panel rate only ever produces multiples ≥ its frame
                    // interval — so the learner adopts our cadence as "the grid" and every
                    // delta then looks on-grid by construction. Measured on .21
                    // (2026-08-02): a 40-50 fps stream on a 60 Hz panel learned 18-22 ms
                    // and the probe reported VRR on a display with VRR provably disabled.
                    // The vblank grid is the mode's refresh; that is what presents
                    // quantize to when VRR is off.
                    //
                    // ⚠⚠ And it is only asked under a FIFO-family mode. The whole test
                    // rests on "with VRR off, a present waits for vblank" — MAILBOX and
                    // IMMEDIATE deliberately break that, so their stamps are never
                    // grid-quantized and the probe would call every mailbox session VRR.
                    // Measured on .21: same panel, same second — fifo read `no`
                    // (correct, period 16.56 ms), mailbox read `yes` (wrong). Outside
                    // FIFO the honest answer is "cannot tell", i.e. Unknown.
                    let healthy = st.presented.forced == 0;
                    if presenter.vblank_locked() {
                        st.cadence.note(&stamps, st.mode_period_ns, healthy);
                    }
                    // Phase-locked capture, the presenter's half: publish the grid the
                    // local clock just learned — a recent TRUE on-glass instant plus
                    // the latch period — for the pump's ~1 Hz PhaseReport. One learner
                    // feeds both, so the report and the scheduler cannot disagree.
                    if let Some(grid) = &st.latch_grid {
                        grid.period_ns
                            .store(st.clock.period_ns(), Ordering::Relaxed);
                        grid.anchor_ns
                            .store(st.clock.anchor_ns(), Ordering::Relaxed);
                    }
                }
            }

            // Intake into the intent store: a newest-wins slot under latency (the
            // shipped drain, now with displacement counters), the smoothing FIFO under
            // smoothness. PyroWave collapses smoothness to latency for the stream: its
            // plane-ring retirement accounting assumes the newest-wins hand-off
            // (`video_pyrowave::RETIRE_HANDOVERS`), and all-intra frames make
            // buffering moot anyway.
            while let Ok(f) = st.frames.try_recv() {
                let repeat = f.repeat;
                st.win_repeats += u32::from(repeat);
                #[cfg(all(any(target_os = "linux", windows), feature = "pyrowave"))]
                if st.store.is_smoothing() && matches!(f.image, DecodedImage::PyroWave(_)) {
                    st.store.force_latency();
                    if !st.pyro_latency_forced {
                        st.pyro_latency_forced = true;
                        tracing::info!(
                            "PyroWave stream — smoothness buffering does not apply \
                             (latency pacing)"
                        );
                    }
                }
                // The intent AFTER any PyroWave collapse above, so a wavelet stream folds
                // nothing into a loop it will never consult.
                let smoothing = st.store.is_smoothing();
                // A repeat is shown on arrival and stays out of the cadence clock: it is the
                // picture already on glass, and its near-free encode would read as an early
                // arrival. Shown, it keeps a VRR panel off its own refresh filler (RFC §4.1).
                let due_ns = if repeat {
                    0
                } else {
                    st.pacer
                        .due_ns(smoothing, f.pts_ns, f.decoded_ns, st.source_interval_ns)
                        .unwrap_or(0)
                };
                st.store.submit(Paced { frame: f, due_ns });
            }

            // One frame out, by intent: latency takes the newest whenever the glass
            // gate allows; smoothness serves the frame whose due time has come (the
            // preroll/underflow behavior lives in the store).
            let now_ns = session::now_ns();
            st.pacer.follow(st.cadence.verdict());
            let mut to_present = if st.store.is_smoothing() {
                if st.pacer.free_running() {
                    // Variable refresh, measured: the panel refreshes when we present, so
                    // there is no grid to aim at and the due time IS the target.
                    st.store.take(|p| p.due_ns <= now_ns as i64)
                } else {
                    // The first latch still reachable from here, given the submit lead. A
                    // frame due before it cannot be shown any sooner by waiting; one due
                    // after it would land a slot early, which is the judder this exists to
                    // remove. (`next_slot_after` is monotone, so "its own target slot is
                    // not later than this one" reduces to the comparison below.)
                    let slot = st
                        .clock
                        .next_slot_after(now_ns.saturating_add(st.margin_ns));
                    st.store.take(|p| p.due_ns < slot as i64)
                }
            } else {
                st.store.take(|_| true)
            };
            // The FIFO glass budget: one undisplayed present in flight, so the
            // swapchain's own FIFO can never become a standing queue (a measured
            // 11-13 ms at 60 Hz on MAILBOX-less drivers). Only FIFO modes queue and
            // only present timing can count, so everywhere else this stays inert and
            // behavior is the shipped arrival pacing.
            if pacing_active && presenter.needs_glass_gate() && presenter.present_timing_active() {
                if let Some(f) = to_present.take() {
                    if st.gate.open(presenter.presents_outstanding(), now_ns) {
                        to_present = Some(f);
                    } else {
                        // Parked: a newest-wins store replaces it if a fresher frame
                        // lands; the waiter's wake (or the 100 ms stale force-open)
                        // retries.
                        st.store.put_back(f);
                    }
                }
            }
            if let Some(Paced { frame: f, .. }) = to_present {
                // Resize END: a frame at the steered target size means the sharp new-mode
                // picture is here — lift the scrim. A no-op unless a switch is in flight.
                let (fw, fh) = f.image.dimensions();
                st.resize_overlay.decoded(fw, fh);
                st.last_video = Some((fw, fh)); // touch passthrough's source rect
                let DecodedFrame {
                    pts_ns,
                    decoded_ns,
                    repeat: _,
                    image,
                } = f;
                let did_present = match image {
                    // PyroWave planar frames: already on the presenter's device and
                    // fence-complete — a present failure has no demote rung (nothing
                    // else decodes the codec); only device loss ends the session.
                    #[cfg(all(any(target_os = "linux", windows), feature = "pyrowave"))]
                    DecodedImage::PyroWave(f) => {
                        // The wavelet stream carries the negotiated ColorInfo (no VUI): an
                        // HDR (PQ) pyrowave session presents through the HDR10 path exactly
                        // like the H.26x codecs (design/pyrowave-444-hdr.md Phase 3).
                        st.hdr = f.color.is_pq();
                        st.hdr_untonemapped = false;
                        match presenter.present(
                            &window,
                            FrameInput::PyroWave(f),
                            overlay_frame.as_ref(),
                        ) {
                            Ok(p) => {
                                st.pyro_present_warned = false;
                                p
                            }
                            Err(e) => {
                                if device_lost(&e) {
                                    return Err(e)
                                        .context("GPU device lost — the session cannot continue");
                                }
                                if !st.pyro_present_warned {
                                    st.pyro_present_warned = true;
                                    tracing::warn!(
                                        error = %format!("{e:#}"),
                                        "pyrowave present failed — suppressing repeats until it recovers"
                                    );
                                }
                                false
                            }
                        }
                    }
                    DecodedImage::Cpu(c) => {
                        st.hdr = c.color.is_pq();
                        // Since M8 the software lane uploads planes into the SAME planar
                        // CSC pass as the hardware lanes, so a PQ stream is tone-mapped
                        // there exactly like theirs — the badge no longer has to warn
                        // that this lane shows PQ raw, because it does not.
                        st.hdr_untonemapped = false;
                        // Same treatment as the pyrowave arm below, and for the same
                        // reason: since M8 this arm allocates three plane images (plus
                        // memory and views) on every size change and runs a render pass,
                        // so it has failure modes a staging upload never had — and it is
                        // the LAST rung, so a present failure has nothing left to demote
                        // to. Drop the frame and keep the session; only a lost device
                        // ends it.
                        match presenter.present(
                            &window,
                            FrameInput::Cpu(&c),
                            overlay_frame.as_ref(),
                        ) {
                            Ok(p) => {
                                st.cpu_present_warned = false;
                                p
                            }
                            Err(e) => {
                                if device_lost(&e) {
                                    return Err(e)
                                        .context("GPU device lost — the session cannot continue");
                                }
                                if !st.cpu_present_warned {
                                    st.cpu_present_warned = true;
                                    tracing::warn!(
                                        error = %format!("{e:#}"),
                                        "software present failed — suppressing repeats until it recovers"
                                    );
                                }
                                false
                            }
                        }
                    }
                    // The VAAPI rung's output: dmabuf fds plus a plane layout, guard
                    // opaque. (This arm took libavcodec's VAAPI rung too until M10; the
                    // import and its failure-streak demotion were identical for both.)
                    #[cfg(target_os = "linux")]
                    DecodedImage::NativeDmabuf(d)
                        if presenter.supports_dmabuf() && !st.dmabuf_demoted =>
                    {
                        st.hdr = d.color.is_pq();
                        st.hdr_untonemapped = false;
                        match presenter.present(
                            &window,
                            FrameInput::Dmabuf(d),
                            overlay_frame.as_ref(),
                        ) {
                            Ok(p) => {
                                st.hw_fails = 0;
                                p
                            }
                            // Import/CSC failure is survivable (the stream continues on
                            // the next frame) — but a streak means this box can't do the
                            // hw path: demote the decoder to software, same contract as
                            // the GTK presenter's GL-converter failures. A lost DEVICE
                            // is not survivable and must not demote — see [`device_lost`].
                            Err(e) => {
                                if device_lost(&e) {
                                    return Err(e)
                                        .context("GPU device lost — the session cannot continue");
                                }
                                st.hw_fails += 1;
                                tracing::warn!(error = %format!("{e:#}"), fails = st.hw_fails,
                                    "hardware present failed");
                                if st.hw_fails >= 3 && !st.dmabuf_demoted {
                                    st.dmabuf_demoted = true;
                                    tracing::warn!("demoting the decoder to software");
                                    st.force_software.store(true, Ordering::Relaxed);
                                }
                                false
                            }
                        }
                    }
                    #[cfg(target_os = "linux")]
                    DecodedImage::NativeDmabuf(_) => {
                        // No import extensions on this device (or already demoted) — the
                        // pump rebuilds the decoder as software; frames flow again soon.
                        if !st.dmabuf_demoted {
                            st.dmabuf_demoted = true;
                            tracing::warn!(
                                "no dmabuf import support on this device — demoting the \
                                 decoder to software"
                            );
                            st.force_software.store(true, Ordering::Relaxed);
                        }
                        false
                    }
                    // D3D11VA: shared-texture import, same gate + failure-streak
                    // demotion contract as the dmabuf path.
                    #[cfg(windows)]
                    DecodedImage::D3d11(d) if presenter.supports_d3d11() && !st.dmabuf_demoted => {
                        st.hdr = d.color.is_pq();
                        st.hdr_untonemapped = false;
                        match presenter.present(
                            &window,
                            FrameInput::D3d11(d),
                            overlay_frame.as_ref(),
                        ) {
                            Ok(p) => {
                                st.hw_fails = 0;
                                p
                            }
                            Err(e) => {
                                // Lost device ⇒ unrecoverable, never demote ([`device_lost`]).
                                if device_lost(&e) {
                                    return Err(e)
                                        .context("GPU device lost — the session cannot continue");
                                }
                                st.hw_fails += 1;
                                tracing::warn!(error = %format!("{e:#}"), fails = st.hw_fails,
                                    "hardware present failed");
                                if st.hw_fails >= 3 && !st.dmabuf_demoted {
                                    st.dmabuf_demoted = true;
                                    tracing::warn!("demoting the decoder to software");
                                    st.force_software.store(true, Ordering::Relaxed);
                                }
                                false
                            }
                        }
                    }
                    #[cfg(windows)]
                    DecodedImage::D3d11(_) => {
                        // No import extensions on this device (or already demoted) — the
                        // pump rebuilds the decoder as software; frames flow again soon.
                        if !st.dmabuf_demoted {
                            st.dmabuf_demoted = true;
                            tracing::warn!(
                                "no win32 external-memory import on this device — demoting \
                                 the decoder to software"
                            );
                            st.force_software.store(true, Ordering::Relaxed);
                        }
                        false
                    }
                    // Native Vulkan Video (pf-vkdecode): decoded on the presenter's own
                    // device — present is views + CSC, no import step to gate on. Same
                    // failure-streak demotion contract as the dmabuf path. A
                    // drained/demoted frame drops through the arm below — its guard still
                    // returns the decoder's slot.
                    DecodedImage::NativeVk(v) if !st.dmabuf_demoted => {
                        st.hdr = v.color.is_pq();
                        st.hdr_untonemapped = false;
                        match presenter.present(
                            &window,
                            FrameInput::NativeVk(v),
                            overlay_frame.as_ref(),
                        ) {
                            Ok(p) => {
                                st.hw_fails = 0;
                                p
                            }
                            Err(e) => {
                                // Lost device ⇒ unrecoverable, never demote ([`device_lost`]).
                                if device_lost(&e) {
                                    return Err(e)
                                        .context("GPU device lost — the session cannot continue");
                                }
                                st.hw_fails += 1;
                                tracing::warn!(error = %format!("{e:#}"), fails = st.hw_fails,
                                    "native vulkan present failed");
                                if st.hw_fails >= 3 {
                                    st.dmabuf_demoted = true;
                                    tracing::warn!("demoting the decoder to software");
                                    st.force_software.store(true, Ordering::Relaxed);
                                }
                                false
                            }
                        }
                    }
                    DecodedImage::NativeVk(_) => false, // demoted — drain until rebuild
                };
                if did_present {
                    presented_video = true;
                    if opts.json_status && !st.ready_announced {
                        st.ready_announced = true;
                        println!("{{\"ready\":true}}");
                    }
                    if presenter.present_timing_active() {
                        // T0.2: hand the frame's stamps to the present-wait waiter — the
                        // e2e/display samples arrive via `take_presented_samples` with a
                        // TRUE on-glass stamp instead of the submit-time one below.
                        presenter.note_presented(pts_ns, decoded_ns);
                        st.gate.note_present(now_ns);
                        st.win_out_max = st.win_out_max.max(presenter.presents_outstanding());
                    } else {
                        let displayed_ns = session::now_ns();
                        // The `displayed` stamp (same clamp rules as the pump's windows).
                        let clock_offset_ns = st
                            .clock_offset
                            .as_ref()
                            .map_or(0, |o| o.load(Ordering::Relaxed));
                        let e2e = (displayed_ns as i128 + clock_offset_ns as i128 - pts_ns as i128)
                            .max(0) as u64;
                        if e2e > 0 && e2e < 10_000_000_000 {
                            st.win_e2e_us.push(e2e / 1000);
                            // Same hand-off as the glass-stamped branch above. This one is anchored
                            // on the submit instant rather than a true latch, so it UNDERSTATES the
                            // video leg by up to a refresh period — the audio loop's deadband is
                            // wider than that, which is what keeps the approximation harmless.
                            if let Some(c) = st.video_e2e.as_ref() {
                                c.store(e2e, Ordering::Relaxed);
                            }
                        }
                        st.win_disp_us
                            .push(displayed_ns.saturating_sub(decoded_ns) / 1000);
                        // No glass stamps on this stack: the submit instant anchors an
                        // approximate grid on the mode's refresh period, so smoothness
                        // still drains one frame per (approximate) slot.
                        st.clock.note_batch(&[displayed_ns]);
                    }
                }
            }

            // Fold the presenter window into the shared stats line once per second.
            // (The on-glass samples themselves are drained every pass above — they
            // drive the latch clock and glass gate, not just this fold.)
            if st.win_start.elapsed() >= Duration::from_secs(1) {
                let (e2e_p50, e2e_p95) = session::window_percentiles(&mut st.win_e2e_us);
                let (disp_p50, _) = session::window_percentiles(&mut st.win_disp_us);
                let (pace_p50, _) = session::window_percentiles(&mut st.win_pace_us);
                let (latch_p50, _) = session::window_percentiles(&mut st.win_latch_us);
                // Drained ONCE per window and shared by the HUD and the log line below —
                // a second `take_counters` would read zeros.
                let (replaced, q_drop, q_dry) = st.store.take_counters();
                let (gated, forced) = st.gate.take_counters();
                st.presented = PresentedWindow {
                    e2e_p50_ms: e2e_p50 as f32 / 1000.0,
                    e2e_p95_ms: e2e_p95 as f32 / 1000.0,
                    display_ms: disp_p50 as f32 / 1000.0,
                    pace_ms: pace_p50 as f32 / 1000.0,
                    latch_ms: latch_p50 as f32 / 1000.0,
                    mode: presenter.present_mode_name(),
                    vrr: st.cadence.verdict(),
                    smoothing: st.store.is_smoothing(),
                    q_drop,
                    q_dry,
                    gated,
                    forced,
                };
                st.win_e2e_us.clear();
                st.win_disp_us.clear();
                st.win_pace_us.clear();
                st.win_latch_us.clear();
                st.win_start = Instant::now();
                // Adaptive slot margin (the Android presenter's measured recipe):
                // start at 0 — a fixed lead is pure display tax — and widen one step
                // per window whose measured latch misses demand it. One-way per
                // stream; the next stream restarts at 0.
                if st.store.is_smoothing() && st.win_misses > 2 && st.margin_ns < MARGIN_MAX_NS {
                    st.margin_ns = (st.margin_ns + MARGIN_STEP_NS).min(MARGIN_MAX_NS);
                    tracing::info!(
                        margin_us = st.margin_ns / 1000,
                        misses = st.win_misses,
                        "smoothness slot margin widened (measured latch misses)"
                    );
                }
                // The 1 Hz presenter line (the Apple `pf-present` analogue): emitted
                // when anything moved, or always under YUNHUAN_PRESENT_DEBUG=1 —
                // the field-triage instrument for the intent engine.
                if pacing_active && (present_debug || q_drop + q_dry + gated + forced > 0) {
                    let cadence_health = st.pacer.health();
                    tracing::info!(
                        smoothing = st.presented.smoothing,
                        mode = st.presented.mode,
                        vrr = st.presented.vrr.label(),
                        replaced,
                        q_drop,
                        q_dry,
                        gated,
                        forced,
                        misses = st.win_misses,
                        repeats = st.win_repeats,
                        out_max = st.win_out_max,
                        pace_ms = st.presented.pace_ms,
                        latch_ms = st.presented.latch_ms,
                        period_us = st.clock.period_ns() / 1000,
                        margin_us = st.margin_ns / 1000,
                        // The cadence loop's current hold and the jitter it is sized from,
                        // plus the frames whose due time had already passed when they
                        // arrived — the direct read on whether the cushion is big enough.
                        // All three are cumulative/instantaneous, NOT window sums like the
                        // counters above: the loop's state is what a triage session wants,
                        // and a one-second slice of a running estimate says nothing.
                        cushion_us = cadence_health.cushion_ns / 1000,
                        jitter_us = cadence_health.jitter_ns / 1000,
                        late = cadence_health.late,
                        "presenter window"
                    );
                }
                st.win_misses = 0;
                st.win_repeats = 0;
                st.win_out_max = 0;
            }
        }

        // Composite the overlay every iteration when no video frame drove a present but
        // stream chrome still needs to change: browse-idle, a resize scrim, or a codec/
        // transport switch notice. The latter two span a frame gap while the host rebuilds,
        // so waiting for the next decoded frame would leave the notice invisible. FIFO
        // vsync-throttles this to the display rate; the 15 ms wait keeps it smooth.
        let resize_scrim = stream.as_ref().is_some_and(|s| s.resize_overlay.active());
        let browse_idle = matches!(mode, ModeCtl::Browse(_))
            && stream.as_ref().is_none_or(|s| s.connector.is_none());
        if !presented_video && (resize_scrim || browse_idle || !switch_notice.is_empty()) {
            // The UI owns the screen again: hand the swapchain back to SDR before drawing
            // it. A finished PQ stream leaves HDR10 live, and nothing else would ever turn
            // it off — `present` re-evaluates the mode only from a frame's colour
            // signalling, and these UI presents carry no frame. Guarded inside, so this is
            // free on every ordinary idle iteration. (Deliberately NOT applied to
            // `resize_scrim`: that scrim is a mid-stream gap in a session that is still
            // HDR, and flipping there would rebuild the swapchain twice per resize.)
            if browse_idle {
                presenter.leave_hdr(&window)?;
            }
            presenter.present(&window, FrameInput::Redraw, overlay_frame.as_ref())?;
        }
    };

    // Every exit from the loop above converges here, which is why the gamepad teardown belongs
    // here and not on the individual `break`s. `gamepad.detach()` only queues the detach; the
    // close — flush, host-side GamepadRemove, and the explicit rumble-stop backstop — runs when
    // the pump drains it. Single mode broke out of the loop immediately after detaching and
    // Event::Quit never detached at all, so both left forwarded pads unflushed and, if the game
    // was rumbling at the time, still buzzing.
    pump.shutdown();
    // Join the pump BEFORE the device-wide idle: its decode submissions on the shared
    // device would race vkDeviceWaitIdle otherwise.
    if let Some(st) = stream.take() {
        st.shutdown();
    }
    // Overlay resources live on the presenter's device: quiesce the queue first, drop
    // the overlay (its Drop destroys the Skia surfaces), THEN the presenter tears down.
    presenter.wait_idle();
    drop(overlay);
    Ok(outcome)
}

/// An `SDL_DisplayMode` as the panel's REAL pixels — the `0 = native` stream mode.
///
/// SDL3 reports a display mode in SCREEN COORDINATES, not pixels, and hands you the ratio
/// between the two separately as `pixel_density`. On X11 and Windows that ratio is always
/// 1.0 (SDL never sets it there, and `SDL_video.c` normalizes the unset 0.0 up to 1.0), so
/// this is a no-op — but under a Wayland compositor doing FRACTIONAL scaling it is the
/// whole ballgame: KDE at 150 % advertises a 2560×1600 panel as 1707×1067 points with
/// `pixel_density` ≈ 1.4997, and taking `m.w`/`m.h` raw is what made "Native resolution"
/// negotiate 1706×1066 (1707×1067 even-floored by `render_scale::apply`) and stream a
/// blurry two-thirds-size image. `SDL_VIDEO_WAYLAND_SCALE_TO_DISPLAY=1` is the same fix
/// from the outside — it makes SDL report the native mode itself — which is why setting it
/// was a workaround.
///
/// The density is the exact `pixels / points` ratio SDL derived from the output, so the
/// multiplication recovers the panel size to the pixel rather than approximating it.
fn native_mode(w: i32, h: i32, pixel_density: f32, refresh_rate: f32) -> Mode {
    // A non-finite or non-positive density is SDL telling us nothing useful; 1× at least
    // preserves the pre-fix behaviour instead of collapsing the mode to zero.
    let density = if pixel_density.is_finite() && pixel_density > 0.0 {
        pixel_density
    } else {
        1.0
    };
    let px = |v: i32| (v.max(0) as f32 * density).round().max(0.0) as u32;
    Mode {
        width: px(w),
        height: px(h),
        refresh_hz: refresh_rate.round().max(0.0) as u32,
    }
}

/// Match-window (D1): replace the params' requested w/h with the window's physical pixel
/// size — even-floored (the host's `validate_dimensions` rejects odd) and clamped to a
/// sane minimum — keeping the resolved refresh. Under `--fullscreen` the window IS the
/// display, so this degenerates to the display's native mode.
fn apply_match_window(
    params: &mut SessionParams,
    window: &sdl3::video::Window,
    render_scale: f64,
    max_dim: u32,
) {
    let (pw, ph) = window.size_in_pixels();
    // × the render scale (even + codec-clamped), so match-window supersamples/undersamples exactly
    // like the fixed-mode path; 1.0 leaves the window's native pixels (the prior behaviour).
    let (w, h) = yunhuan_core::render_scale::apply(pw, ph, render_scale, max_dim);
    params.mode.width = w;
    params.mode.height = h;
    tracing::info!(
        w,
        h,
        "match-window: requesting the scaled window pixel size"
    );
}

/// Per-iteration HUD/title refresh: follow the live mode slot (updated by any accepted
/// ack — a follower request, another trigger, or a host-side corrective rollback), and pick
/// up a title-base update (the host's advertised name learned at connect).
fn hud_mode_tick(st: &mut StreamState, window: &mut sdl3::video::Window) {
    if let Some(slot) = &st.title_slot {
        if let Ok(mut pending) = slot.lock() {
            if !pending.is_empty() {
                st.title_base = std::mem::take(&mut *pending);
                let title = if st.mode_line.is_empty() {
                    st.title_base.clone()
                } else {
                    format!("{} · {}", st.title_base, st.mode_line)
                };
                let _ = window.set_title(&title);
            }
        }
    }
    let Some(c) = &st.connector else {
        return;
    };
    let m = c.mode();
    if st.shown_mode.is_some_and(|prev| prev != m) {
        st.mode_line = format!("{}×{}@{}", m.width, m.height, m.refresh_hz);
        tracing::info!(mode = %st.mode_line, "stream mode switched");
        let _ = window.set_title(&format!("{} · {}", st.title_base, st.mode_line));
        // A switch is a full host-side rebuild of the virtual display and the encoder: the
        // interval the cushion is bounded by can change, and the gap the rebuild leaves is
        // a hole the cadence estimate must re-anchor across rather than slew over.
        st.source_interval_ns = frame_interval_ns(m.refresh_hz, 0);
        st.pacer.reset();
    }
    st.shown_mode = Some(m);
}

/// Match-window (D2) per-iteration tick: fire the debounced `Reconfigure` once ~400 ms
/// pass with no further resize events. The shared trigger discipline:
///   * physical pixels, even-floored, clamped ≥ 320×200; the current refresh is kept;
///   * ≥ 1 s between requests (the accept ack round-trips in milliseconds — it precedes
///     the host's rebuild — so the spacing also keeps at most ~one request outstanding);
///   * each distinct size is requested at most ONCE (`resize_requested`): a rejected
///     size isn't re-asked until the window changes, and a host-side rollback (accepted,
///     rebuild failed, corrective ack restored the old mode) can't loop.
fn resize_tick(
    st: &mut StreamState,
    window: &mut sdl3::video::Window,
    persist: &mut dyn FnMut(u32, u32),
    render_scale: f64,
    max_dim: u32,
) {
    let Some(c) = &st.connector else {
        return; // not connected yet — the pending stamp survives until we are
    };
    let m = c.mode();
    // × the render scale (even + codec-clamped) so a resize under Match-window targets the same
    // supersampled space the live mode is in; 1.0 leaves the window's native pixels. resize_decision
    // re-normalizes idempotently.
    let (pw, ph) = window.size_in_pixels();
    let pixel_size = yunhuan_core::render_scale::apply(pw, ph, render_scale, max_dim);
    match resize_decision(
        Instant::now(),
        &mut st.resize_pending,
        st.resize_sent_at,
        st.resize_requested,
        (m.width, m.height),
        pixel_size,
    ) {
        ResizeAction::Wait => {}
        ResizeAction::Settled(target) => {
            // The debounce settled: persist the window's LOGICAL size for the next
            // launch (its window is created in logical units) even when no request goes
            // out (e.g. resized back to the streamed size).
            let (lw, lh) = window.size();
            persist(lw, lh);
            let Some((w, h)) = target else { return };
            tracing::info!(w, h, "window resized — requesting mode switch");
            if c.request_mode(Mode {
                width: w,
                height: h,
                refresh_hz: m.refresh_hz,
            })
            .is_err()
            {
                tracing::warn!("mode-switch request dropped — control channel closed");
            }
            st.resize_requested = Some((w, h));
            st.resize_sent_at = Some(Instant::now());
            // Show the scrim + spinner until a frame at this size lands (or the timeout):
            // the live drag itself stays sharp; only the host's rebuild gap is covered.
            st.resize_overlay.steering(w, h, Instant::now());
        }
    }
}

/// What one [`resize_decision`] tick decided.
#[derive(Debug, PartialEq, Eq)]
enum ResizeAction {
    /// Nothing to do yet (no resize pending, still debouncing, or spacing defers — the
    /// pending stamp is kept so a later tick retries).
    Wait,
    /// The debounce settled (pending cleared, the caller persists the window size), with
    /// the mode to request — `None` when the size needs no switch (equal to the streamed
    /// mode, or this exact size was already requested once).
    Settled(Option<(u32, u32)>),
}

/// The D2 trigger discipline as a pure decision (unit-tested — CI can't open windows):
/// debounce to resize-end, ≥ 1 s between requests, physical pixels even-floored and
/// clamped ≥ 320×200, skip when equal to the streamed mode, and each distinct size
/// requested at most once (covers rejected sizes AND host-side rollbacks).
fn resize_decision(
    now: Instant,
    pending: &mut Option<Instant>,
    sent_at: Option<Instant>,
    requested: Option<(u32, u32)>,
    current: (u32, u32),
    pixel_size: (u32, u32),
) -> ResizeAction {
    const DEBOUNCE: Duration = Duration::from_millis(400);
    const SPACING: Duration = Duration::from_secs(1);
    let Some(since) = *pending else {
        return ResizeAction::Wait;
    };
    if now.duration_since(since) < DEBOUNCE {
        return ResizeAction::Wait;
    }
    if sent_at.is_some_and(|at| now.duration_since(at) < SPACING) {
        return ResizeAction::Wait; // keep the pending stamp — a later tick retries
    }
    *pending = None;
    let target = ((pixel_size.0 & !1).max(320), (pixel_size.1 & !1).max(200));
    if current == target || requested == Some(target) {
        return ResizeAction::Settled(None);
    }
    ResizeAction::Settled(Some(target))
}

/// Resize-in-progress overlay state (design/midstream-resolution-resize.md — client UX),
/// ported from the Apple client's `ResizeIndicator`. A mid-stream Match-window switch takes
/// the host 0.3–2 s to rebuild its virtual display + encoder, and the first new-mode frame
/// is an IDR the decoder re-inits on. Rather than let the stream stretch to the changed
/// window during that gap, the presenter EMBRACES the delay: a deliberate scrim + spinner
/// the instant a switch is requested, cleared the instant the sharp new-resolution frame is
/// on screen — so the wait reads as intentional, not as lag.
///
/// Driven entirely by signals the presenter already has (no new protocol):
///   * START — [`resize_tick`] reports the size it just requested (`steering`).
///   * END — the decode pipeline reports each frame's dimensions; when they reach the
///     target the new picture is here (`decoded`). The accepted-switch ack alone can't
///     end it: the ack round-trips in milliseconds, ahead of the host's rebuild.
///   * TIMEOUT — the safety net for a switch that never delivers the exact target (a
///     gamescope reject, an advertised-mode cap, or a corrective ack landing a different
///     size); `tick` clears it after [`ResizeIndicator::TIMEOUT`].
///
/// Pure + clock-injected so the transition logic is unit-tested without a live session.
#[derive(Default)]
struct ResizeIndicator {
    /// The size the follower is steering toward — cleared once a decoded frame reaches it.
    /// `Some` ⇔ the scrim + spinner should be shown.
    target: Option<(u32, u32)>,
    /// When the current active span began — the timeout is measured from here.
    since: Option<Instant>,
}

impl ResizeIndicator {
    /// How long to keep the overlay up if the target frame never arrives.
    const TIMEOUT: Duration = Duration::from_millis(2500);

    /// Whether the scrim + spinner should be shown.
    fn active(&self) -> bool {
        self.target.is_some()
    }

    /// A switch to `w`×`h` was just requested — show the overlay now. The timeout re-arms
    /// only when the target actually changes, so a drag that walks through several sizes
    /// (each its own request) never trips the timeout mid-gesture.
    fn steering(&mut self, w: u32, h: u32, now: Instant) {
        if self.target != Some((w, h)) {
            self.since = Some(now);
        }
        self.target = Some((w, h));
    }

    /// A decoded frame arrived at `w`×`h`. Clears the overlay once it matches the steered
    /// target — the sharp new-resolution picture is on glass.
    fn decoded(&mut self, w: u32, h: u32) {
        if self.target == Some((w, h)) {
            self.target = None;
            self.since = None;
        }
    }

    /// Timeout safety net: stop showing once [`TIMEOUT`](Self::TIMEOUT) has elapsed with no
    /// matching frame (a rejected or host-capped switch never delivers the exact target).
    fn tick(&mut self, now: Instant) {
        if self
            .since
            .is_some_and(|s| now.duration_since(s) >= Self::TIMEOUT)
        {
            self.target = None;
            self.since = None;
        }
    }
}

/// Apply the capture state to the window: pointer lock (relative mouse + hidden cursor)
/// and a keyboard grab, so system chords (Alt+Tab, the Windows key / Super) reach the
/// host while captured instead of the local shell. SDL implements the grab per platform:
/// a low-level keyboard hook on Windows (the same mechanism the WinUI shell's in-process
/// client used its own WH_KEYBOARD_LL hooks for), `zwp_keyboard_shortcuts_inhibit_manager_v1`
/// on Wayland, `XGrabKeyboard` (plus the `_XWAYLAND_MAY_GRAB_KEYBOARD` message under
/// XWayland) on X11.
///
/// `inhibit` is [`Settings::inhibit_shortcuts`] — off leaves every system chord with the
/// local shell mid-stream, which is what a second-screen/work profile wants. It only ever
/// *removes* a grab: capture state still gates it, so releasing input (focus loss, the
/// Ctrl+Alt+Shift+Q chord, session end) always hands the chords back.
///
/// The `desktop` mouse model never locks: the pointer roams (and leaves the window)
/// freely, the local cursor is hidden over the window — the host's composited cursor,
/// tracking our absolute sends, is the one you see (until the M2 cursor channel flips
/// who draws it) — and system chords stay local (a remote desktop is something you
/// Alt-Tab away from, not into). `desktop` only matters while `on`.
///
/// `grants` is the session's effective access mask (per-client access §7 "not capture
/// what can't land"): no pointer lock without the POINTER bit, no keyboard grab without
/// KEYBOARD — a locked pointer whose motion the host drops, or grabbed system chords
/// over dead keys, is the "my input does nothing and nobody says why" failure mode this
/// exists to prevent. On-sites pass `Capture::grants()`; off-sites pass `0` (with `on`
/// false every term is off regardless).
fn apply_capture(
    window: &mut sdl3::video::Window,
    mouse: &sdl3::mouse::MouseUtil,
    on: bool,
    desktop: bool,
    inhibit: bool,
    grants: u32,
) {
    use yunhuan_core::quic::{GRANT_KEYBOARD, GRANT_POINTER};
    let pointer = grants & GRANT_POINTER != 0;
    mouse.set_relative_mouse_mode(window, on && !desktop && pointer);
    // The local cursor hides only while the HOST's cursor stands in for it — without the
    // POINTER grant no absolute/relative send lands, so hiding it would leave a
    // keyboard-only session with no cursor at all.
    mouse.show_cursor(!(on && pointer));
    let grab = on && !desktop && inhibit && grants & GRANT_KEYBOARD != 0;
    if !window.set_keyboard_grab(grab) && grab {
        // The one refusal SDL reports is a missing mechanism — a Wayland compositor with no
        // shortcuts-inhibit global. Said once per process: the answer never changes
        // mid-session, and this runs on every engage. Under gamescope that is the expected
        // shape, not a problem — it has no shortcuts of its own and hands the focused window
        // every key already — so it stays at debug there rather than crying wolf once per
        // Deck stream.
        static SAID: AtomicBool = AtomicBool::new(false);
        if !SAID.swap(true, Ordering::Relaxed) {
            let err = sdl3::get_error();
            if std::env::var_os("GAMESCOPE_WAYLAND_DISPLAY").is_some() {
                tracing::debug!(error = %err, "no keyboard grab under gamescope — chords already ours");
            } else {
                tracing::warn!(
                    error = %err,
                    "capture system shortcuts is on, but this compositor offers no way to grab \
                     the keyboard — system chords stay with the local shell"
                );
            }
        }
    }
}

/// One SDL mouse/touch event as the overlay wants it: swapchain PIXELS, which is the
/// space the console renders and hit-tests in. `None` for events the console can't use.
///
/// Two different conversions, and mixing them up puts every click off by the display
/// scale: SDL reports mouse positions in WINDOW coordinates (logical units — 1× on a
/// HiDPI panel at 200 % is half a pixel), while fingers arrive window-NORMALIZED (0..1).
/// Only DIRECT touch devices are offered; an indirect trackpad already drives the mouse,
/// and forwarding both would double every tap.
fn overlay_pointer(event: &Event, window: &sdl3::video::Window) -> Option<PointerInput> {
    // SDL's mouse id on mouse events it SYNTHESIZED from a touch (`SDL_TOUCH_MOUSEID`,
    // not re-exported by the sdl3 crate). The finger arms below already forward the real
    // touch stream; letting the synthesized twin through would land every tap twice —
    // once deferred (touch), once immediate (mouse) — so those events are dropped here.
    const TOUCH_MOUSEID: u32 = u32::MAX;
    let (pw, ph) = window.size_in_pixels();
    let (lw, lh) = window.size();
    // Logical → physical. A zero-sized window (minimized) would divide by zero.
    let sx = pw as f32 / lw.max(1) as f32;
    let sy = ph as f32 / lh.max(1) as f32;
    let button = |b: sdl3::mouse::MouseButton| match b {
        sdl3::mouse::MouseButton::Left => Some(PointerButton::Primary),
        sdl3::mouse::MouseButton::Right => Some(PointerButton::Secondary),
        _ => None,
    };
    Some(match event {
        Event::MouseMotion { which, x, y, .. } if *which != TOUCH_MOUSEID => PointerInput::Move {
            x: x * sx,
            y: y * sy,
        },
        Event::MouseButtonDown {
            which,
            mouse_btn,
            x,
            y,
            ..
        } if *which != TOUCH_MOUSEID => PointerInput::Down {
            x: x * sx,
            y: y * sy,
            button: button(*mouse_btn)?,
            touch: false,
        },
        Event::MouseButtonUp {
            which,
            mouse_btn,
            x,
            y,
            ..
        } if *which != TOUCH_MOUSEID => PointerInput::Up {
            x: x * sx,
            y: y * sy,
            button: button(*mouse_btn)?,
        },
        Event::MouseWheel {
            y,
            mouse_x,
            mouse_y,
            ..
        } => PointerInput::Wheel {
            x: mouse_x * sx,
            y: mouse_y * sy,
            dy: *y,
        },
        Event::FingerDown { touch_id, x, y, .. } if is_direct_touch(*touch_id) => {
            PointerInput::Down {
                x: x * pw as f32,
                y: y * ph as f32,
                button: PointerButton::Primary,
                touch: true,
            }
        }
        Event::FingerMotion { touch_id, x, y, .. } if is_direct_touch(*touch_id) => {
            PointerInput::Move {
                x: x * pw as f32,
                y: y * ph as f32,
            }
        }
        Event::FingerUp { touch_id, x, y, .. } if is_direct_touch(*touch_id) => PointerInput::Up {
            x: x * pw as f32,
            y: y * ph as f32,
            button: PointerButton::Primary,
        },
        // The pointer left the window mid-press: drop the press rather than let a release
        // that never comes leave a widget armed forever.
        Event::Window {
            win_event: WindowEvent::MouseLeave,
            ..
        } => PointerInput::Cancel,
        _ => return None,
    })
}

/// Is this SDL touch device a real touchscreen (DIRECT, window-relative coordinates)?
/// Trackpads report INDIRECT and drive the mouse — their finger events must not be
/// forwarded as touch passthrough. An unknown/invalid id (INVALID) reads as not-direct.
fn is_direct_touch(touch_id: u64) -> bool {
    use sdl3::sys::touch::{SDL_GetTouchDeviceType, SDL_TouchDeviceType, SDL_TouchID};
    // SAFETY: per the Vulkan contract above - the Vulkan handles used here are owned by this type
    // and live for the call, and every builder struct is a local that outlives it.
    unsafe { SDL_GetTouchDeviceType(SDL_TouchID(touch_id)) == SDL_TouchDeviceType::DIRECT }
}

/// Route one SDL touchscreen finger into the active session's [`Capture`] per the touch
/// model. SDL delivers window-normalized `x`/`y` (0..1) and a nanosecond `timestamp`; the
/// dispatcher hands `Capture` physical window pixels (trackpad ballistics + gesture geometry)
/// AND the finger mapped into the letterboxed content rect (pointer moves + raw passthrough).
/// Returns whether a three-finger tap asked to cycle the stats tier. Down/Move before the
/// first decoded frame have nothing to map onto and are dropped; an Up always dispatches so a
/// lift can release a held contact/drag.
fn dispatch_finger(
    phase: FingerPhase,
    window: &sdl3::video::Window,
    stream: &mut Option<StreamState>,
    finger_id: u64,
    x: f32,
    y: f32,
    timestamp: u64,
) -> bool {
    let Some(st) = stream.as_mut() else {
        return false;
    };
    let (pw, ph) = window.size_in_pixels();
    let (wx, wy) = (x * pw as f32, y * ph as f32);
    let abs = match st.last_video {
        Some(video) => {
            let (ax, ay, aw, ah) = finger_to_content((pw, ph), video, x, y);
            Abs {
                x: ax,
                y: ay,
                w: aw,
                h: ah,
            }
        }
        None if phase == FingerPhase::Up => Abs {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        },
        None => return false,
    };
    let Some(cap) = st.capture.as_mut() else {
        return false;
    };
    cap.dispatch_finger(
        phase,
        finger_id,
        wx,
        wy,
        abs,
        timestamp as f64 / 1_000_000.0,
    )
}

/// Advance the stats-overlay tier and re-render the OSD immediately from the last window
/// (waiting for the next Stats event would lag the trigger by up to 1 s). Shared by the
/// Ctrl+Alt+Shift+S chord and the three-finger touch tap: the OSD is Off ⇄ Compact (only
/// the Compact tier ships).
fn bump_stats_tier(
    verbosity: &mut StatsVerbosity,
    stream: &mut Option<StreamState>,
    presenter: &Presenter,
) {
    let tier = match *verbosity {
        StatsVerbosity::Off => StatsVerbosity::Compact,
        _ => StatsVerbosity::Off,
    };
    set_stats_tier(tier, verbosity, stream, presenter);
}

/// Set the stats-overlay tier directly, re-rendering the OSD immediately from the last
/// window (same latency argument as [`bump_stats_tier`], which is a thin wrapper over
/// this). The stream control menu's 统计浮层 switch (Off ⇄ Compact) calls this.
fn set_stats_tier(
    tier: StatsVerbosity,
    verbosity: &mut StatsVerbosity,
    stream: &mut Option<StreamState>,
    presenter: &Presenter,
) {
    *verbosity = tier;
    if let Some(st) = stream {
        st.osd_text = match &st.last_stats {
            Some(s) => match *verbosity {
                StatsVerbosity::Off => String::new(),
                _ => compact_osd_text(
                    s,
                    &st.presented,
                    st.profile.as_deref(),
                    st.params.relay.on_relay.load(Ordering::Relaxed),
                ),
            },
            None => String::new(),
        };
    }
}

/// Re-dial the current session's host with adjusted launch params — the body shared by
/// the decode-ladder fallback (`SessionEvent::CodecFallback`) and the stream control
/// menu's codec switch (`OverlayAction::SetCodec`): detach the pad, release capture, fix
/// the params up against live session state, shut the old session down, announce the
/// Reconnecting phase, start fresh.
///
/// The caller prepares `params` from `st.params` first (a fallback WIDENS
/// `exclude_codecs`; a menu switch sets `preferred_codec`) — everything from here on is
/// identical between the two, so it lives here exactly once. On the fallback path the
/// pump left nothing of its own running before the event fired (the mid-stream site
/// joins the audio/pad/clipboard threads and drops the connector), so the new session
/// starts clean, not overlapped.
#[allow(clippy::too_many_arguments)]
fn redial(
    stream: &mut Option<StreamState>,
    mut params: SessionParams,
    msg: &str,
    gamepad: &GamepadService,
    window: &mut sdl3::video::Window,
    mouse: &sdl3::mouse::MouseUtil,
    inhibit_shortcuts: bool,
    opts: &SessionOpts,
    overlay: &mut Option<Box<dyn Overlay>>,
    events: &sdl3::EventSubsystem,
    present_priority: PresentPriority,
    native_refresh_hz: u32,
) {
    gamepad.detach();
    if let Some(cap) = stream.as_mut().and_then(|st| st.capture.as_mut()) {
        cap.release(true);
    }
    apply_capture(window, mouse, false, false, inhibit_shortcuts, 0);
    // The mode this session ENDED on, not the one it dialled with: a
    // mid-session `Reconfigure` the host accepted lives only in the
    // connector, and `st.params` is a clone taken at launch — re-sending
    // it would silently undo the switch on the retry.
    if let Some(c) = stream.as_ref().and_then(|st| st.connector.as_ref()) {
        params.mode = c.mode();
    }
    params.mode.refresh_hz = if params.relay.on_relay.load(Ordering::Relaxed) {
        params.mode.refresh_hz.min(60)
    } else if params.relay.direct_refresh_hz > 0 {
        params.relay.direct_refresh_hz
    } else {
        params.mode.refresh_hz
    };
    // ...and then the window follower on top, exactly as
    // `ActionOutcome::Start` does, so a retry lands on the size the
    // window is NOW rather than the size it was at launch.
    if opts.match_window.is_some() {
        apply_match_window(
            &mut params,
            window,
            opts.render_scale,
            opts.render_scale_max_dim,
        );
    }
    // A FRESH demote flag, like `ActionOutcome::Start` builds — never the
    // old session's. `force_software` is a latch the presenter sets when
    // the hardware PRESENT path fails three times; inheriting it made an
    // HEVC→H.264 retry open a SOFTWARE H.264 decoder on a box with
    // perfectly good hardware H.264. It is shared with `params` because
    // both ends of it belong to this presenter.
    let force_software = Arc::new(AtomicBool::new(false));
    params.force_software = force_software.clone();
    // ⚠ `params.launch` rides along VERBATIM, and that is a deliberate
    // choice between two wrong answers, not an assumption of idempotence.
    // The host has no "already running → attach" branch on the launch
    // path (`punktfunk-host`'s `native/stream.rs` launches
    // unconditionally; its "launched ONCE" guarantee is scoped to
    // mid-stream rebuilds WITHIN a session), and the game survives the
    // session end under the default `GameOnSessionEnd::Keep`. So the
    // re-send is idempotent only where the LAUNCHER dedupes it —
    // `steam://rungameid` focuses the running copy, an Epic/AUMID URI
    // likewise — while a `gog:`/`custom:` target really does start a
    // second copy. Dropping the field instead is worse where it matters
    // most: on Linux the per-session gamescope is re-adopted through
    // `pf-vdisplay`'s display registry, whose reuse key INCLUDES the
    // launch command, so a retry without it would miss the lingering
    // display and orphan the running game inside it. Keeping it is the
    // only option that preserves that attach; the real fix is host-side
    // (an idempotency key on `Hello::launch`, or a running-title check
    // before the spawn) and is not M8's to make.
    //
    // Known and unfixed here for the same reason: the RETRY's game lease
    // cannot adopt a game that predates its own launch stamp (`procscan`
    // rejects anything started more than 2 s before it), so a reconnected
    // session has no game-exit detection for the rest of its life.
    if let Some(st) = stream.take() {
        st.shutdown();
    }
    if let Some(o) = overlay.as_mut() {
        o.session_phase(SessionPhase::Reconnecting(msg));
    }
    *stream = Some(StreamState::new(
        params,
        force_software,
        events.event_sender(),
        present_priority,
        native_refresh_hz,
        opts.window_title.clone(),
        opts.title_slot.clone(),
    ));
}

/// The menu/log name for a `quic::CODEC_*` bit (`0` = auto) — mirrors the menu's 编码
/// row and `trust::Settings::preferred_codec`'s string→bit mapping.
fn codec_chip_name(bit: u8) -> &'static str {
    use yunhuan_core::quic::{CODEC_AV1, CODEC_H264, CODEC_HEVC, CODEC_PYROWAVE};
    match bit {
        0 => "auto",
        CODEC_H264 => "H.264",
        CODEC_HEVC => "H.265",
        CODEC_AV1 => "AV1",
        CODEC_PYROWAVE => "PyroWave",
        _ => "unknown",
    }
}

fn fullscreen_chord(sc: sdl3::keyboard::Scancode, keymod: Mod) -> bool {
    sc == sdl3::keyboard::Scancode::Return
        && keymod.intersects(Mod::LCTRLMOD | Mod::RCTRLMOD)
        && keymod.intersects(Mod::LALTMOD | Mod::RALTMOD)
}

/// One stream-control-menu action (the top-center 功能 button's panel), handled the same
/// in every mode: the stats switch is immediate, the fullscreen toggle mirrors the
/// Ctrl+Alt+Enter chord, and a codec switch re-dials the session with the new
/// preference. Returns false for actions that are not the menu's (the shell's — the
/// browse dispatch routes those).
#[allow(clippy::too_many_arguments)]
fn menu_action(
    action: OverlayAction,
    stream: &mut Option<StreamState>,
    switch_notice: &mut String,
    stats_verbosity: &mut StatsVerbosity,
    fullscreen: &mut bool,
    window: &mut sdl3::video::Window,
    mouse: &sdl3::mouse::MouseUtil,
    inhibit_shortcuts: bool,
    presenter: &Presenter,
    gamepad: &GamepadService,
    overlay: &mut Option<Box<dyn Overlay>>,
    events: &sdl3::EventSubsystem,
    present_priority: PresentPriority,
    native_refresh_hz: u32,
    opts: &SessionOpts,
) -> bool {
    match action {
        OverlayAction::SetStatsOverlay(on) => {
            let tier = if on {
                StatsVerbosity::Compact
            } else {
                StatsVerbosity::Off
            };
            set_stats_tier(tier, stats_verbosity, stream, presenter);
            tracing::info!(tier = ?stats_verbosity, "menu: stats verbosity");
        }
        OverlayAction::ToggleFullscreen => {
            *fullscreen = !*fullscreen;
            tracing::info!(fullscreen = *fullscreen, "menu: fullscreen toggle");
            if let Err(e) = window.set_fullscreen(*fullscreen) {
                tracing::warn!(error = %e, fullscreen = *fullscreen, "menu: failed to toggle fullscreen");
            }
        }
        OverlayAction::SetTransport { relay: want_relay } => {
            let Some(st) = stream.as_ref() else { return true };
            // Already on the asked-for route — the panel just closes, no re-dial.
            if st.params.relay.on_relay.load(Ordering::Relaxed) == want_relay {
                return true;
            }
            // The switch target: relay = the known endpoint; direct = the session's
            // ORIGINAL host address (`record_addr` — the --wg-server value, never the
            // loopback dial).
            let target: Option<std::net::SocketAddr> = if want_relay {
                st.params.relay.current()
            } else {
                st.params
                    .record_addr
                    .as_ref()
                    .and_then(|(a, p)| format!("{a}:{p}").parse().ok())
            };
            let Some(target) = target else {
                tracing::warn!(relay = want_relay, "menu: transport switch has no target — ignored");
                return true;
            };
            let Some(retarget) = st.params.relay.retarget.clone() else {
                tracing::warn!("menu: transport switch without a WG relay — ignored");
                return true;
            };
            // A manual switch LATCHES the probe off for the session: the user owns the
            // route now (anti-flap); `active` stays set even on the way back to direct.
            st.params.relay.active.store(true, Ordering::Relaxed);
            st.params.relay.on_relay.store(want_relay, Ordering::Relaxed);
            retarget(target);
            let mut params = st.params.clone();
            params.bitrate_kbps = params
                .relay
                .apply_route_bitrate(params.relay.direct_bitrate_kbps);
            let msg = if want_relay {
                "正在切换至中继线路…"
            } else {
                "正在切换至直连线路…"
            };
            *switch_notice = msg.to_string();
            tracing::info!(relay = want_relay, target = %target, "menu: {msg}");
            // Machine interface (k3): the manual switch, like the probe's line.
            println!("{{\"transport\":{}}}", if want_relay { "\"relay\"" } else { "\"direct\"" });
            redial(
                stream,
                params,
                msg,
                gamepad,
                window,
                mouse,
                inhibit_shortcuts,
                opts,
                overlay,
                events,
                present_priority,
                native_refresh_hz,
            );
        }
        OverlayAction::SetCodec(bit) => {
            let Some(st) = stream.as_ref() else { return true };
            // No live connector = nothing to re-dial FROM (a connect still in flight
            // keeps the preference it dialled with).
            let Some(c) = &st.connector else { return true };
            // Already on the asked-for codec — the panel just closes, no re-dial.
            if bit != 0 && c.codec == bit {
                return true;
            }
            let mut params = st.params.clone();
            params.preferred_codec = bit;
            // Never exclude the codec being asked FOR — a prior decode-ladder fallback
            // in this run may have ruled it out.
            params.exclude_codecs &= !bit;
            let name = if bit == 0 { "自动" } else { codec_chip_name(bit) };
            let msg = format!("正在切换编码至 {name}…");
            *switch_notice = msg.clone();
            tracing::info!(codec = bit, "menu: {msg} — re-dialing");
            redial(
                stream,
                params,
                &msg,
                gamepad,
                window,
                mouse,
                inhibit_shortcuts,
                opts,
                overlay,
                events,
                present_priority,
                native_refresh_hz,
            );
        }
        OverlayAction::UploadFiles => {
            let Some(st) = stream.as_ref() else { return true };
            let Some(c) = &st.connector else { return true };
            let conn = c.connection();
            let files = crate::file_picker::pick_files();
            crate::transfer::spawn_upload(conn, files, events.event_sender());
        }
        OverlayAction::FetchFiles => {
            let Some(st) = stream.as_ref() else { return true };
            let Some(c) = &st.connector else { return true };
            let conn = c.connection();
            crate::transfer::spawn_fetch(conn, events.event_sender());
        }
        _ => return false,
    }
    true
}

/// The pure Contain-fit mapping (window pixels in, content pixels out) — split out so the
/// letterbox math is testable without a live SDL window. Mirrors
/// [`vk::letterbox`]; a finger in the letterbox bars clamps to the nearest content edge.
fn finger_to_content(
    surface: (u32, u32),
    video: (u32, u32),
    x: f32,
    y: f32,
) -> (i32, i32, u32, u32) {
    let (pw, ph) = (f64::from(surface.0), f64::from(surface.1));
    let (vw, vh) = video;
    let scale = (pw / f64::from(vw.max(1))).min(ph / f64::from(vh.max(1)));
    let dw = (f64::from(vw) * scale).max(1.0);
    let dh = (f64::from(vh) * scale).max(1.0);
    let ox = (pw - dw) / 2.0;
    let oy = (ph - dh) / 2.0;
    let cx = ((f64::from(x) * pw - ox) / dw).clamp(0.0, 1.0) * dw;
    let cy = ((f64::from(y) * ph - oy) / dh).clamp(0.0, 1.0) * dh;
    (cx.round() as i32, cy.round() as i32, dw as u32, dh as u32)
}

/// One relative-motion step of the stream control menu's virtual cursor, clamped into the
/// window — split out pure (mirroring [`finger_to_content`]) so the integrate + clamp is
/// testable without a live SDL window. Captured-relative mouse events carry only deltas,
/// so the cursor is a running sum; the clamp keeps a fast flick from parking it outside
/// the rects the overlay hit-tests against.
fn menu_cursor_integrate(cursor: (f32, f32), dx: f32, dy: f32, size: (u32, u32)) -> (f32, f32) {
    (
        (cursor.0 + dx).clamp(0.0, size.0 as f32),
        (cursor.1 + dy).clamp(0.0, size.1 as f32),
    )
}

/// The exact inverse of [`finger_to_content`]'s mapping: a CONTENT pixel (host
/// framebuffer — what `CursorState::x/y` carry) → swapchain/window pixels, through the
/// same centered aspect-fit. The menu's virtual cursor syncs to the host-reported cursor
/// position through this — the user aims by the cursor they SEE, and that's the one.
fn content_to_window_px(video: (u32, u32), surface: (u32, u32), cx: f32, cy: f32) -> (f32, f32) {
    let (pw, ph) = (surface.0 as f32, surface.1 as f32);
    let fit = (pw / video.0.max(1) as f32).min(ph / video.1.max(1) as f32);
    let (dw, dh) = (video.0 as f32 * fit, video.1 as f32 * fit);
    let (ox, oy) = ((pw - dw) / 2.0, (ph - dh) / 2.0);
    (ox + cx * fit, oy + cy * fit)
}

/// The inverse direction of [`finger_to_content`] for the M3 reappear warp: a HOST-frame pixel
/// (`video` space — what `CursorState` carries) → LOGICAL window coordinates (what
/// `warp_mouse_in_window` takes). Maps through the aspect-fit letterbox (physical), then
/// physical → logical via the window's pixel density; out-of-range host coords clamp into the
/// content rect so the warp always lands on the video.
fn content_to_window(
    logical: (u32, u32),
    surface: (u32, u32),
    video: (u32, u32),
    x: i32,
    y: i32,
) -> (f32, f32) {
    let (pw, ph) = (f64::from(surface.0), f64::from(surface.1));
    let (vw, vh) = (f64::from(video.0.max(1)), f64::from(video.1.max(1)));
    let scale = (pw / vw).min(ph / vh);
    let (dw, dh) = ((vw * scale).max(1.0), (vh * scale).max(1.0));
    let ox = (pw - dw) / 2.0;
    let oy = (ph - dh) / 2.0;
    let px = ox + (f64::from(x).clamp(0.0, vw - 1.0)) * scale;
    let py = oy + (f64::from(y).clamp(0.0, vh - 1.0)) * scale;
    // Physical → logical (HiDPI): the ratio of the window's logical size to its pixel size.
    let lx = px * f64::from(logical.0) / pw.max(1.0);
    let ly = py * f64::from(logical.1) / ph.max(1.0);
    (lx as f32, ly as f32)
}

/// The overlay chrome's UI scale (`FrameCtx::scale`): SDL's window display scale — DPI × the
/// display's content scale, `1.0` at 96 dpi / 100 % — times the `YUNHUAN_OSD_SCALE` preference.
///
/// Sanitizing is not paranoia: `SDL_GetWindowDisplayScale` returns `0.0` when it cannot resolve the
/// window's display (a headless/offscreen driver, or racing a monitor hotplug), and a 0 multiplier
/// would collapse the OSD to an invisible zero-size panel — worse than the un-scaled chrome it
/// replaces. The 4× ceiling keeps a bogus scale from covering the stream.
fn overlay_scale(display_scale: f32, pref: f32) -> f32 {
    let base = if display_scale.is_finite() && display_scale > 0.0 {
        display_scale
    } else {
        1.0
    };
    let pref = if pref.is_finite() && pref > 0.0 {
        pref
    } else {
        1.0
    };
    (base * pref).clamp(0.5, 4.0)
}

/// The presenter's share of the unified stats window — folded into each printed line.
#[derive(Default)]
struct PresentedWindow {
    e2e_p50_ms: f32,
    e2e_p95_ms: f32,
    display_ms: f32,
    /// The display stage split (design/desktop-presentation-rebuild.md WP4):
    /// `pace` = decoded → present-submit (our own pipeline), `latch` = submit → on-glass
    /// (the presentation engine's queue + the vblank wait). Both `0` without
    /// `VK_KHR_present_wait`, where the two are not separable — the HUD then shows the
    /// unsplit figure rather than inventing a zero latch.
    ///
    /// This split is what makes a high `display` self-diagnosing: latch dominating means
    /// the vsync/queue floor (or a standing queue), pace dominating means us.
    /// `pace` is also the honest cross-platform twin of the Apple client's shaved
    /// number — Apple subtracts its measured OS present floor, and the latch IS our
    /// floor, so `pace` is what remains on both sides of that comparison.
    pace_ms: f32,
    latch_ms: f32,
    /// The live swapchain present mode (`mailbox`/`fifo`/…). Shown because a mode is
    /// chosen from what the surface offers, so "why is my latch a refresh long" is
    /// usually answered by a MAILBOX request having landed on FIFO.
    mode: &'static str,
    /// Whether variable refresh is measurably live (never claimed without evidence).
    vrr: Cadence,
    /// Presenter-engine counters for the window: the smoothing FIFO's overflow drops and
    /// post-preroll underflows, and the FIFO glass gate's holds/stale force-opens.
    smoothing: bool,
    q_drop: u32,
    q_dry: u32,
    gated: u32,
    forced: u32,
}

/// How long an access toast holds the pill slot (an "Access ends in…" warning must be
/// seen, not studied — the chip keeps the standing truth).
const ACCESS_NOTICE_S: u64 = 6;

/// The unified stats window (design/stats-unification.md) as OSD text at the given tier
/// (the Android client's vocabulary, each a strict superset of the previous):
/// Compact = one glanceable line, Normal = mode + end-to-end percentiles + loss,
/// Detailed = decoder path, HDR tag and the per-stage equation on top. Off reads empty.
/// The Compact tier's OSD text: one metric per line, Chinese labels, drawn as a vertical
/// stack in the window's top-right corner ([`draw_osd_panel`]'s right-hand column). Kept
/// separate from [`stats_text`] — that one is the stdout `stats:` machine interface, whose
/// format parsers depend on.
fn compact_osd_text(s: &Stats, p: &PresentedWindow, profile: Option<&str>, via_relay: bool) -> String {
    let mut lines = vec![format!("帧率 {:.0}", s.fps)];
    // The latency line waits for the first presenter window (0 = no capture→displayed
    // samples yet), same rule as the legacy compact tier.
    if p.e2e_p50_ms > 0.0 {
        lines.push(format!("延迟 {:.1} ms", p.e2e_p50_ms));
    }
    lines.push(format!("码率 {:.0} Mbps", s.mbps));
    // The transport route (relay fallback): 直连 normally, 中继 after the loss
    // probe switched the session's transport.
    lines.push(format!("线路 {}", if via_relay { "中继" } else { "直连" }));
    if s.lost > 0 {
        lines.push(format!("丢包 {:.1}%", s.lost_pct));
    }
    if let Some(name) = profile {
        lines.push(format!("方案 {name}"));
    }
    lines.join("\n")
}

/// Multi-line for the console-UI panel; the stdout `stats:` line joins Detailed with `|`.
///
/// The HDR tag is honest about the display path: `HDR` only when the swapchain actually
/// runs HDR10 (`hdr_display`); a PQ stream tone-mapped onto an SDR surface (no HDR10
/// format offered, HDR off in the compositor) shows `HDR→SDR`; and a lane that shows PQ
/// with no tone-map pass at all (`hdr_untonemapped`) shows `HDR→SDR (raw)`, so a
/// washed-out picture is named for what it is rather than passed off as a tone-map.
/// ⚠ Since M8 no lane sets that flag — the software lane, which used to, now goes through
/// the same planar CSC pass as the hardware ones. The arm is kept for the next one that
/// does not; see `StreamState::hdr_untonemapped`.
///
/// `profile` (the session's settings profile, `None` for the global defaults) closes the
/// first line at every tier — the cheapest possible answer to "which profile am I on?"
/// (design/client-settings-profiles.md §5.2).
#[allow(clippy::too_many_arguments)]
fn stats_text(
    verbosity: StatsVerbosity,
    mode_line: &str,
    s: &Stats,
    p: &PresentedWindow,
    hdr_stream: bool,
    hdr_display: bool,
    hdr_untonemapped: bool,
    profile: Option<&str>,
) -> String {
    let profile_tag = profile.map(|n| format!(" · {n}")).unwrap_or_default();
    match verbosity {
        StatsVerbosity::Off => return String::new(),
        StatsVerbosity::Compact => {
            // fps · e2e ms · Mb/s — the latency term waits for the first presenter
            // window (0 = no capture→displayed samples yet).
            let mut text = format!("{:.0} fps", s.fps);
            if p.e2e_p50_ms > 0.0 {
                text.push_str(&format!(" · {:.1} ms", p.e2e_p50_ms));
            }
            text.push_str(&format!(" · {:.0} Mb/s", s.mbps));
            if s.lost > 0 {
                text.push_str(&format!(" · lost {}", s.lost));
            }
            text.push_str(&profile_tag);
            return text;
        }
        StatsVerbosity::Normal | StatsVerbosity::Detailed => {}
    }
    let detailed = verbosity == StatsVerbosity::Detailed;
    let mut text = if detailed {
        // The encoder target next to the measured rate is the figure whose absence let the
        // settings-drop bug ship four releases: "19 Mb/s" alone can't distinguish "the
        // encoder is capped at 20" from "my 200 Mb/s grant met a cheap scene". `(auto)`
        // marks an Automatic session — the ABR moves the target by design, so a shifting
        // number reads as policy, not a broken setting. Omitted against an old host that
        // never reported a rate.
        let target = match (s.target_kbps, s.auto_rate) {
            (0, _) => String::new(),
            (t, true) => format!(" · target {:.0} Mb/s (auto)", f64::from(t) / 1000.0),
            (t, false) => format!(" · target {:.0} Mb/s", f64::from(t) / 1000.0),
        };
        // The chroma tag mirrors the HDR tag's honesty: `4:4:4→4:2:0` = the session asked
        // for full chroma and the host resolved 4:2:0 (its policy/capturer/encoder gates
        // said no) — otherwise the Settings switch's effect is unobservable.
        let chroma = match (s.asked_444, s.chroma_444) {
            (_, true) => " · 4:4:4",
            (true, false) => " · 4:4:4→4:2:0",
            _ => "",
        };
        format!(
            "{mode_line} · {:.0} fps · {:.1} Mb/s{target} · {}{}{chroma}",
            s.fps,
            s.mbps,
            if s.decoder.is_empty() { "-" } else { s.decoder },
            match (hdr_stream, hdr_display) {
                (true, true) => " · HDR",
                (true, false) if hdr_untonemapped => " · HDR→SDR (raw)",
                (true, false) => " · HDR→SDR",
                _ => "",
            },
        )
    } else {
        format!("{mode_line} · {:.0} fps · {:.1} Mb/s", s.fps, s.mbps)
    };
    text.push_str(&profile_tag);
    text.push_str(&format!(
        "\ne2e {:.1}/{:.1} ms (p50/p95)",
        p.e2e_p50_ms, p.e2e_p95_ms
    ));
    // The link RTT (skew-handshake measured, loss-hold-free): the machine interface
    // (k3 parses this line) reads network health from `rtt`, not from an e2e figure a
    // loss storm inflates with held frames.
    if s.rtt_ms > 0.0 {
        text.push_str(&format!(" · rtt {:.1} ms", s.rtt_ms));
    }
    if detailed {
        if s.split {
            text.push_str(&format!(" · host {:.1} · net {:.1}", s.host_ms, s.net_ms));
        } else {
            text.push_str(&format!(" · host+net {:.1}", s.host_net_ms));
        }
        // `decode` joins the partition line ONLY where it is one. The stages tile `e2e`
        // per frame — pts →(host+net)→ received →(decode)→ decoded →(display)→ displayed —
        // and that holds while `decoded` is a completion stamp. On the async native-Vulkan
        // rung it is a SUBMISSION stamp, so the GPU decode sits inside `display` and this
        // figure re-counts it; printing the two side by side invited exactly the reading a
        // 2026-08-13 field report made ("decode 6.6 next to display 1.4 and e2e 8.1 — the
        // parts don't add up"). They add up without it. See `Stats::decode_overlaps_display`.
        if s.decode_overlaps_display {
            text.push_str(&format!(" · display {:.1} ms", p.display_ms));
        } else {
            text.push_str(&format!(
                " · decode {:.1} · display {:.1} ms",
                s.decode_ms, p.display_ms
            ));
        }
        // The display split (WP4). Only with true on-glass stamps — without them the
        // two halves are not separable and the unsplit figure stands alone rather than
        // implying a zero latch.
        if p.latch_ms > 0.0 || p.pace_ms > 0.0 {
            text.push_str(&format!(
                " (pace {:.1} + latch {:.1})",
                p.pace_ms, p.latch_ms
            ));
        }
        // …and gets its own line there, qualified. Two things a reader has to know before
        // the number means anything: it is ONE frame per window on this rung (a per-frame
        // fence wait would serialise the decode pipeline — see the sampling comment in
        // `pf_client_core::session`), so it is a single sample rather than the p50 every
        // other figure here is; and it is already inside `display`, so adding it double-
        // counts. Suppressed at 0, which is the "every fence wait timed out" case rather
        // than a real zero.
        if s.decode_overlaps_display && s.decode_ms > 0.0 {
            text.push_str(&format!(
                "\ndecode {:.1} ms (1 sample, inside display — not additive)",
                s.decode_ms
            ));
        }
        // Extended 0xCF host-stage split (T0.1): its own line so the per-stage attribution
        // (queue → encode → seal/xfer → pace) reads as the host pipeline in order.
        if s.staged {
            text.push_str(&format!(
                "\nhost: queue {:.1} · encode {:.1} · xfer {:.1} · pace {:.1} ms",
                s.host_queue_ms, s.host_encode_ms, s.host_xfer_ms, s.host_pace_ms
            ));
        }
        // The presenter line: the swapchain mode that is actually live, the chosen
        // intent, and the engine's own counters. Present-mode alone answers most
        // "why is my latch a whole refresh" questions; the counters only render when
        // they are non-zero, so a healthy latency session shows just the mode.
        if !p.mode.is_empty() {
            text.push_str(&format!("\npresent: {}", p.mode));
            // Only once measured — an unproven "vrr no" would be a claim, not a reading.
            if p.vrr != Cadence::Unknown {
                text.push_str(&format!(" · vrr {}", p.vrr.label()));
            }
            if p.smoothing {
                text.push_str(" · smoothing");
            }
            if p.q_drop > 0 {
                text.push_str(&format!(" · qdrop {}", p.q_drop));
            }
            if p.q_dry > 0 {
                text.push_str(&format!(" · qdry {}", p.q_dry));
            }
            if p.gated > 0 {
                text.push_str(&format!(" · gated {}", p.gated));
            }
            if p.forced > 0 {
                text.push_str(&format!(" · forced {}", p.forced));
            }
        }
    }
    if s.lost > 0 {
        text.push_str(&format!("\nlost {} ({:.1}%)", s.lost, s.lost_pct));
    }
    // The mic uplink line renders only while voice is actually going out (a healthy 10 ms-frame
    // uplink reads ~100 f/s) and only in Detailed — drops here are the client shedding backlog.
    // A muted mic reads 0 and drops the line; the mute has its own always-on badge instead, so
    // this stays a throughput readout rather than doubling as a mute indicator.
    if detailed && (s.mic_sent > 0 || s.mic_dropped > 0) {
        text.push_str(&format!("\nmic {} f/s", s.mic_sent));
        if s.mic_dropped > 0 {
            text.push_str(&format!(" · dropped {}", s.mic_dropped));
        }
    }
    // The audio plane's own latency, Detailed-only. `buffer` is how much decoded audio is queued
    // ahead of the speaker; `a/v` is where that PUTS it relative to the picture (+ = audio behind).
    //
    // Both, not just the depth: a deep ring on a jittery link is correct behaviour, and only the
    // offset distinguishes that from a ring that is simply holding audio late. Before this the
    // plane published neither — they lived in a `tracing::debug!` line that, on the Steam Deck,
    // goes to a pipe under Steam's reaper that nobody can read, so the device that reported the
    // latency was the one device where the numbers could not be seen.
    if detailed && s.audio_buffer_ms > 0 {
        text.push_str(&format!("\naudio buffer {} ms", s.audio_buffer_ms));
        if s.audio_av_offset_ms != 0 {
            text.push_str(&format!(" · a/v {:+} ms", s.audio_av_offset_ms));
        }
    }
    // The RESOLVED audio format — `audio lossless 96 kHz / 24-bit`, the same wording the Apple and
    // Android HUDs use. NOT gated to Detailed, unlike the latency line above it, and deliberately:
    // it is the one thing a user who turned lossless on needs to see. The Settings screen shows
    // what this device REQUESTED, and the host's five-condition gate can decline every one of them
    // (its own switch is off by default) — leaving a session that costs 2.3–4.6 Mbps off the top
    // of the link and delivers nothing, indistinguishable from success without this line
    // (design/hi-res-audio.md §4.3, §10).
    //
    // Silent on Opus rather than printing `audio opus 48 kHz`: that is what every session has
    // always been, so a line stating it would be noise on the HUD of every user who never touched
    // the setting. A zero rate/depth is an old host that reported neither — no reading, so nothing
    // to print, rather than a fabricated 48 kHz.
    if s.audio_lossless && s.audio_rate_hz > 0 && s.audio_bits > 0 {
        let rate = if s.audio_rate_hz % 1000 == 0 {
            format!("{} kHz", s.audio_rate_hz / 1000)
        } else {
            format!("{} Hz", s.audio_rate_hz)
        };
        text.push_str(&format!("\naudio lossless {rate} / {}-bit", s.audio_bits));
    }
    // Decode integrity (M4) — the native lane's answer to "was that stream actually
    // clean?". Appended LAST and only when it has something to say, which keeps it
    // additive for the stdout `stats:` line's parsers (a machine interface: every
    // existing segment stays where it was) and keeps a healthy session's OSD exactly
    // as quiet as it is today.
    //
    // "Something to say" deliberately includes a device with no `RESULT_STATUS`
    // support (RADV), even with zero damage: there the counters cover the parser's
    // half only, and a silent integrity line would read as a clean bill of health on
    // the one configuration that cannot give one. Saying "no driver status" once a
    // second is the whole lesson of `nb_queries = 0` — an unmeasured session must
    // never look like a measured one. A lane that cannot report integrity at all (the
    // CPU rung, PyroWave) prints nothing rather than zeros, for the same reason.
    if detailed && s.decode_integrity {
        let mut parts: Vec<String> = Vec::new();
        if s.decode_damaged > 0 {
            parts.push(format!("damaged {}", s.decode_damaged));
        }
        if s.decode_refused > 0 {
            // The decoder could not run at all — a different diagnosis from
            // `damaged`, and the one that means the screen is frozen rather than
            // occasionally glitching. Without it a rung refusing every AU printed
            // no integrity line whatsoever.
            parts.push(format!("refused {}", s.decode_refused));
        }
        if s.decode_failed > 0 {
            parts.push(format!("driver-failed {}", s.decode_failed));
        }
        if s.concealed_run > 0 {
            // The figure that says "and it has not recovered" — a run still climbing
            // at the end of the window is a different problem from the same count of
            // isolated damaged AUs.
            parts.push(format!("run {}", s.concealed_run));
        }
        if s.worst_concealed_run > s.concealed_run {
            // Only when it says something the instantaneous run does not: this is
            // sampled once a second and the worst moment lasts a handful of frames,
            // so a window that reads `damaged 40` with no run at all is either forty
            // isolated glitches or one 40-AU freeze that recovered — and until this
            // figure was surfaced, nothing on the OSD could tell those apart.
            // Session-cumulative, unlike everything before it on this line, which is
            // why it is labelled rather than folded into `run`.
            parts.push(format!("worst run {}", s.worst_concealed_run));
        }
        if !s.decode_status_queries {
            parts.push("no driver status".into());
        }
        if !parts.is_empty() {
            text.push_str(&format!("\nintegrity: {}", parts.join(" · ")));
        }
    }
    // M8's software-HEVC-drop telemetry ("telemetry on frequency", §7 risk register):
    // how many times in THIS process a session's codec ran out of decode rungs and had
    // to reconnect as another codec. Process-cumulative, appended LAST and only when
    // nonzero — additive for the stdout `stats:` line's parsers, and invisible on the
    // overwhelming majority of runs where it never happens.
    //
    // On the line rather than only in the log because the question it answers is a rate
    // across a session history ("did dropping software HEVC cost anyone a stream?"), and
    // a warn nobody greps for cannot answer it.
    let fallbacks = pf_client_core::session::codec_fallbacks();
    if detailed && fallbacks > 0 {
        text.push_str(&format!("\ncodec_fallbacks {fallbacks}"));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fullscreen_requires_ctrl_alt_enter() {
        let enter = sdl3::keyboard::Scancode::Return;
        assert!(!fullscreen_chord(enter, Mod::empty()));
        assert!(!fullscreen_chord(enter, Mod::LALTMOD));
        assert!(!fullscreen_chord(enter, Mod::LCTRLMOD));
        assert!(fullscreen_chord(enter, Mod::LCTRLMOD | Mod::LALTMOD));
        assert!(fullscreen_chord(enter, Mod::RCTRLMOD | Mod::RALTMOD));
        assert!(!fullscreen_chord(
            sdl3::keyboard::Scancode::F11,
            Mod::LCTRLMOD | Mod::LALTMOD,
        ));
    }

    /// The field report this exists for: CachyOS/KDE Plasma 6.7.4 Wayland, a 2560×1600@165
    /// laptop panel at 150 % scaling. KDE advertises the output as 1707×1067 points, SDL
    /// hands that back as the desktop mode with `pixel_density` = 2560/1707, and "Native
    /// resolution" streamed 1706×1066 — the points, even-floored by `render_scale::apply`.
    #[test]
    fn native_is_the_panels_pixels_under_fractional_wayland_scaling() {
        // SDL derives the density as the exact pixels-per-point ratio of the output.
        let density = 2560.0 / 1707.0;
        let m = native_mode(1707, 1067, density, 165.0);
        assert_eq!((m.width, m.height, m.refresh_hz), (2560, 1600, 165));
        // …and it survives the even-floor the host's `validate_dimensions` forces, which is
        // where 1707×1067 lost its odd pixel and became the reported 1706×1066.
        assert_eq!(
            yunhuan_core::render_scale::apply(m.width, m.height, 1.0, 8192),
            (2560, 1600)
        );
        assert_eq!(
            yunhuan_core::render_scale::apply(1707, 1067, 1.0, 8192),
            (1706, 1066),
            "the pre-fix mode, kept here so the regression is legible"
        );
    }

    #[test]
    fn native_is_unchanged_where_the_density_is_one() {
        // X11, Windows, and Wayland at 100 % all report 1.0 — the fix must be inert there.
        let m = native_mode(2560, 1600, 1.0, 165.0);
        assert_eq!((m.width, m.height, m.refresh_hz), (2560, 1600, 165));
        // Integer scaling (a 200 % 4K panel reported as 1920×1080 points) doubles cleanly.
        let m = native_mode(1920, 1080, 2.0, 60.0);
        assert_eq!((m.width, m.height), (3840, 2160));
    }

    #[test]
    fn a_nonsense_density_falls_back_to_one_rather_than_zeroing_the_mode() {
        // SDL normalizes an unset density to 1.0, but this must not be the one place a
        // driver quirk can hand the host a 0×0 mode request.
        for bogus in [0.0, -1.0, f32::NAN, f32::INFINITY] {
            let m = native_mode(2560, 1600, bogus, 60.0);
            assert_eq!((m.width, m.height), (2560, 1600), "density {bogus}");
        }
        // A negative mode size is clamped, not wrapped into a huge u32.
        let m = native_mode(-1, -1, 1.5, 60.0);
        assert_eq!((m.width, m.height), (0, 0));
    }

    /// The menu's virtual cursor: deltas integrate one-to-one, and the window edges clamp
    /// — a fast flick can't park it outside the rects the overlay hit-tests against.
    #[test]
    fn menu_cursor_integrates_and_clamps() {
        let size = (1280, 800);
        assert_eq!(
            menu_cursor_integrate((640.0, 400.0), 10.0, -20.0, size),
            (650.0, 380.0)
        );
        // …and at the corners it stops dead instead of escaping the window.
        assert_eq!(
            menu_cursor_integrate((10.0, 10.0), -500.0, -500.0, size),
            (0.0, 0.0)
        );
        assert_eq!(
            menu_cursor_integrate((1270.0, 790.0), 500.0, 500.0, size),
            (1280.0, 800.0)
        );
        // A zero-sized window (minimized) clamps everything to its origin.
        assert_eq!(menu_cursor_integrate((50.0, 50.0), 5.0, 5.0, (0, 0)), (0.0, 0.0));
    }

    /// `content_to_window_px` inverts `finger_to_content` through the same centered
    /// aspect-fit — the virtual cursor's host-position sync lands on the pixel the user
    /// is looking at, letterbox and pillarbox included. (`finger_to_content` reports in
    /// the FITTED rect's space — the `Abs` space, `dw`×`dh` — so the comparison divides
    /// the fit back out.)
    #[test]
    fn content_to_window_roundtrips_through_the_letterbox() {
        for (surface, video) in [
            ((1920, 1080), (1920, 1080)), // exact fit
            ((1920, 1080), (2560, 1440)), // downscale, no bars
            ((1280, 720), (1920, 1080)),  // upscale
            ((1920, 1080), (2560, 1080)), // pillarboxed (wide content)
            ((1280, 800), (1920, 1080)),  // letterboxed (16:9 in 16:10)
        ] {
            let (pw, ph) = surface;
            let fit = (pw as f32 / video.0 as f32).min(ph as f32 / video.1 as f32);
            for (cx, cy) in [
                (0.0, 0.0),
                (100.0, 50.0),
                (video.0 as f32 / 2.0, video.1 as f32 / 2.0),
                (video.0 as f32 - 1.0, video.1 as f32 - 1.0),
            ] {
                let (wx, wy) = content_to_window_px(video, surface, cx, cy);
                let (rx, ry, _, _) =
                    finger_to_content(surface, video, wx / pw as f32, wy / ph as f32);
                assert!(
                    (rx as f32 - cx * fit).abs() <= 1.0 && (ry as f32 - cy * fit).abs() <= 1.0,
                    "{surface:?}/{video:?} at ({cx}, {cy}) round-tripped to ({rx}, {ry}) in fitted space"
                );
            }
        }
    }

    /// The cadence cushion is bounded by the SOURCE's frame interval, and the negotiated
    /// stream mode is where that number comes from. Substituting the panel's period —
    /// the tempting simplification, since the presenter has one at hand — would let a
    /// 120 fps stream on a 60 Hz panel hold a frame for twice the source's own cadence.
    #[test]
    fn the_cadence_interval_comes_from_the_stream_mode_not_the_panel() {
        assert_eq!(frame_interval_ns(120, 60), 8_333_333);
        assert_eq!(frame_interval_ns(60, 165), 16_666_666);
        // A `0 = native` request is resolved by the host to the display this client
        // reported, so that display's rate is what it will produce.
        assert_eq!(frame_interval_ns(0, 165), 6_060_606);
        // Neither known: 60 Hz, never an unbounded ceiling.
        assert_eq!(frame_interval_ns(0, 0), 16_666_666);
    }

    #[test]
    fn overlay_scale_follows_dpi_and_survives_a_bogus_display() {
        // 100 % / 96 dpi is the identity — the chrome keeps the size it always had.
        assert_eq!(overlay_scale(1.0, 1.0), 1.0);
        // The common HiDPI settings pass straight through.
        assert_eq!(overlay_scale(1.5, 1.0), 1.5);
        assert_eq!(overlay_scale(2.0, 1.0), 2.0);
        // YUNHUAN_OSD_SCALE multiplies the display's own scale, it doesn't replace it.
        assert_eq!(overlay_scale(2.0, 1.25), 2.5);
        // SDL reports 0.0 when it can't resolve the window's display (offscreen driver, or
        // racing a hotplug) — that must NOT collapse the panel to nothing.
        assert_eq!(overlay_scale(0.0, 1.0), 1.0);
        assert_eq!(overlay_scale(f32::NAN, 1.0), 1.0);
        assert_eq!(overlay_scale(-2.0, 1.0), 1.0);
        // A garbage preference degrades to "just the DPI", never to zero.
        assert_eq!(overlay_scale(1.5, 0.0), 1.5);
        assert_eq!(overlay_scale(1.5, f32::NAN), 1.5);
        // Clamped both ways so nothing can hide the OSD or bury the stream under it.
        assert_eq!(overlay_scale(1.0, 100.0), 4.0);
        assert_eq!(overlay_scale(1.0, 0.01), 0.5);
    }

    #[test]
    fn content_to_window_inverts_the_letterbox() {
        // 1920×1080 video letterboxed in a 1600×1200 (4:3) window at 2× HiDPI: pillarless
        // top/bottom bars — scale = 1600/1920, dh = 900, oy = 150 (physical).
        let logical = (800u32, 600u32);
        let surface = (1600u32, 1200u32);
        let video = (1920u32, 1080u32);
        // The host-frame center must land at the logical window center.
        let (wx, wy) = content_to_window(logical, surface, video, 960, 540);
        assert!((wx - 400.0).abs() < 1.0, "wx = {wx}");
        assert!((wy - 300.0).abs() < 1.0, "wy = {wy}");
        // Roundtrip through the forward mapping: normalized window pos → the same host
        // content-rect pixel (finger_to_content returns content-RECT coords, i.e. the
        // host pixel scaled by the letterbox factor).
        let (nx, ny) = (wx / logical.0 as f32, wy / logical.1 as f32);
        let (cx, cy, dw, dh) = finger_to_content(surface, video, nx, ny);
        assert_eq!((dw, dh), (1600, 900));
        assert!((cx - 800).abs() <= 1, "cx = {cx}"); // 960 * (1600/1920)
        assert!((cy - 450).abs() <= 1, "cy = {cy}"); // 540 * ( 900/1080)
                                                     // Out-of-range host coords clamp into the video, never the bars.
        let (_, wy_clamped) = content_to_window(logical, surface, video, 0, 10_000);
        assert!(wy_clamped <= 300.0 + 225.0 + 1.0, "wy = {wy_clamped}"); // ≤ bottom of content
    }

    #[test]
    fn resize_decision_follows_the_d2_discipline() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;

        // No resize pending → nothing to do.
        let mut pending = None;
        assert_eq!(
            resize_decision(t0, &mut pending, None, None, (1280, 720), (1000, 600)),
            ResizeAction::Wait
        );

        // Still debouncing (a drag in progress) → wait, pending kept.
        let mut pending = Some(t0);
        assert_eq!(
            resize_decision(
                t0 + ms(399),
                &mut pending,
                None,
                None,
                (1280, 720),
                (1000, 600)
            ),
            ResizeAction::Wait
        );
        assert!(pending.is_some(), "pending survives the wait");

        // Debounce settled → request the even-floored, clamped pixel size.
        assert_eq!(
            resize_decision(
                t0 + ms(400),
                &mut pending,
                None,
                None,
                (1280, 720),
                (1001, 601)
            ),
            ResizeAction::Settled(Some((1000, 600))),
            "odd pixels floor to even"
        );
        assert!(pending.is_none(), "pending consumed");

        // Spacing: a request went out < 1 s ago → wait WITHOUT dropping the pending
        // stamp, so a later tick retries.
        let mut pending = Some(t0);
        assert_eq!(
            resize_decision(
                t0 + ms(900),
                &mut pending,
                Some(t0),
                Some((1000, 600)),
                (1280, 720),
                (800, 500)
            ),
            ResizeAction::Wait
        );
        assert!(pending.is_some());
        assert_eq!(
            resize_decision(
                t0 + ms(1000),
                &mut pending,
                Some(t0),
                Some((1000, 600)),
                (1280, 720),
                (800, 500)
            ),
            ResizeAction::Settled(Some((800, 500)))
        );

        // Equal to the streamed mode → settle (persist) but no request.
        let mut pending = Some(t0);
        assert_eq!(
            resize_decision(
                t0 + ms(400),
                &mut pending,
                None,
                None,
                (1280, 720),
                (1280, 720)
            ),
            ResizeAction::Settled(None)
        );

        // A size already requested once (rejected, or rolled back host-side) is never
        // re-asked — no request → rollback → request loop.
        let mut pending = Some(t0);
        assert_eq!(
            resize_decision(
                t0 + ms(400),
                &mut pending,
                None,
                Some((1000, 600)),
                (1280, 720),
                (1000, 600)
            ),
            ResizeAction::Settled(None)
        );

        // Tiny windows clamp to the host's floor.
        let mut pending = Some(t0);
        assert_eq!(
            resize_decision(
                t0 + ms(400),
                &mut pending,
                None,
                None,
                (1280, 720),
                (100, 80)
            ),
            ResizeAction::Settled(Some((320, 200)))
        );
    }

    #[test]
    fn resize_indicator_shows_until_the_target_frame_or_timeout() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;

        // Idle at rest.
        let mut ind = ResizeIndicator::default();
        assert!(!ind.active());

        // A requested switch shows the overlay immediately.
        ind.steering(1000, 600, t0);
        assert!(ind.active());

        // A frame at a DIFFERENT size (a stale old-mode frame still draining) doesn't lift it.
        ind.decoded(1280, 720);
        assert!(ind.active(), "an off-target frame keeps the scrim up");

        // The sharp new-resolution frame arrives → cleared.
        ind.decoded(1000, 600);
        assert!(!ind.active(), "the target frame lifts the scrim");
        ind.tick(t0 + ms(10_000)); // a late tick after clearing is inert
        assert!(!ind.active());

        // A switch whose target frame never arrives (rejected / host-capped) times out.
        let mut ind = ResizeIndicator::default();
        ind.steering(1000, 600, t0);
        ind.tick(t0 + ResizeIndicator::TIMEOUT - ms(1));
        assert!(ind.active(), "still within the timeout window");
        ind.tick(t0 + ResizeIndicator::TIMEOUT);
        assert!(!ind.active(), "timeout lifts a switch that never delivered");
    }

    #[test]
    fn resize_indicator_retargets_and_rearms_the_timeout_mid_drag() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;

        // A drag that walks through sizes (each a fresh request) re-arms the timeout, so a
        // slow gesture never trips it: at t0 steer A, then near-timeout steer B, then a B
        // frame lands well after A's timeout would have fired.
        let mut ind = ResizeIndicator::default();
        ind.steering(1000, 600, t0);
        let near = t0 + ResizeIndicator::TIMEOUT - ms(1);
        ind.steering(1200, 700, near); // new target → timeout re-armed from `near`
        ind.tick(t0 + ResizeIndicator::TIMEOUT + ms(1)); // past A's window, within B's
        assert!(
            ind.active(),
            "retarget re-armed the timeout — no mid-drag flicker"
        );

        // Re-steering the SAME size does NOT re-arm (so a repeated identical request can't
        // hold the scrim open forever).
        let mut ind = ResizeIndicator::default();
        ind.steering(1000, 600, t0);
        ind.steering(1000, 600, t0 + ms(500)); // same target, later — `since` unchanged
        ind.tick(t0 + ResizeIndicator::TIMEOUT);
        assert!(
            !ind.active(),
            "an unchanged target keeps the original timeout"
        );
    }

    fn sample() -> (Stats, PresentedWindow) {
        (
            Stats {
                fps: 119.6,
                mbps: 24.3,
                host_net_ms: 2.1,
                host_ms: 1.2,
                net_ms: 0.9,
                split: true,
                host_queue_ms: 0.3,
                host_encode_ms: 0.5,
                host_xfer_ms: 0.1,
                host_pace_ms: 0.3,
                staged: true,
                decode_ms: 1.8,
                rtt_ms: 0.0,
                // The fixture is the SYNCHRONOUS shape, so `decode` stays on the partition
                // line and the existing assertions keep their meaning; the async rung's
                // split-out rendering is exercised separately below.
                decode_overlaps_display: false,
                lost: 3,
                lost_pct: 0.4,
                mic_sent: 0,
                mic_dropped: 0,
                audio_buffer_ms: 0,
                audio_av_offset_ms: 0,
                // The Opus plane every ordinary session runs, so the tier texts below stay
                // exactly what they were before the lossless line existed.
                audio_lossless: false,
                audio_rate_hz: 0,
                audio_bits: 0,
                // The decode-path tag as the session actually spells it since M10 — the
                // ladder's rung names (`NativeRung::name`), not the deleted libavcodec
                // ones. A fixture carrying a tag no client emits would let this test go on
                // asserting the shape of a string that no longer exists.
                decoder: "native-vulkan",
                // Old-host baseline (no reported target, 4:2:0 never asked): the tier
                // texts stay exactly what they were before the target/chroma elements.
                target_kbps: 0,
                auto_rate: false,
                chroma_444: false,
                asked_444: false,
                // A lane with NO detectors (the CPU rung / PyroWave — and, before M10,
                // any libavcodec rung): it cannot answer integrity questions at all, so
                // every existing tier text below must be unchanged by M4's line.
                decode_integrity: false,
                decode_damaged: 0,
                decode_failed: 0,
                decode_refused: 0,
                concealed_run: 0,
                worst_concealed_run: 0,
                decode_status_queries: false,
            },
            PresentedWindow {
                e2e_p50_ms: 6.4,
                e2e_p95_ms: 9.1,
                display_ms: 1.1,
                ..Default::default()
            },
        )
    }

    /// The Compact OSD: a vertical stack of Chinese-labelled lines for the top-right
    /// column; the latency line gates on the first presented window. The 线路 line is
    /// 直连 by default and 中继 after the loss probe switched the transport; the loss
    /// line renders the window's share as a percentage.
    #[test]
    fn compact_osd_is_vertical_chinese() {
        let (s, p) = sample();
        assert_eq!(
            compact_osd_text(&s, &p, None, false),
            "帧率 120\n延迟 6.4 ms\n码率 24 Mbps\n线路 直连\n丢包 0.4%"
        );
        let no_window = PresentedWindow {
            e2e_p50_ms: 0.0,
            ..Default::default()
        };
        assert_eq!(
            compact_osd_text(&s, &no_window, Some("游戏"), true),
            "帧率 120\n码率 24 Mbps\n线路 中继\n丢包 0.4%\n方案 游戏"
        );
    }

    /// The rolling re-eval verdict: the aggregate loss share over the last K non-sparse
    /// windows decides — bursty loss that never strings consecutive bad windows together
    /// still trips; sparse windows neither count nor dilute; a clean link never trips.
    #[test]
    fn reeval_verdict_needs_a_sustained_run() {
        let bad = (970u64, 30u64); // 3 % loss, well-sampled
        let good = (1000u64, 0u64);
        let sparse = (10u64, 10u64); // below the 60-sample gate — neutral
        let k = REEVAL_K;
        // Three bad in a row: switch.
        assert!(reeval_verdict(&[bad, bad, bad], 30_000, 60, k));
        // Bursty: every OTHER window is a loss storm — consecutive-streak rules never
        // fire here, the aggregate (two storms in three windows ≈ 13 %) must.
        let storm = (800u64, 200u64); // 20 %
        assert!(reeval_verdict(&[storm, good, storm], 30_000, 60, k));
        // One blip against two good windows: ~1 %, no.
        assert!(!reeval_verdict(&[bad, good, good], 30_000, 60, k));
        // Clean link: never.
        assert!(!reeval_verdict(&[good, good, good, good], 30_000, 60, k));
        // Sparse windows neither count nor dilute.
        assert!(reeval_verdict(&[bad, sparse, bad, sparse, bad], 30_000, 60, k));
        assert!(!reeval_verdict(&[sparse, sparse, sparse], 30_000, 60, k));
        // Only the TAIL counts: an old bad run followed by a clean one stays put.
        assert!(!reeval_verdict(&[bad, bad, bad, good], 30_000, 60, k));
        // Under-sampled over-threshold windows alone cannot trip it.
        let thin_bad = (10u64, 5u64);
        assert!(!reeval_verdict(&[thin_bad, thin_bad, thin_bad], 30_000, 60, k));
    }

    #[test]
    fn first_frame_timeout_only_applies_to_unlatched_auto_direct() {
        assert!(first_frame_timeout(false, false, false, FIRST_FRAME_TIMEOUT, true));
        assert!(!first_frame_timeout(true, false, false, FIRST_FRAME_TIMEOUT, true));
        assert!(!first_frame_timeout(false, true, false, FIRST_FRAME_TIMEOUT, true));
        assert!(!first_frame_timeout(false, false, true, FIRST_FRAME_TIMEOUT, true));
        assert!(!first_frame_timeout(false, false, false, FIRST_FRAME_TIMEOUT, false));
        assert!(!first_frame_timeout(false, false, false, Duration::from_secs(3), true));
    }

    /// The relay probe verdict: the minimum-sample gate, the threshold edge, and the
    /// share math (lost is counted in the denominator, as the OSD's lost_pct does).
    #[test]
    fn relay_probe_verdict_math() {
        // Too few AUs on the wire (received+lost below the 60 minimum): no verdict.
        assert!(!relay_probe_verdict(2, 55, 30_000));
        // A catastrophe — 83 % loss, only 10 received — IS a full sample (the lost ones
        // were on the wire too) and must trip, not read as "no evidence".
        assert!(relay_probe_verdict(50, 10, 30_000));
        // Clean link.
        assert!(!relay_probe_verdict(0, 1_000, 30_000));
        // 3 % exactly trips (at/over); just under does not.
        assert!(relay_probe_verdict(30, 970, 30_000));
        assert!(!relay_probe_verdict(29, 971, 30_000));
        // A tunable threshold moves the edge.
        assert!(relay_probe_verdict(30, 970, 30_000));
        assert!(!relay_probe_verdict(30, 970, 31_000));
        // The still-desktop case the sample drop was for: a repeat-only stream at ~1 AU/s
        // gathers 60 AUs inside the age cap, and 5 % loss on them trips — where the old
        // fresh-frame sample (120, repeats excluded) never even started judging.
        assert!(relay_probe_verdict(3, 60, 30_000));
        // …and a clean still desktop with the same sparse sample stays direct.
        assert!(!relay_probe_verdict(1, 59, 30_000));
        assert!(!relay_probe_verdict(0, 60, 30_000));
    }

    /// The tier ladder: Off is empty, Compact is one line, Normal adds the mode + e2e
    /// lines but no stage terms or decoder tag, Detailed carries everything.
    #[test]
    fn stats_text_tiers() {        let (s, p) = sample();
        let text = |v| stats_text(v, "1920×1080@120", &s, &p, true, false, false, None);

        assert_eq!(text(StatsVerbosity::Off), "");

        let compact = text(StatsVerbosity::Compact);
        assert_eq!(compact, "120 fps · 6.4 ms · 24 Mb/s · lost 3");
        assert_eq!(compact.lines().count(), 1);

        let normal = text(StatsVerbosity::Normal);
        assert!(normal.starts_with("1920×1080@120 · 120 fps · 24.3 Mb/s\n"));
        assert!(normal.contains("e2e 6.4/9.1 ms (p50/p95)"));
        assert!(normal.contains("lost 3 (0.4%)"));
        assert!(
            !normal.contains("native-vulkan"),
            "decoder tag is Detailed-only"
        );
        assert!(!normal.contains("decode"), "stage terms are Detailed-only");

        let detailed = text(StatsVerbosity::Detailed);
        assert!(detailed.contains("vulkan · HDR→SDR"));
        assert!(
            !detailed.contains("(raw)"),
            "the hardware lane tone-maps — no raw tag"
        );
        assert!(detailed.contains("host 1.2 · net 0.9 · decode 1.8 · display 1.1 ms"));
        assert!(detailed.contains("host: queue 0.3 · encode 0.5 · xfer 0.1 · pace 0.3 ms"));
        assert!(detailed.contains("lost 3 (0.4%)"));
        assert!(
            !normal.contains("queue"),
            "host-stage split is Detailed-only"
        );
        assert!(
            !detailed.contains("pace 1.1"),
            "no glass stamps in this sample — the display stage stays unsplit"
        );
        // The link-RTT term renders when measured and stays out when it is not
        // (0 = no estimate — an old host or a pre-handshake window).
        assert!(!detailed.contains("rtt"));
        let mut s_rtt = s;
        s_rtt.rtt_ms = 45.2;
        assert!(
            stats_text(StatsVerbosity::Detailed, "1920×1080@120", &s_rtt, &p, true, false, false, None)
                .contains("rtt 45.2 ms")
        );
    }

    /// WP4: with true on-glass stamps the display stage reads as its two halves, the
    /// live present mode is named, and the engine counters render only when non-zero —
    /// so a healthy latency session shows the mode and nothing else. Without glass
    /// stamps (no `VK_KHR_present_wait`) the split is absent rather than a zero latch.
    #[test]
    fn detailed_splits_display_into_pace_and_latch() {
        let (s, mut p) = sample();
        p.display_ms = 12.4;
        p.pace_ms = 1.1;
        p.latch_ms = 11.3;
        p.mode = "fifo";
        let split = stats_text(
            StatsVerbosity::Detailed,
            "m",
            &s,
            &p,
            false,
            false,
            false,
            None,
        );
        assert!(split.contains("display 12.4 ms (pace 1.1 + latch 11.3)"));
        assert!(split.contains("\npresent: fifo"));
        assert!(
            !split.contains("qdrop") && !split.contains("gated") && !split.contains("smoothing"),
            "quiet counters stay off the HUD: {split}"
        );

        // The smoothing FIFO and the glass gate surface once they actually do something.
        p.smoothing = true;
        p.q_drop = 2;
        p.q_dry = 1;
        p.gated = 7;
        p.forced = 1;
        let busy = stats_text(
            StatsVerbosity::Detailed,
            "m",
            &s,
            &p,
            false,
            false,
            false,
            None,
        );
        assert!(busy.contains("present: fifo · smoothing · qdrop 2 · qdry 1 · gated 7 · forced 1"));

        // A tier below Detailed never carries any of it.
        let normal = stats_text(
            StatsVerbosity::Normal,
            "m",
            &s,
            &p,
            false,
            false,
            false,
            None,
        );
        assert!(!normal.contains("present:") && !normal.contains("pace"));
    }

    /// The stage line must stay a PARTITION of `e2e`. On the synchronous rungs `decode` is
    /// one of its terms; on the asynchronous native-Vulkan rung the shipped `decoded` stamp
    /// is taken at submission, so the GPU decode is inside `display` and `decode` re-counts
    /// it. A 2026-08-13 field report read `host 5.4 · net 0.3 · decode 6.6 · display 1.4`
    /// against `e2e 8.1` as a breakdown and asked why it did not add up — it adds up without
    /// `decode`. So the figure leaves that line and says what it is instead of sitting beside
    /// stages it does not tile with.
    #[test]
    fn an_overlapping_decode_figure_leaves_the_stage_line_and_says_so() {
        let (mut s, p) = sample();

        // Synchronous: unchanged, and specifically still INLINE on the stage line.
        assert!(!s.decode_overlaps_display, "the fixture is the sync shape");
        let sync = stats_text(
            StatsVerbosity::Detailed,
            "m",
            &s,
            &p,
            false,
            false,
            false,
            None,
        );
        assert!(sync.contains("host 1.2 · net 0.9 · decode 1.8 · display 1.1 ms"));
        assert!(!sync.contains("not additive"));

        // Asynchronous: off the stage line, which still reads as a partition…
        s.decode_overlaps_display = true;
        let async_ = stats_text(
            StatsVerbosity::Detailed,
            "m",
            &s,
            &p,
            false,
            false,
            false,
            None,
        );
        assert!(
            async_.contains("host 1.2 · net 0.9 · display 1.1 ms"),
            "the stage line keeps only terms that tile e2e: {async_}"
        );
        // …and the number survives, qualified by BOTH caveats a reader needs.
        assert!(async_.contains("\ndecode 1.8 ms (1 sample, inside display — not additive)"));

        // A window whose every fence wait timed out reports 0, which is an absence of
        // measurement rather than an instant decode — it must not render as either.
        s.decode_ms = 0.0;
        let none = stats_text(
            StatsVerbosity::Detailed,
            "m",
            &s,
            &p,
            false,
            false,
            false,
            None,
        );
        assert!(
            !none.contains("decode"),
            "a 0 sample renders nothing: {none}"
        );
    }

    /// The decode-integrity line (M4) — the whole point of which is that it can tell
    /// three states apart that all look identical as "no complaints today":
    ///
    /// * a lane that CANNOT see corruption (the CPU rung, PyroWave — and every
    ///   libavcodec rung this program used to have: `nb_queries = 0`, no
    ///   `AV_FRAME_FLAG_CORRUPT`): silent, never zeros, because printing zeros would
    ///   assert a cleanliness nothing checked;
    /// * a lane that looked and saw nothing: also silent, but it earned it;
    /// * a lane that looked with only half its detectors — a device without
    ///   `queryResultStatusSupport` — which says so EVERY window, damage or not.
    ///
    /// Plus the shape a support engineer actually needs when there IS damage: how
    /// much, whose fault (stream vs driver), and whether it ever recovered.
    #[test]
    fn the_integrity_line_distinguishes_clean_from_unmeasurable() {
        let (base, p) = sample();
        let line = |s: &Stats| {
            stats_text(
                StatsVerbosity::Detailed,
                "m",
                s,
                &p,
                false,
                false,
                false,
                None,
            )
            .lines()
            .find(|l| l.starts_with("integrity:"))
            .map(str::to_string)
        };

        // A lane with no detectors cannot answer at all — nothing is printed. (The
        // fixture is one, so this also pins that every other tier text is untouched by M4.)
        assert_eq!(line(&base), None, "a lane with no detectors says nothing");

        // The native rung on a device with full status support, decoding clean:
        // also nothing — a healthy session's OSD stays exactly as quiet as it was.
        let clean = Stats {
            decode_integrity: true,
            decode_status_queries: true,
            ..base
        };
        assert_eq!(line(&clean), None);

        // The same rung on RADV, where a RESULT_STATUS query would hang the VCN ring:
        // clean counters, but only the parser's half was ever measured, and the line
        // says so rather than implying a full bill of health.
        let unmeasured = Stats {
            decode_status_queries: false,
            ..clean
        };
        assert_eq!(
            line(&unmeasured).as_deref(),
            Some("integrity: no driver status")
        );

        // Damage, attributed: concealment is the stream's, `driver-failed` is the
        // hardware's, and `run` answers "did it come back?".
        let damaged = Stats {
            decode_damaged: 4,
            decode_failed: 2,
            concealed_run: 3,
            worst_concealed_run: 3,
            ..clean
        };
        assert_eq!(
            line(&damaged).as_deref(),
            Some("integrity: damaged 4 · driver-failed 2 · run 3")
        );

        // A lossy window the stream recovered from: the run is 0 and simply drops out.
        let recovered = Stats {
            decode_damaged: 4,
            concealed_run: 0,
            ..clean
        };
        assert_eq!(line(&recovered).as_deref(), Some("integrity: damaged 4"));

        // …and the reason that window is not the whole story. `concealed_run` is an
        // INSTANT sampled once a second; the freeze it missed lasted 40 AUs. Forty
        // isolated glitches and one 40-AU freeze that recovered render identically
        // without the session's worst run, and they are completely different bugs.
        let recovered_hard = Stats {
            worst_concealed_run: 40,
            ..recovered
        };
        assert_eq!(
            line(&recovered_hard).as_deref(),
            Some("integrity: damaged 4 · worst run 40")
        );
        // It stays quiet whenever it adds nothing — a run still climbing at the end
        // of the window already IS the worst one.
        let still_broken = Stats {
            concealed_run: 40,
            worst_concealed_run: 40,
            ..recovered
        };
        assert_eq!(
            line(&still_broken).as_deref(),
            Some("integrity: damaged 4 · run 40")
        );

        // A rung that REFUSED every AU — a host renegotiating outside the decode
        // envelope. The screen is frozen, nothing was concealed, no driver verdict
        // exists, and before M4's review this printed no integrity line at all: a
        // decoder that decoded nothing, reported as a clean session.
        let refusing = Stats {
            decode_refused: 60,
            concealed_run: 60,
            worst_concealed_run: 60,
            ..clean
        };
        assert_eq!(
            line(&refusing).as_deref(),
            Some("integrity: refused 60 · run 60")
        );

        // Never below Detailed — the tier ladder is a strict superset chain and this
        // is diagnostic detail, not a glanceable number.
        for tier in [
            StatsVerbosity::Compact,
            StatsVerbosity::Normal,
            StatsVerbosity::Off,
        ] {
            assert!(
                !stats_text(tier, "m", &damaged, &p, false, false, false, None)
                    .contains("integrity:"),
                "{tier:?}"
            );
        }
    }

    /// The honest HDR badges. ⚠ **The `(raw)` arm is currently unreachable in
    /// production**: `hdr_untonemapped` is written `false` on every present arm since M8
    /// took the software lane through the same planar CSC pass (and therefore the same
    /// tone-map) as the hardware lanes — see `StreamState::hdr_untonemapped`. This tests
    /// the FORMATTER, not a state the client can be in, and it is kept for the same
    /// reason the field is: the next lane that bypasses the pass must be able to say so
    /// rather than quietly claim a tone-map, and this is the assertion that will still be
    /// here when it does.
    #[test]
    fn hdr_badge_names_the_untonemapped_cpu_lane() {
        let (s, p) = sample();
        let badge = |hdr_display, raw| {
            stats_text(
                StatsVerbosity::Detailed,
                "m",
                &s,
                &p,
                true,
                hdr_display,
                raw,
                None,
            )
        };
        assert!(badge(false, true).contains(" · HDR→SDR (raw)"));
        assert!(!badge(false, false).contains("(raw)"));
        assert!(badge(false, false).contains(" · HDR→SDR"));
        assert!(badge(true, false).contains(" · HDR"));
        assert!(!badge(true, false).contains("HDR→SDR"));
    }

    /// Detailed shows the negotiated encoder target next to the measured rate — the
    /// figure whose absence let the settings-drop bug ship four releases — tagged
    /// `(auto)` when the ABR owns it, plus the honest chroma tag when 4:4:4 was asked.
    #[test]
    fn detailed_shows_target_and_chroma_resolution() {
        let (mut s, p) = sample();
        let line1 = |s: &Stats, v| {
            stats_text(v, "m", s, &p, false, false, false, None)
                .lines()
                .next()
                .unwrap()
                .to_string()
        };
        // Explicit 200 Mb/s honoured, cheap scene: measured AND target both show — the
        // exact pair a user needs to tell a capped encoder from an idle one.
        s.target_kbps = 200_000;
        assert!(line1(&s, StatsVerbosity::Detailed).contains("24.3 Mb/s · target 200 Mb/s · "));
        // An Automatic session's moving target reads as policy, not a broken setting.
        (s.target_kbps, s.auto_rate) = (20_000, true);
        assert!(line1(&s, StatsVerbosity::Detailed).contains("target 20 Mb/s (auto)"));
        // Normal keeps its old line — the target is a Detailed element.
        assert!(!line1(&s, StatsVerbosity::Normal).contains("target"));
        // An old host that never reported a rate shows no target element at all.
        s.target_kbps = 0;
        assert!(!line1(&s, StatsVerbosity::Detailed).contains("target"));
        // 4:4:4 asked and granted…
        (s.asked_444, s.chroma_444) = (true, true);
        assert!(line1(&s, StatsVerbosity::Detailed).ends_with("· 4:4:4"));
        // …vs asked and declined: the downgrade is said out loud, mirroring `HDR→SDR`.
        s.chroma_444 = false;
        assert!(line1(&s, StatsVerbosity::Detailed).ends_with("· 4:4:4→4:2:0"));
        // Unasked stays untagged (4:2:0 is the default — not noise worth a tag).
        s.asked_444 = false;
        assert!(!line1(&s, StatsVerbosity::Detailed).contains("4:4:4"));
    }

    /// The mic uplink line: Detailed-only, and only while the uplink is live.
    #[test]
    fn stats_text_mic_line() {
        let (mut s, p) = sample();
        let text = |s: &Stats, v| stats_text(v, "m", s, &p, false, false, false, None);
        assert!(
            !text(&s, StatsVerbosity::Detailed).contains("mic"),
            "no mic line while the mic is off"
        );
        s.mic_sent = 100;
        let detailed = text(&s, StatsVerbosity::Detailed);
        assert!(detailed.contains("\nmic 100 f/s"));
        assert!(
            !detailed.contains("dropped"),
            "a healthy uplink shows no drop term"
        );
        assert!(
            !text(&s, StatsVerbosity::Normal).contains("mic"),
            "mic line is Detailed-only"
        );
        s.mic_dropped = 7;
        assert!(text(&s, StatsVerbosity::Detailed).contains("mic 100 f/s · dropped 7"));
    }

    /// The RESOLVED audio format line: silent on Opus, silent when the host reported no format at
    /// all, and — unlike every other audio figure here — visible from Normal up.
    ///
    /// That tier choice is the test's real subject. The line exists because a declined lossless
    /// session is indistinguishable from a granted one: it costs the bandwidth either way, and the
    /// Settings screen can only show what was ASKED for. Hiding the one honest answer behind the
    /// Detailed tier would leave the common case (a user who turned it on and wants to know)
    /// looking at a HUD that says nothing.
    #[test]
    fn stats_text_audio_format_line() {
        let (mut s, p) = sample();
        let text = |s: &Stats, v| stats_text(v, "m", s, &p, false, false, false, None);
        assert!(
            !text(&s, StatsVerbosity::Detailed).contains("audio lossless"),
            "the Opus plane every ordinary session runs says nothing"
        );

        s.audio_lossless = true;
        s.audio_rate_hz = 96_000;
        s.audio_bits = 24;
        assert!(text(&s, StatsVerbosity::Normal).contains("\naudio lossless 96 kHz / 24-bit"));
        assert!(text(&s, StatsVerbosity::Detailed).contains("\naudio lossless 96 kHz / 24-bit"));
        // Compact is one line by definition, and Off renders nothing at all.
        assert!(!text(&s, StatsVerbosity::Compact).contains("audio"));
        assert!(text(&s, StatsVerbosity::Off).is_empty());

        s.audio_rate_hz = 48_000;
        assert!(text(&s, StatsVerbosity::Normal).contains("\naudio lossless 48 kHz / 24-bit"));

        // An old host reported no format: no reading, so nothing is printed — a fabricated
        // "48 kHz" would be the same class of claim the line exists to prevent.
        s.audio_rate_hz = 0;
        assert!(!text(&s, StatsVerbosity::Detailed).contains("audio lossless"));
        s.audio_rate_hz = 96_000;
        s.audio_bits = 0;
        assert!(!text(&s, StatsVerbosity::Detailed).contains("audio lossless"));
    }

    /// Compact omits the latency term until the presenter's first e2e window lands.
    #[test]
    fn compact_waits_for_e2e() {
        let (mut s, _) = sample();
        s.lost = 0;
        let p = PresentedWindow::default();
        assert_eq!(
            stats_text(
                StatsVerbosity::Compact,
                "m",
                &s,
                &p,
                false,
                false,
                false,
                None
            ),
            "120 fps · 24 Mb/s"
        );
    }

    /// The session's settings profile closes the FIRST line at every tier — one line in
    /// Compact, the mode line in Normal/Detailed — and nothing renders without one.
    #[test]
    fn stats_text_names_the_active_profile() {
        let (s, p) = sample();
        assert_eq!(
            stats_text(
                StatsVerbosity::Compact,
                "m",
                &s,
                &p,
                false,
                false,
                false,
                Some("Game")
            ),
            "120 fps · 6.4 ms · 24 Mb/s · lost 3 · Game"
        );
        let normal = stats_text(
            StatsVerbosity::Normal,
            "1920×1080@120",
            &s,
            &p,
            false,
            false,
            false,
            Some("Work"),
        );
        assert_eq!(
            normal.lines().next().unwrap(),
            "1920×1080@120 · 120 fps · 24.3 Mb/s · Work"
        );
        let detailed = stats_text(
            StatsVerbosity::Detailed,
            "1920×1080@120",
            &s,
            &p,
            true,
            true,
            false,
            Some("Work"),
        );
        assert!(detailed.lines().next().unwrap().ends_with("· HDR · Work"));
        // No profile → the line is exactly what it always was.
        assert!(!stats_text(
            StatsVerbosity::Normal,
            "m",
            &s,
            &p,
            false,
            false,
            false,
            None
        )
        .contains(" ·  "));
    }

    #[test]
    fn finger_maps_across_a_perfectly_filled_surface() {
        // Video exactly fills the window (no letterbox): normalized finger → content
        // corners/center map straight through, and the surface size is the video size.
        let video = (1920, 1080);
        assert_eq!(
            finger_to_content((1920, 1080), video, 0.0, 0.0),
            (0, 0, 1920, 1080)
        );
        assert_eq!(
            finger_to_content((1920, 1080), video, 1.0, 1.0),
            (1920, 1080, 1920, 1080)
        );
        assert_eq!(
            finger_to_content((1920, 1080), video, 0.5, 0.5),
            (960, 540, 1920, 1080)
        );
    }

    #[test]
    fn finger_rebases_onto_the_letterboxed_content_rect() {
        // 16:9 video in the Deck's 16:10 glass (1280×800) letterboxes: content is
        // 1280×720, centered with 40px bars top/bottom. A finger at the window's vertical
        // center is the content's vertical center; a finger inside the top bar clamps to
        // the content's top edge (not a negative coordinate).
        let surface = (1280, 800);
        let video = (1920, 1080);
        let (_, cy, w, h) = finger_to_content(surface, video, 0.5, 0.5);
        assert_eq!((w, h), (1280, 720));
        assert_eq!(cy, 360);
        // y=0.01 → window pixel 8, above the 40px bar → clamps to content top (0).
        assert_eq!(
            finger_to_content(surface, video, 0.5, 0.01),
            (640, 0, 1280, 720)
        );
        // Bottom-right corner of the video content.
        assert_eq!(
            finger_to_content(surface, video, 1.0, 1.0),
            (1280, 720, 1280, 720)
        );
    }
}
