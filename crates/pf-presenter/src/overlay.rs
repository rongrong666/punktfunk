//! The presenter↔console-UI contract (punktfunk-planning
//! `linux-client-rearchitecture.md` §6.1): the presenter exposes its device and
//! composites at most ONE sampled RGBA quad per frame; the overlay implementation
//! (pf-console-ui, Skia) fills offscreen images on its own damage-driven schedule. No
//! Skia type crosses this line — everything here is ash — and a `frame()` returning
//! `None` costs the hot path nothing (the quad isn't even recorded).

use ash::vk;
use pf_client_core::gamepad::{MenuEvent, MenuPulse};
use yunhuan_core::config::GamepadPref;

/// The presenter's device, shared with the overlay so its renderer (Skia's
/// `DirectContext`) creates resources on the same VkDevice/queue. Handles stay valid for
/// the presenter's lifetime — the overlay must be dropped before it (the run loop owns
/// both and drops the overlay first).
pub struct SharedDevice {
    pub entry: ash::Entry,
    pub instance: ash::Instance,
    pub physical_device: vk::PhysicalDevice,
    pub device: ash::Device,
    pub queue: vk::Queue,
    pub queue_family_index: u32,
    /// External-sync lock for `queue` — the decode lane submits to the same queue
    /// from the pump thread, so every overlay flush/submit must hold it. The presenter,
    /// this overlay and the native decode lane all serialize on this one lock; take it
    /// with [`pf_client_core::video::QueueLock::guard`], whose RAII form is what every
    /// Rust caller wants.
    pub queue_lock: std::sync::Arc<pf_client_core::video::QueueLock>,
    /// The Vulkan version an overlay renderer may size its function table to — the lower of
    /// [`crate::vk::INSTANCE_API_VERSION`] (what `VkApplicationInfo::apiVersion` declared for
    /// `instance`) and what the loader provides.
    ///
    /// **Cap yourself here; do not ask the loader yourself.** Entry points above this version
    /// were never promised to us — `vkGetDeviceProcAddr` returns null for them — so a renderer
    /// that probes `vkEnumerateInstanceVersion` instead (a current Mesa answers 1.4 where we
    /// asked for 1.3) validates a function table it can never fill and refuses to start. That
    /// is exactly how the Skia console UI died in 0.28.0; see the note in `pf-console-ui`'s
    /// `SkiaOverlay::init`.
    pub api_version: u32,
}

/// What the overlay may draw this frame — composed by the run loop from session state.
/// Milestone 1 (OSD/HUD) is text-shaped; the console library replaces this with a
/// richer scene enum when it moves in.
pub struct FrameCtx<'a> {
    /// Swapchain size in pixels — the overlay renders 1:1.
    pub width: u32,
    pub height: u32,
    /// UI scale for the stream chrome: the window's display scale (DPI × the display's content
    /// scale — `1.0` at 96 dpi / 100 %), times the `YUNHUAN_OSD_SCALE` preference. Because the
    /// overlay renders in *physical* pixels, a fixed-pixel OSD shrinks as panel density rises —
    /// unreadable at 14 px on a 4K laptop at 200 %. Every chrome metric is multiplied by this.
    /// Sanitized and clamped by the run loop (`overlay_scale`), so it is always finite and > 0.
    pub scale: f32,
    /// Multi-line stats OSD (top-left panel); `None` = hidden.
    pub stats: Option<&'a str>,
    /// The capture hint (bottom-center pill, "click to capture…"); `None` = hidden.
    pub hint: Option<&'a str>,
    /// The access chip (per-client access §7 "say what this session is"): a small standing
    /// pill — "Controller only · ends in 1 h 58 m" — drawn at every stats tier, `None` for
    /// a full-control permanent session (today's default look, and every old host).
    pub access: Option<&'a str>,
    /// A transient access notice — takes the hint pill's slot with priority while up.
    /// The run loop owns its timing.
    pub notice: Option<&'a str>,
    /// Codec/transport switching status, drawn as a centered pill while the session
    /// reconnects. Kept separate from access notices and file-transfer progress.
    pub switching: Option<&'a str>,
    /// File-transfer progress/completion, shown over the live stream in both browse and
    /// direct-connect modes. This is stream chrome, not a session lifecycle state.
    pub transfer: Option<&'a str>,
    /// The user muted their microphone mid-stream (Ctrl+Alt+Shift+V). Draws a persistent
    /// badge, deliberately independent of the stats tier: a muted mic is a fact about what
    /// the host is hearing, and "did my mute take?" must be answerable with the overlay off.
    /// False whenever this session has no mic uplink at all — the badge never invents one.
    pub mic_muted: bool,
    /// A mid-stream Match-window resize is in flight (design/midstream-resolution-resize.md,
    /// client UX): draw a full-screen scrim + spinner so the host's 0.3–2 s virtual-display
    /// and encoder rebuild reads as an intentional pause rather than the stream stretching to
    /// the changed window. Cleared the instant the sharp new-resolution frame is on glass.
    pub resizing: bool,
    /// The active gamepad's name (the console library's controller chip).
    pub pad: Option<&'a str>,
    /// The active pad's resolved kind — drives the console UI's button glyphs
    /// (PlayStation shapes for DualSense/DualShock, ABXY letters otherwise).
    pub pad_pref: Option<GamepadPref>,
    /// Every connected pad (the console settings' "Use controller" row).
    pub pads: &'a [pf_client_core::gamepad::PadInfo],
    /// The stream control menu's live state (the top-center drop-down button and, while
    /// open, its translucent panel). `None` = hidden entirely: no live stream / no
    /// capture. The pointer being captured does NOT hide it — a locked cursor aims at it
    /// through the run loop's virtual cursor.
    pub menu: Option<MenuModel>,
    /// The menu's virtual cursor position in swapchain pixels — `Some` while the pointer
    /// is captured-relative (captured AND not the desktop model), `None` in real-pointer
    /// modes where the OS cursor serves. Its only consumer is the full-width top-strip
    /// click zone decision (`menu_layout`'s `captured_relative`): the opening click in
    /// captured-relative mode is synthesized at this position. Never DRAWN — the panel
    /// always runs with a real cursor (the run loop's auto desktop-model flip on open).
    pub menu_cursor: Option<(f32, f32)>,
}

/// The stream control menu's live state (top-center button + translucent panel). `None` =
/// hidden: no live stream, or the session has no capture to drive it with.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct MenuModel {
    /// The negotiated codec (a `yunhuan_core::quic::CODEC_*` bit) — the highlighted chip.
    pub codec: u8,
    /// Stats OSD is not Off (the 统计浮层 switch).
    pub stats_on: bool,
    /// The session window is fullscreen right now — the 全屏 chip's label/highlight
    /// (进入全屏 vs 退出全屏). Re-fed every frame, so Ctrl+Alt+Enter toggles reflect
    /// here too.
    pub fullscreen: bool,
    /// The video content rect's TOP edge in swapchain pixels (0 when no frame has landed
    /// yet). The button anchors flush to THIS, not the window's top border: on a
    /// letterboxed window the black-bar band above the content is dead space the
    /// host-reported cursor can never enter, so a button there is unclickable (field
    /// report). 0 on a non-letterboxed window — the old look, unchanged.
    pub content_top: f32,
    /// The session is streaming VIA the relay right now (the 线路 row's highlighted chip).
    pub via_relay: bool,
    /// The 中继 chip is enabled: a relay endpoint is known (params/spec/record/Welcome), or
    /// the session is on it already. Without one the chip is draw-only — there is nothing
    /// to switch TO.
    pub relay_available: bool,
}

/// One overlay image ready to composite: RGBA, PREMULTIPLIED alpha, already in
/// `SHADER_READ_ONLY_OPTIMAL`, sized `width`×`height` (normally the `FrameCtx` size; a
/// stale size during a resize just stretches for a frame).
pub struct OverlayFrame {
    pub image: vk::Image,
    pub view: vk::ImageView,
    pub width: u32,
    pub height: u32,
}

// `OverlayAction`, `PointerButton`, `PointerInput` and `SessionPhase` are plain data shared
// by the console shell on every platform it runs on (the Vulkan session here, the Android
// client's GL host), so they live in the portable `pf_client_core::console` module. Re-exported
// under their old paths — `run.rs` and the session's console service spell them
// `pf_presenter::overlay::…`.
pub use pf_client_core::console::{OverlayAction, PointerButton, PointerInput, SessionPhase};

/// The console-UI side. Object-safe; the session binary passes
/// `Option<Box<dyn Overlay>>` (None = the Skia-free power-user build).
pub trait Overlay {
    /// One-time setup on the presenter's device.
    fn init(&mut self, shared: &SharedDevice) -> anyhow::Result<()>;

    /// Input routing, before capture sees the event. `true` = consumed (the library or
    /// a menu is up) — the event must not reach capture/forwarding.
    fn handle_event(&mut self, event: &sdl3::event::Event) -> bool;

    /// Gamepad menu-mode navigation (browse mode; the run loop drains the service's
    /// menu channel). Returns a haptic pulse to play on the menu pad, if any.
    fn handle_menu(&mut self, _event: MenuEvent) -> Option<MenuPulse> {
        None
    }

    /// Mouse/touch input, in swapchain pixels, before capture sees it. `true` = consumed
    /// (the console is up and something under the pointer took it) — the event must not
    /// reach capture/forwarding.
    ///
    /// Separate from [`Self::handle_event`] because the window→pixel conversion belongs to
    /// the run loop, which is the side that holds the window: the overlay renders in
    /// pixels and would otherwise have to re-derive the display scale it never sees.
    fn handle_pointer(&mut self, _input: PointerInput) -> bool {
        false
    }

    /// Drain one pending action raised by handled input. Called once per loop
    /// iteration; return `None` when idle.
    fn take_action(&mut self) -> Option<OverlayAction> {
        None
    }

    /// The stream control menu's panel is open (pf-console-ui's top-center drop-down).
    /// The run loop reads this live, per event: while the panel is open in
    /// captured-relative mode, pointer motion is the menu's and is NOT forwarded to the
    /// host — the host's composited cursor freezes (usually behind the panel) and the
    /// overlay's software arrow is the only moving cursor.
    fn stream_menu_open(&self) -> bool {
        false
    }

    /// A session lifecycle edge (browse mode scene driving).
    fn session_phase(&mut self, _phase: SessionPhase) {}

    /// True while a text field is being edited — the run loop starts/stops SDL text
    /// input to match (IME + `Event::TextInput` delivery on desktop; under gamescope
    /// this is also what lets Steam's on-screen keyboard type into the app).
    fn text_input_active(&self) -> bool {
        false
    }

    /// Once per presenter iteration. Damage-driven: re-render (flush + transition to
    /// SHADER_READ_ONLY) only when the content or size changed, else return the previous
    /// image. `None` = nothing to composite. The returned image must stay untouched
    /// until `frame()` runs again (the presenter runs one frame in flight and the
    /// implementation keeps a ring of two, so alternating satisfies this).
    fn frame(&mut self, ctx: &FrameCtx) -> anyhow::Result<Option<OverlayFrame>>;
}
