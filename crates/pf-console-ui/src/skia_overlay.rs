//! Skia on the presenter's device: `DirectContext` over the shared handles, a ring of
//! two offscreen render-target surfaces (the presenter runs one frame in flight and may
//! still be sampling the previous image while we render the next), damage-driven
//! redraws (content/size change only — an unchanged OSD costs zero GPU work per frame).
//!
//! Two personas over one `Overlay`: the CONSOLE (the full shell — home, library,
//! settings, pairing — always dirty, the aurora animates) and the stream chrome (stats
//! OSD, capture hint, the auto-fading start banner).

use crate::console::{Console, ConsoleEntry, ConsoleHandles};
use crate::shell::{ConsoleOptions, Shell};
use crate::theme::{fill, match_first_family, stroke, Fonts};
use anyhow::{anyhow, Context as _, Result};
use ash::vk as avk;
use ash::vk::Handle as _;
use pf_client_core::menu_nav::{MenuEvent, MenuPulse};
use pf_presenter::overlay::{
    FrameCtx, MenuModel, Overlay, OverlayAction, OverlayFrame, PointerInput, SessionPhase,
    SharedDevice,
};
use skia_safe::gpu::vk as skvk;
use skia_safe::gpu::{self, DirectContext, SurfaceOrigin};
use skia_safe::{Canvas, Color4f, Contains as _, Font, FontMgr, Point, RRect, Rect, Surface, Vector};
use std::time::Instant;

/// How long the start-of-stream banner lingers (fading through the tail).
const BANNER_S: f64 = 6.0;
const BANNER_FADE_S: f64 = 0.6;

/// One offscreen target: the Skia surface + the raw Vulkan handles the presenter
/// samples. The image is Skia-owned (freed with the surface); the view is ours.
struct Slot {
    surface: Surface,
    image: avk::Image,
    view: avk::ImageView,
    width: u32,
    height: u32,
}

/// What the current ring slot has drawn — re-render only when this changes.
#[derive(PartialEq, Clone, Default)]
struct Drawn {
    width: u32,
    height: u32,
    stats: Option<String>,
    hint: Option<String>,
    /// The access chip's text ("Controller only · ends in 1 h 58 m"). Its countdown moves
    /// once a minute, which is exactly one damage redraw a minute — a steady chip costs
    /// nothing per frame.
    access: Option<String>,
    /// The transient access notice (holds the hint pill's slot while up).
    notice: Option<String>,
    /// Codec/transport switching status (centered pill while reconnecting).
    switching: Option<String>,
    /// File-transfer progress/completion pill over the live stream.
    transfer: Option<String>,
    /// The mic-mute badge is up. Part of the damage key like everything else here — the badge
    /// is static once drawn, so a muted stream still re-renders nothing per frame.
    mic_muted: bool,
    /// The UI scale this was drawn at, in percent — part of the damage key so dragging the window
    /// to a differently-scaled monitor re-renders the chrome at the new size instead of keeping
    /// the stale one (the text is identical, so nothing else here would notice).
    scale_pct: u16,
    /// The start banner's alpha, quantized — a fade step is a redraw, steady is not.
    banner_step: u8,
    /// The resize scrim's spinner phase, quantized — a nonzero, ever-changing step while a
    /// mid-stream resize is in flight forces the per-frame redraw the spinner needs; `0`
    /// when no resize is showing (so a still stream stays damage-free).
    resize_step: u16,
    /// The stream control menu's model (the top-center 功能 button) — `None` = not drawn
    /// (no live stream / captured pointer), so a connector drop re-renders the chrome
    /// without it.
    menu: Option<MenuModel>,
    /// The menu's panel is open. Part of the damage key: opening/closing must redraw even
    /// though nothing the run loop feeds us changed (the flag is the overlay's own state).
    menu_open: bool,
    /// The menu chip whose hover instructions are currently drawn.
    menu_tooltip: Option<MenuChip>,
}

/// The stream chrome's base metrics, in pixels at 100 % scale (96 dpi). Everything here is
/// multiplied by `FrameCtx::scale` before it is drawn: the overlay composites into the swapchain
/// 1:1 in PHYSICAL pixels, so on a 4K panel at 200 % an unscaled 14 px OSD renders at half its
/// intended physical size — legible on a 1080p monitor, a squint on a HiDPI laptop.
mod base {
    /// The monospace OSD/hint/label size. Also the size the shared `Font` is built at, so the
    /// scale factor below is exactly the multiplier applied to it.
    pub const FONT_PX: f32 = 14.0;
    /// Top-right inset of the stats panel.
    pub const OSD_MARGIN: f32 = 12.0;
    /// Stats-panel inner padding and corner radius.
    pub const OSD_PAD_X: f32 = 10.0;
    pub const OSD_PAD_Y: f32 = 8.0;
    pub const OSD_RADIUS: f32 = 8.0;
    /// Hint/banner pill padding and its gap from the bottom edge.
    pub const PILL_PAD_X: f32 = 14.0;
    pub const PILL_PAD_Y: f32 = 8.0;
    pub const PILL_BOTTOM: f32 = 24.0;
    /// The stream control menu (the top-center drop-down button + its panel). Slightly
    /// smaller than the OSD face — it is a control, not a readout.
    pub const MENU_FONT_PX: f32 = 13.0;
    /// Button padding around its chevron. The button sits FLUSH to the window's top
    /// border (y = 0, top corners square) — it should read as attached to the edge.
    pub const MENU_BUTTON_PAD_X: f32 = 14.0;
    pub const MENU_BUTTON_PAD_Y: f32 = 6.0;
    /// The chevron's size and stroke — drawn as geometry, never a font glyph (the face
    /// can't be relied on to carry one, and the button holds no text).
    pub const MENU_CHEVRON_W: f32 = 12.0;
    pub const MENU_CHEVRON_H: f32 = 7.0;
    pub const MENU_CHEVRON_STROKE: f32 = 2.2;
    /// Panel inner padding, corner radius, and its gap under the button.
    pub const MENU_PANEL_PAD: f32 = 10.0;
    pub const MENU_PANEL_RADIUS: f32 = 8.0;
    pub const MENU_PANEL_GAP: f32 = 6.0;
    /// Row label → first chip, and chip → chip.
    pub const MENU_LABEL_GAP: f32 = 10.0;
    pub const MENU_CHIP_GAP: f32 = 6.0;
    /// Chip padding and the gap between rows.
    pub const MENU_CHIP_PAD_X: f32 = 10.0;
    pub const MENU_CHIP_PAD_Y: f32 = 5.0;
    pub const MENU_ROW_GAP: f32 = 8.0;
}

pub struct SkiaOverlay {
    /// Set by `init`; `None` until then (and after an init failure the run loop drops
    /// the whole overlay, so mid-session these are always `Some`).
    gpu: Option<Gpu>,
    slots: [Option<Slot>; 2],
    /// Which slot the LAST returned frame lives in — the next render takes the other.
    current: usize,
    drawn: Drawn,
    /// The stats OSD's monospace face (system-resolved; the console uses Geist).
    font: Option<Font>,
    fonts: Option<Fonts>,
    /// The console shell (`--browse`) — `None` for a plain `--connect` session.
    shell: Option<Shell>,
    /// When the current stream started presenting — drives the start banner.
    streaming_since: Option<Instant>,
    /// The banner's words (set per stream from the active-pad state).
    banner_text: Option<String>,
    /// When the current mid-stream resize scrim began showing — drives its spinner phase.
    /// `None` = no resize in flight (`FrameCtx::resizing` was false last frame).
    resizing_since: Option<Instant>,
    /// The stream control menu's panel is open (the top-center 功能 button toggles it).
    /// The overlay owns this flag — the run loop only feeds the model (`FrameCtx::menu`).
    menu_open: bool,
    menu_tooltip: Option<MenuChip>,
    /// The rects the last menu draw produced (button + panel + chips). The hit-test reads
    /// exactly these — per the `PointerInput` contract a click is tested against what was
    /// drawn, never against a re-derived layout. `None` while the menu isn't drawn.
    menu_geom: Option<MenuGeom>,
    /// Actions the menu raised, drained by `take_action` behind the shell's own queue.
    pending: std::collections::VecDeque<OverlayAction>,
    /// The menu's CJK-capable face (the menu's labels are Chinese; the OSD's monospace
    /// `font` is Latin-only in practice). Built lazily on the first menu draw, at the base
    /// size — each draw re-derives its fit-clamped size from it like the other drawers.
    menu_font: Option<Font>,
    /// One-shot INFO diagnostics (the client log doesn't carry debug): the first menu
    /// draw's geometry, the first open panel's chip rects, and the first pointer-down's
    /// hit-test verdict. Field triage for "did the menu open and where are its chips".
    menu_diag_drawn: bool,
    menu_diag_panel: bool,
    menu_diag_click: bool,
}

struct Gpu {
    device: ash::Device,
    queue_family_index: u32,
    context: DirectContext,
    /// The device's shared queue lock (see `SharedDevice::queue_lock`): Skia submits
    /// on the presenter's graphics queue, which FFmpeg's decode prep also uses from
    /// the pump thread — every `flush*`/`submit` below holds this.
    queue_lock: std::sync::Arc<pf_client_core::video::QueueLock>,
    // Keep the loader library + instance dispatch alive as long as the DirectContext
    // (its baked fn pointers live inside libvulkan).
    _entry: ash::Entry,
    _instance: ash::Instance,
}

impl SkiaOverlay {
    #[allow(clippy::new_without_default)]
    pub fn new() -> SkiaOverlay {
        SkiaOverlay {
            gpu: None,
            slots: [None, None],
            current: 0,
            drawn: Drawn::default(),
            font: None,
            fonts: None,
            shell: None,
            streaming_since: None,
            banner_text: None,
            resizing_since: None,
            menu_open: false,
            menu_tooltip: None,
            menu_geom: None,
            pending: std::collections::VecDeque::new(),
            menu_font: None,
            menu_diag_drawn: false,
            menu_diag_panel: false,
            menu_diag_click: false,
        }
    }

    /// The `--browse` overlay: the full console shell between streams, stream chrome
    /// during them. Returns the binary's handles (models + command bus).
    pub fn console(
        opts: ConsoleOptions,
        entry: ConsoleEntry,
    ) -> Result<(SkiaOverlay, ConsoleHandles)> {
        let handles = ConsoleHandles::new();
        let console = Console::new(opts, entry, &handles)?;
        let mut o = SkiaOverlay::new();
        let (shell, fonts) = console.into_parts();
        o.shell = Some(shell);
        o.fonts = Some(fonts);
        Ok((o, handles))
    }

    fn console_visible(&self) -> bool {
        self.shell.as_ref().is_some_and(|s| !s.in_stream)
    }
}

impl Drop for SkiaOverlay {
    /// The run loop quiesces the queue before dropping us; releasing the views + Skia
    /// surfaces (which free their VkImages) is then safe. Field order drops the slots
    /// before the DirectContext.
    fn drop(&mut self) {
        if let Some(gpu) = &mut self.gpu {
            for slot in self.slots.iter_mut().flat_map(Option::take) {
                // SAFETY: the view belongs to this slot and the overlay is being dropped, so no
                // further recording can reference it; the flush/submit + queue guard below is what
                // retires any work that still could.
                unsafe { gpu.device.destroy_image_view(slot.view, None) };
                drop(slot.surface);
            }
            let _q = gpu.queue_lock.guard(); // queue external sync vs FFmpeg's pump
            gpu.context.flush_and_submit();
        }
    }
}

impl Overlay for SkiaOverlay {
    fn init(&mut self, shared: &SharedDevice) -> Result<()> {
        // Skia resolves its Vulkan entry points through us: instance-scoped names via
        // the loader, device-scoped via the device — the exact same dispatch ash uses.
        // Resolution completes inside `make_vulkan` (the DirectContext bakes its fn
        // table); the closure and its clones end with `init`.
        let entry = shared.entry.clone();
        let instance = shared.instance.clone();
        let get_proc = move |of: skvk::GetProcOf| -> *const std::ffi::c_void {
            // SAFETY: Skia calls this loader with raw instance/device handles it received from the
            // `BackendContext` below — i.e. the very ones owned by `shared`, still live for the
            // overlay's lifetime — and `from_raw` only rewraps them for the ash entry points. Each
            // name is a NUL-terminated C string from Skia, borrowed for the call.
            unsafe {
                match of {
                    skvk::GetProcOf::Instance(raw_instance, name) => entry
                        .get_instance_proc_addr(avk::Instance::from_raw(raw_instance as _), name)
                        .map_or(std::ptr::null(), |f| f as *const std::ffi::c_void),
                    skvk::GetProcOf::Device(raw_device, name) => {
                        (instance.fp_v1_0().get_device_proc_addr)(
                            avk::Device::from_raw(raw_device as _),
                            name,
                        )
                        .map_or(std::ptr::null(), |f| f as *const std::ffi::c_void)
                    }
                }
            }
        };
        let backend_builder = skvk::BackendContext::new_builder(
            shared.instance.handle().as_raw() as _,
            shared.physical_device.as_raw() as _,
            shared.device.handle().as_raw() as _,
            (
                shared.queue.as_raw() as _,
                shared.queue_family_index as usize,
            ),
            &get_proc,
            // 🛑 MUST be the presenter's declared version, never `None`.
            //
            // `None` leaves Skia's `fMaxAPIVersion` at its `0` sentinel, which makes Skia fall
            // back to `vkEnumerateInstanceVersion()` — the LOADER's ceiling, not ours. Those are
            // not the same number: the presenter asks for 1.3, while a current Mesa loader answers
            // 1.4 (1.4.321 on SteamOS 3.7). Skia then validates a 1.4 function table against an
            // instance that only ever promised 1.3, `vkGetDeviceProcAddr` returns null for the
            // entry points above 1.3, validation fails, and `make_vulkan` hands back `None` — so
            // the console UI refuses to start and `--browse` dies with it.
            //
            // ⚠ The `0` sentinel was harmless at skia-safe 0.87 (that Skia knew nothing of 1.4, so
            // clamping to the loader was a no-op) and the 0.99 migration preserved it as
            // "byte-for-byte what `BackendContext::new` did" — true of the VALUE, false of the
            // BEHAVIOUR. It shipped in 0.28.0 and took the Deck's launcher out. 0.99's own doc for
            // this parameter says it should match `VkApplicationInfo::apiVersion`; this is that.
            Some(skvk::Version::from(shared.api_version)),
        );
        // SAFETY: the instance/physical-device/device handles come from `shared`, which owns them
        // and outlives this backend context, and `get_proc` above resolves through those same
        // handles. Skia stores them but does not take ownership — teardown stays ours.
        let backend = unsafe { backend_builder.build() };
        let mut context = gpu::direct_contexts::make_vulkan(&backend, None)
            .ok_or_else(|| anyhow!("Skia DirectContext over the shared device"))?;
        context.set_resource_cache_limit(
            self.shell
                .as_ref()
                .map_or(crate::shell::DEFAULT_GPU_CACHE_BYTES, |s| s.gpu_cache_bytes),
        );

        let typeface = match_first_family(
            &FontMgr::new(),
            &["monospace", "Consolas", "Cascadia Mono", "Courier New"],
            skia_safe::FontStyle::normal(),
        )
        .context("no monospace typeface (fontconfig alias or system family)")?;
        self.font = Some(Font::new(typeface, base::FONT_PX));
        if self.fonts.is_none() {
            self.fonts = Some(crate::theme::build_fonts()?);
        }

        self.gpu = Some(Gpu {
            device: shared.device.clone(),
            queue_family_index: shared.queue_family_index,
            context,
            queue_lock: shared.queue_lock.clone(),
            _entry: shared.entry.clone(),
            _instance: shared.instance.clone(),
        });
        tracing::info!("Skia console UI on the presenter's device");
        Ok(())
    }

    fn handle_event(&mut self, event: &sdl3::event::Event) -> bool {
        // The stream control menu's only key: Esc closes its panel. Checked BEFORE the
        // console gate below — a plain `--connect` session has no shell at all, and the
        // menu lives exactly there (and over browse mode's streams).
        if self.menu_open
            && matches!(
                event,
                sdl3::event::Event::KeyDown {
                    scancode: Some(sdl3::keyboard::Scancode::Escape),
                    ..
                }
            )
        {
            self.menu_open = false;
            tracing::info!("menu: panel closed by Esc");
            return true;
        }
        // Keyboard + text into the console while it's on screen — never for
        // chord-modified keys (those stay the run loop's), never during a stream.
        if !self.console_visible() {
            return false;
        }
        let Some(shell) = &mut self.shell else {
            return false;
        };
        match event {
            sdl3::event::Event::KeyDown {
                scancode: Some(sc),
                keymod,
                repeat,
                ..
            } => {
                use sdl3::keyboard::Mod;
                if keymod.intersects(Mod::LCTRLMOD | Mod::RCTRLMOD | Mod::LALTMOD | Mod::RALTMOD) {
                    return false;
                }
                let shift = keymod.intersects(Mod::LSHIFTMOD | Mod::RSHIFTMOD);
                let Some(key) = key_of(*sc) else {
                    return false;
                };
                shell.key(key, shift, *repeat)
            }
            sdl3::event::Event::TextInput { text, .. } => {
                shell.text_input(text);
                true
            }
            _ => false,
        }
    }

    fn handle_menu(&mut self, event: MenuEvent) -> Option<MenuPulse> {
        if self.console_visible() {
            self.shell.as_mut().and_then(|s| s.handle_menu(event))
        } else {
            None
        }
    }

    fn handle_pointer(&mut self, input: PointerInput) -> bool {
        if self.console_visible() {
            return match &mut self.shell {
                Some(shell) => shell.pointer_input(input),
                None => false,
            };
        }
        // The stream control menu. Hit-tests run against the rects the last draw produced
        // (`self.menu_geom`) — no layout is re-derived here, per the `PointerInput`
        // contract. Touch `Down`s act immediately like mouse presses (the console's
        // defer-until-lift is for swipe scrolling, which this panel doesn't do).
        let Some(geom) = &self.menu_geom else {
            if !self.menu_diag_click {
                if let PointerInput::Down { .. } = input {
                    self.menu_diag_click = true;
                    tracing::debug!("menu: pointer-down with NO drawn geometry (menu_geom is None)");
                }
            }
            return false;
        };
        match input {
            PointerInput::Down { x, y, .. } => {
                self.menu_tooltip = None;
                if !self.menu_diag_click {
                    self.menu_diag_click = true;
                    tracing::debug!(
                        x,
                        y,
                        button_hit = ?geom.button_hit,
                        panel_open = self.menu_open,
                        "menu: first pointer-down hit-test"
                    );
                }
                // `button_hit`, not `button`: a closed menu in captured-relative mode
                // opens from the whole top strip (aiming by the host cursor's rough
                // position is unreliable — the virtual cursor drifts from it).
                if geom.button_hit.contains(Point::new(x, y)) {
                    self.menu_open = !self.menu_open;
                    // A rare user action — worth an INFO line each (the client log is
                    // INFO-level): a double-toggle from a double-firing click is exactly
                    // what this catches.
                    tracing::info!(open = self.menu_open, "menu: panel toggled");
                    return true;
                }
                if !self.menu_open {
                    return false;
                }
                if let Some(panel) = geom.panel {
                    if panel.contains(Point::new(x, y)) {
                        if let Some(chip) = menu_chip_at(geom, x, y) {
                            let action = match chip {
                                MenuChip::Codec(bit) => {
                                    // A codec switch re-dials; the panel closes with it.
                                    self.menu_open = false;
                                    OverlayAction::SetCodec(bit)
                                }
                                MenuChip::Transport(relay) => {
                                    // A transport switch re-dials too.
                                    self.menu_open = false;
                                    OverlayAction::SetTransport { relay }
                                }
                                MenuChip::StatsOn(on) => OverlayAction::SetStatsOverlay(on),
                                // Fullscreen toggles in place — the panel stays open.
                                MenuChip::Fullscreen => OverlayAction::ToggleFullscreen,
                                // A file transfer opens the OS picker / runs in the
                                // background — close the panel with it.
                                MenuChip::UploadFiles => {
                                    self.menu_open = false;
                                    OverlayAction::UploadFiles
                                }
                                MenuChip::FetchFiles => {
                                    self.menu_open = false;
                                    OverlayAction::FetchFiles
                                }
                            };
                            self.pending.push_back(action);
                        }
                        // A click anywhere inside the panel stays the menu's.
                        return true;
                    }
                }
                // Outside the panel while open: close, and CONSUME the click. A fall-through
                // click would land on the HOST — a stray remote click per close; in the
                // fully-uncaptured flow the user simply clicks the video once more to
                // engage capture.
                self.menu_open = false;
                tracing::info!("menu: panel closed by outside click");
                true
            }
            PointerInput::Move { x, y } => {
                self.menu_tooltip = if self.menu_open {
                    match menu_chip_at(geom, x, y) {
                        Some(MenuChip::FetchFiles) => Some(MenuChip::FetchFiles),
                        Some(MenuChip::Codec(bit))
                            if bit == yunhuan_core::quic::CODEC_H264
                                || bit == yunhuan_core::quic::CODEC_AV1 =>
                        {
                            Some(MenuChip::Codec(bit))
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                self.menu_open && geom.panel.is_some_and(|p| p.contains(Point::new(x, y)))
            }
            // A wheel tick over the open panel must not leak to the host under it.
            PointerInput::Wheel { x, y, .. } => {
                self.menu_open && geom.panel.is_some_and(|p| p.contains(Point::new(x, y)))
            }
            _ => false,
        }
    }

    fn take_action(&mut self) -> Option<OverlayAction> {
        // The shell's actions first (browse mode), then the stream control menu's. A
        // browse-mode stream can have both queues warm at once; the shell winning a tie
        // costs the menu one run-loop iteration, never an action.
        if let Some(action) = self.shell.as_mut().and_then(|s| s.take_action()) {
            return Some(action);
        }
        self.pending.pop_front()
    }

    fn stream_menu_open(&self) -> bool {
        self.menu_open
    }

    fn text_input_active(&self) -> bool {
        self.console_visible() && self.shell.as_ref().is_some_and(Shell::editing)
    }

    fn session_phase(&mut self, phase: SessionPhase) {
        // The menu never survives the stream going away: a re-dial (codec switch, decode
        // ladder fallback) or an end drops its panel even before the next frame hides the
        // button. Done before the shell gate — a `--connect` session has no shell but does
        // have the menu.
        if matches!(phase, SessionPhase::Ended(_) | SessionPhase::Reconnecting(_)) {
            self.menu_open = false;
        }
        let Some(shell) = &mut self.shell else { return };
        // The start banner's clock is the overlay's own; everything else is the shell's.
        match &phase {
            SessionPhase::Streaming => self.streaming_since = Some(Instant::now()),
            SessionPhase::Ended(_) | SessionPhase::Reconnecting(_) => self.streaming_since = None,
            SessionPhase::Connecting | SessionPhase::Failed(_) => {}
        }
        shell.session_phase(phase);
    }

    fn frame(&mut self, ctx: &FrameCtx) -> Result<Option<OverlayFrame>> {
        // The console: full-screen, opaque, and always dirty (the aurora animates
        // every frame — the GPU port's whole point).
        if self.console_visible() {
            let next = 1 - self.current;
            self.ensure_slot(next, ctx.width, ctx.height)?;
            let Self {
                gpu,
                slots,
                shell,
                fonts,
                ..
            } = self;
            let gpu = gpu.as_mut().expect("init ran");
            let slot = slots[next].as_mut().expect("just ensured");
            let shell = shell.as_mut().expect("console_visible");
            let fonts = fonts.as_ref().expect("init ran");
            shell.render_in(
                slot.surface.canvas(),
                &crate::console::Viewport::plain(ctx.width, ctx.height),
                fonts,
                ctx.pad,
                ctx.pad_pref,
                ctx.pads,
            );
            {
                // Queue external sync vs FFmpeg's pump-thread submits (same queue).
                let _q = gpu.queue_lock.guard();
                gpu.context.flush_surface_with_texture_state(
                    &mut slot.surface,
                    &gpu::FlushInfo::default(),
                    Some(&skvk::mutable_texture_states::new_vulkan(
                        skvk::ImageLayout::SHADER_READ_ONLY_OPTIMAL,
                        gpu.queue_family_index,
                    )),
                );
                gpu.context.submit(None);
            }
            self.current = next;
            self.drawn = Drawn::default(); // stream chrome re-renders when it returns
            self.menu_geom = None; // no menu over the console — no stale click rects either
            let slot = self.slots[next].as_ref().expect("just rendered");
            return Ok(Some(OverlayFrame {
                image: slot.image,
                view: slot.view,
                width: slot.width,
                height: slot.height,
            }));
        }

        // --- Stream chrome: stats OSD + capture hint + start banner + resize scrim -----
        let banner_alpha = self.banner_alpha(ctx);
        let banner_step = (banner_alpha * 32.0).round() as u8;
        let resize_phase = self.resize_phase(ctx);
        // 120 steps/s: every ~16 ms frame lands on a fresh step, so the spinner keeps
        // spinning through the damage gate; `+ 1` keeps an active resize's step nonzero
        // even on its first frame (phase 0) so the guard below doesn't skip it.
        let resize_step = resize_phase.map_or(0, |p| (p * 120.0) as u16 + 1);
        if ctx.stats.is_none()
            && ctx.hint.is_none()
            && ctx.access.is_none()
            && ctx.notice.is_none()
            && ctx.switching.is_none()
            && ctx.transfer.is_none()
            && !ctx.mic_muted
            && ctx.menu.is_none()
            && banner_step == 0
            && resize_step == 0
        {
            self.drawn = Drawn::default(); // forget content so re-show re-renders
            self.menu_geom = None; // no menu — a stale click rect must not linger
            return Ok(None);
        }
        // 1 % granularity: fine enough that no real display scale is rounded into another, coarse
        // enough that float noise on the same monitor can't churn the damage gate every frame.
        let scale = ctx.scale.clamp(0.5, 4.0);
        let want = Drawn {
            width: ctx.width,
            height: ctx.height,
            stats: ctx.stats.map(str::to_owned),
            hint: ctx.hint.map(str::to_owned),
            access: ctx.access.map(str::to_owned),
            notice: ctx.notice.map(str::to_owned),
            switching: ctx.switching.map(str::to_owned),
            transfer: ctx.transfer.map(str::to_owned),
            mic_muted: ctx.mic_muted,
            scale_pct: (scale * 100.0).round() as u16,
            banner_step,
            resize_step,
            menu: ctx.menu,
            menu_open: self.menu_open,
            menu_tooltip: self.menu_tooltip,
        };
        if want == self.drawn {
            // Unchanged — hand the presenter the already-rendered image.
            return Ok(self.slots[self.current].as_ref().map(|s| OverlayFrame {
                image: s.image,
                view: s.view,
                width: s.width,
                height: s.height,
            }));
        }

        // Render into the OTHER slot — the presenter may still be sampling the current
        // one (one frame in flight; the ring of two is exactly deep enough).
        let next = 1 - self.current;
        self.ensure_slot(next, ctx.width, ctx.height)?;
        // The menu face is CJK-capable and cached; build it before the slot/gpu borrows
        // below pin `self` to disjoint fields.
        // The stats OSD's labels are Chinese — the monospace face is Latin-only in
        // practice, so the panel draws in the menu's CJK-capable face.
        if want.stats.is_some()
            || want.switching.is_some()
            || want.transfer.is_some()
            || want.notice.is_some()
            || ctx.menu.is_some()
        {
            self.ensure_menu_font();
        }
        let gpu = self.gpu.as_mut().expect("init ran");
        let slot = self.slots[next].as_mut().expect("just ensured");

        let canvas = slot.surface.canvas();
        canvas.clear(Color4f::new(0.0, 0.0, 0.0, 0.0));
        // Each drawer re-derives the face at its own (fit-clamped) size rather than the canvas
        // being transformed: Skia hints and rasterizes glyphs at the requested size, so this
        // stays crisp where a magnified 14 px bitmap would be mush. Only on a damage redraw —
        // a steady stream re-renders nothing at all.
        let font = self.font.as_ref().expect("init ran");
        // The resize scrim sits UNDER the OSD/hint so those stay legible over it.
        if let Some(phase) = resize_phase {
            draw_resize_scrim(canvas, font, ctx.width, ctx.height, phase, scale);
        }
        // The right-hand chrome column: stats OSD on top, mic badge and access chip
        // stacking underneath it.
        let mut right_top = 0.0_f32;
        if let Some(stats) = &want.stats {
            let osd_font = self.menu_font.as_ref().unwrap_or(font);
            right_top = draw_osd_panel(canvas, osd_font, stats, ctx.width, scale);
        }
        // The mic badge and the access chip stack in the same right-hand column under the
        // stats panel (or hold the corner directly when the overlay is Off).
        if want.mic_muted {
            right_top += draw_mic_muted_badge(canvas, font, ctx.width, right_top, scale);
        }
        if let Some(access) = &want.access {
            draw_access_chip(canvas, font, access, ctx.width, right_top, scale);
        }
        // Switching takes the centered slot while reconnecting; transfer progress yields
        // rather than overlapping it. Both remain visible in direct-connect mode.
        if let Some(switching) = &want.switching {
            let switching_font = self.menu_font.as_ref().expect("ensured above");
            draw_transfer_pill(canvas, switching_font, switching, ctx.width, ctx.height, scale);
        } else if let Some(transfer) = &want.transfer {
            let transfer_font = self.menu_font.as_ref().expect("ensured above");
            draw_transfer_pill(canvas, transfer_font, transfer, ctx.width, ctx.height, scale);
        // Access notices outrank the capture hint while active.
        } else if let Some(notice) = &want.notice {
            let notice_font = self.menu_font.as_ref().expect("ensured above");
            draw_hint_pill(canvas, notice_font, notice, ctx.width, ctx.height, 1.0, scale);
        } else if let Some(hint) = &want.hint {
            draw_hint_pill(canvas, font, hint, ctx.width, ctx.height, 1.0, scale);
        } else if banner_step > 0 {
            // The start banner: the leave/stats shortcuts, fading out on its own —
            // discoverable without the stats overlay, gone before it annoys.
            if let Some(text) = &self.banner_text {
                draw_hint_pill(
                    canvas,
                    font,
                    text,
                    ctx.width,
                    ctx.height,
                    banner_alpha as f32,
                    scale,
                );
            }
        }
        // The stream control menu sits on TOP of the other chrome (its panel can overlap
        // the stats OSD on a narrow window, and the button must never slide under the
        // banner). Its geometry is stored for `handle_pointer`; when the run loop hides
        // the menu (captured pointer / no live stream) the stored rects go with it, so a
        // stale click can't land.
        if let Some(menu) = ctx.menu {
            let menu_font = self.menu_font.as_ref().expect("ensured above");
            self.menu_geom = Some(draw_menu(
                canvas,
                menu_font,
                menu,
                self.menu_open,
                ctx.menu_cursor.is_some(),
                ctx.width,
                scale,
            ));
            if !self.menu_diag_drawn {
                self.menu_diag_drawn = true;
                let g = self.menu_geom.as_ref().expect("just drawn");
                tracing::debug!(
                    button = ?g.button,
                    button_hit = ?g.button_hit,
                    captured_relative = ctx.menu_cursor.is_some(),
                    content_top = menu.content_top,
                    "menu: first draw"
                );
            }
            if self.menu_open && !self.menu_diag_panel {
                self.menu_diag_panel = true;
                let g = self.menu_geom.as_ref().expect("just drawn");
                tracing::debug!(
                    panel = ?g.panel,
                    chips = ?g.chips.iter().map(|(l, _, r, _)| (*l, *r)).collect::<Vec<_>>(),
                    "menu: panel geometry"
                );
            }
            if let Some(text) = want.menu_tooltip.and_then(menu_tooltip_text) {
                if let Some(panel) = self.menu_geom.as_ref().and_then(|g| g.panel) {
                    draw_menu_tooltip(canvas, menu_font, panel, ctx.width, scale, text);
                }
            }
        } else {
            self.menu_geom = None;
        }

        // Flush on the shared queue, ending in SHADER_READ_ONLY on our family — the
        // layout the presenter's composite samples (its own barrier covers visibility).
        // Lock: queue external sync vs FFmpeg's pump-thread submits (same queue).
        {
            let _q = gpu.queue_lock.guard();
            gpu.context.flush_surface_with_texture_state(
                &mut slot.surface,
                &gpu::FlushInfo::default(),
                Some(&skvk::mutable_texture_states::new_vulkan(
                    skvk::ImageLayout::SHADER_READ_ONLY_OPTIMAL,
                    gpu.queue_family_index,
                )),
            );
            gpu.context.submit(None);
        }

        self.current = next;
        self.drawn = want;
        let slot = self.slots[next].as_ref().expect("just rendered");
        Ok(Some(OverlayFrame {
            image: slot.image,
            view: slot.view,
            width: slot.width,
            height: slot.height,
        }))
    }
}

impl SkiaOverlay {
    /// The start banner's current alpha (1 → 0 across the fade tail), refreshing its
    /// words while fully visible so a pad hot-plug updates the leave hint.
    fn banner_alpha(&mut self, ctx: &FrameCtx) -> f64 {
        let Some(since) = self.streaming_since else {
            self.banner_text = None;
            return 0.0;
        };
        let age = since.elapsed().as_secs_f64();
        if age >= BANNER_S {
            self.streaming_since = None;
            self.banner_text = None;
            return 0.0;
        }
        self.banner_text = Some(if ctx.pad.is_some() {
            "Hold L1 + R1 + Start + Select to leave · Ctrl+Alt+Shift+S stats".to_string()
        } else {
            "Ctrl+Alt+Shift+Q releases input · Ctrl+Alt+Shift+D disconnects · Ctrl+Alt+Shift+S stats"
                .to_string()
        });
        ((BANNER_S - age) / BANNER_FADE_S).min(1.0)
    }

    /// The mid-stream-resize spinner's phase (elapsed seconds since the scrim came up), or
    /// `None` when no resize is in flight. Latches the start on the first `resizing` frame
    /// and clears it the moment the run loop drops the flag (the target frame landed or the
    /// switch timed out), so the next resize starts its spinner from zero.
    fn resize_phase(&mut self, ctx: &FrameCtx) -> Option<f64> {
        if !ctx.resizing {
            self.resizing_since = None;
            return None;
        }
        Some(
            self.resizing_since
                .get_or_insert_with(Instant::now)
                .elapsed()
                .as_secs_f64(),
        )
    }

    /// Build the menu's CJK-capable face once (see the `menu_font` field). The OSD's
    /// monospace face is Latin-only in practice and the menu's labels are Chinese, so the
    /// menu resolves its own family; with no CJK family at all (a bare-bones box) it falls
    /// back to the OSD face — the labels tofu, but the menu still works.
    fn ensure_menu_font(&mut self) {
        if self.menu_font.is_some() {
            return;
        }
        let typeface = match_first_family(&FontMgr::new(), MENU_FAMILIES, skia_safe::FontStyle::normal())
            .unwrap_or_else(|| self.font.as_ref().expect("init ran").typeface());
        self.menu_font = Some(Font::new(typeface, base::MENU_FONT_PX));
    }

    /// Make `slots[i]` a render target of exactly `width`×`height` (rebuilt on resize).
    fn ensure_slot(&mut self, i: usize, width: u32, height: u32) -> Result<()> {
        if self.slots[i]
            .as_ref()
            .is_some_and(|s| s.width == width && s.height == height)
        {
            return Ok(());
        }
        let gpu = self.gpu.as_mut().expect("init ran");
        if let Some(old) = self.slots[i].take() {
            // Any in-flight sampling of THIS slot ended two presents ago (the ring
            // alternates and the presenter waits its fence before each record).
            // SAFETY: the view belongs to the slot being replaced, and per the comment above any
            // in-flight sampling of THIS slot ended two presents ago — the ring alternates and the
            // presenter waits its fence before each record — so the GPU is done with it.
            unsafe { gpu.device.destroy_image_view(old.view, None) };
        }
        let info =
            skia_safe::ImageInfo::new_n32_premul((width.max(1) as i32, height.max(1) as i32), None);
        let mut surface = gpu::surfaces::render_target(
            &mut gpu.context,
            gpu::Budgeted::Yes,
            &info,
            None,
            SurfaceOrigin::TopLeft,
            None,
            false,
            None,
        )
        .context("Skia render-target surface")?;
        let texture = gpu::surfaces::get_backend_texture(
            &mut surface,
            skia_safe::surface::BackendHandleAccess::FlushRead,
        )
        .context("surface backend texture")?;
        let image_info = texture
            .vulkan_image_info()
            .context("backend texture is not Vulkan")?;
        let image = avk::Image::from_raw(*image_info.image() as u64);
        // SAFETY: a create call on the live device `gpu` owns, over a builder that is a local
        // outliving the call; `image` is the VkImage Skia just reported for this backend texture,
        // which the surface keeps alive. The returned view is owned by the slot stored below.
        let view = unsafe {
            gpu.device.create_image_view(
                &avk::ImageViewCreateInfo::default()
                    .image(image)
                    .view_type(avk::ImageViewType::TYPE_2D)
                    .format(avk::Format::from_raw(image_info.format as i32))
                    .subresource_range(
                        avk::ImageSubresourceRange::default()
                            .aspect_mask(avk::ImageAspectFlags::COLOR)
                            .level_count(1)
                            .layer_count(1),
                    ),
                None,
            )
        }
        .context("overlay image view")?;
        self.slots[i] = Some(Slot {
            surface,
            image,
            view,
            width,
            height,
        });
        Ok(())
    }
}

/// The chrome face at `scale`. `with_size` only fails on a nonsensical size (the caller clamps),
/// in which case the unscaled face is still better than no text.
/// SDL scancode → the console's own [`Key`](crate::input::Key). `None` = a key the console
/// has no use for, which the run loop keeps for itself.
fn key_of(sc: sdl3::keyboard::Scancode) -> Option<crate::input::Key> {
    use crate::input::Key as K;
    use sdl3::keyboard::Scancode as S;
    Some(match sc {
        S::Left => K::Left,
        S::Right => K::Right,
        S::Up => K::Up,
        S::Down => K::Down,
        S::Return | S::KpEnter => K::Return,
        S::Space => K::Space,
        S::Escape => K::Escape,
        S::Backspace => K::Backspace,
        S::PageUp => K::PageUp,
        S::PageDown => K::PageDown,
        S::Tab => K::Tab,
        S::Y => K::Y,
        S::X => K::X,
        _ => return None,
    })
}

fn chrome_font(font: &Font, scale: f32) -> Font {
    font.with_size(base::FONT_PX * scale)
        .unwrap_or_else(|| font.clone())
}

/// Shrink `scale` until a box of `width_at_scale` (which must be linear in the scale — every
/// chrome metric is) fits in `budget`. Scaling text up by the display's DPI is only an
/// improvement while the result still fits the window: the capture hint is a ~150-character line
/// that already spans most of a 1280 px window at 100 %, so at 200 % it would run off both edges
/// and lose its ends. Fitting keeps it whole, just smaller than the nominal scale.
fn fit_scale(scale: f32, width_at_scale: f32, budget: f32) -> f32 {
    if width_at_scale > budget && width_at_scale > 0.0 {
        (scale * budget / width_at_scale).max(0.1)
    } else {
        scale
    }
}

/// The stats OSD: a translucent rounded panel in the top-right, one text line per `\n`,
/// sized for the display's UI `scale`. Returns the panel's height plus a stack gap, so the
/// mic badge / access chip can stack below it in the same right-hand column.
fn draw_osd_panel(canvas: &Canvas, base_font: &Font, text: &str, width: u32, scale: f32) -> f32 {
    let lines: Vec<&str> = text.lines().collect();
    let font_at = |s: f32| chrome_font(base_font, s * (base::FONT_PX - 1.0) / base::FONT_PX);
    // Panel width is linear in the scale, so measuring once at the requested scale is enough to
    // solve for the scale that keeps the Detailed tier's long lines inside the window instead of
    // running them past the right edge on a HiDPI display.
    let width_at = |s: f32| {
        let font = font_at(s);
        let widest = lines
            .iter()
            .map(|l| font.measure_str(l, None).0)
            .fold(0.0f32, f32::max);
        widest + 2.0 * (base::OSD_PAD_X + base::OSD_MARGIN) * s
    };
    let scale = fit_scale(scale, width_at(scale), width as f32);
    let font = font_at(scale);

    let (_, metrics) = font.metrics();
    let line_h = metrics.descent - metrics.ascent + metrics.leading;
    let widest = lines
        .iter()
        .map(|l| font.measure_str(l, None).0)
        .fold(0.0f32, f32::max);
    let (pad_x, pad_y) = (base::OSD_PAD_X * scale, base::OSD_PAD_Y * scale);
    let margin = base::OSD_MARGIN * scale;
    let panel_w = widest + 2.0 * pad_x;
    // Right-anchored column: the panel's right edge sits `margin` off the window's right edge.
    let (x, y) = (width as f32 - panel_w - margin, margin);
    let panel = Rect::from_xywh(
        x,
        y,
        panel_w,
        line_h * lines.len() as f32 + 2.0 * pad_y,
    );
    let radius = base::OSD_RADIUS * scale;
    canvas.draw_rrect(
        RRect::new_rect_xy(panel, radius, radius),
        &fill(Color4f::new(11.0 / 255.0, 17.0 / 255.0, 32.0 / 255.0, 0.78)),
    );
    let text_paint = fill(Color4f::new(1.0, 1.0, 1.0, 0.92));
    for (i, line) in lines.iter().enumerate() {
        canvas.draw_str(
            line,
            Point::new(x + pad_x, y + pad_y - metrics.ascent + line_h * i as f32),
            &font,
            &text_paint,
        );
    }
    panel.height() + 8.0 * scale
}

/// The mic-mute badge: a dot in the error colour plus the words, on the same translucent pill
/// as the rest of the chrome, in the same right-hand column as the stats panel — `top` is
/// the vertical offset the column above already occupies (pre-margin pixels).
///
/// It is drawn from `FrameCtx::mic_muted` alone — not from the stats text — because it must
/// survive the stats overlay being Off, which is where most people leave it. Words, not a
/// glyph: the chrome font is a system monospace resolved at runtime and cannot be relied on to
/// carry a crossed-out microphone. Persistent by design (no fade): a fading indicator answers
/// "did the chord register?" but not "am I muted right now?", and the second question is the
/// one that matters ten minutes later. Returns the badge's height plus a stack gap.
fn draw_mic_muted_badge(canvas: &Canvas, base_font: &Font, width: u32, top: f32, scale: f32) -> f32 {
    const LABEL: &str = "Microphone muted";
    // Short line — it fits any window the stream runs in, so it takes the display scale as-is.
    let font = &chrome_font(base_font, scale);
    let (_, metrics) = font.metrics();
    let line_h = metrics.descent - metrics.ascent;
    let (pad_x, pad_y) = (base::PILL_PAD_X * scale, base::PILL_PAD_Y * scale);
    let dot_r = 4.0 * scale;
    let dot_gap = 8.0 * scale;
    let text_w = font.measure_str(LABEL, None).0;
    let w = text_w + 2.0 * dot_r + dot_gap + 2.0 * pad_x;
    let h = line_h + 2.0 * pad_y;
    let margin = base::OSD_MARGIN * scale;
    let (x, y) = (width as f32 - w - margin, margin + top);
    canvas.draw_rrect(
        RRect::new_rect_xy(Rect::from_xywh(x, y, w, h), h / 2.0, h / 2.0),
        &fill(Color4f::new(0.0, 0.0, 0.0, 0.62)),
    );
    canvas.draw_circle(
        Point::new(x + pad_x + dot_r, y + h / 2.0),
        dot_r,
        &fill(crate::theme::ERROR),
    );
    canvas.draw_str(
        LABEL,
        Point::new(
            x + pad_x + 2.0 * dot_r + dot_gap,
            y + pad_y - metrics.ascent,
        ),
        font,
        &fill(Color4f::new(1.0, 1.0, 1.0, 0.92)),
    );
    h + 8.0 * scale
}

/// The access chip (per-client access §7 "say what this session is"): the session's
/// derived preset label and its countdown — "Controller only · ends in 1 h 58 m" — on the
/// same translucent pill as the rest of the chrome, pinned to the TOP-RIGHT corner and
/// stacked under the mic badge when both are up.
///
/// Standing by design, like the badge and unlike the toasts: "why does my keyboard do
/// nothing" and "when does my access end" must be answerable ten minutes in, at every
/// stats tier including Off. Never drawn for a full-control permanent session — the run
/// loop passes `None` and today's default look stays untouched.
fn draw_access_chip(
    canvas: &Canvas,
    base_font: &Font,
    text: &str,
    width: u32,
    top: f32,
    scale: f32,
) {
    // Short line (label + countdown) — fits any window the stream runs in.
    let font = &chrome_font(base_font, scale);
    let (_, metrics) = font.metrics();
    let line_h = metrics.descent - metrics.ascent;
    let (pad_x, pad_y) = (base::PILL_PAD_X * scale, base::PILL_PAD_Y * scale);
    let text_w = font.measure_str(text, None).0;
    let w = text_w + 2.0 * pad_x;
    let h = line_h + 2.0 * pad_y;
    let margin = base::OSD_MARGIN * scale;
    let y = margin + top;
    let x = width as f32 - w - margin;
    canvas.draw_rrect(
        RRect::new_rect_xy(Rect::from_xywh(x, y, w, h), h / 2.0, h / 2.0),
        &fill(Color4f::new(0.0, 0.0, 0.0, 0.62)),
    );
    canvas.draw_str(
        text,
        Point::new(x + pad_x, y + pad_y - metrics.ascent),
        font,
        &fill(Color4f::new(1.0, 1.0, 1.0, 0.92)),
    );
}

/// The mid-stream-resize cover: a full-screen dark scrim, the shared rotating spinner, and
/// a "Resizing…" label centered over it — so the host's 0.3–2 s virtual-display + encoder
/// rebuild reads as a deliberate pause rather than the stream stretching to the changed
/// window. This is the presenter's analog of the Apple client's blur overlay: the overlay
/// composites its own RGBA quad and cannot sample the video to blur it, so an opaque scrim
/// hides the stretched in-between frame instead (same intent, one draw).
fn draw_resize_scrim(
    canvas: &Canvas,
    base_font: &Font,
    width: u32,
    height: u32,
    phase: f64,
    scale: f32,
) {
    // Short, centered label — it always fits, so it just takes the display scale as-is.
    let font = &chrome_font(base_font, scale);
    let (wf, hf) = (width as f32, height as f32);
    canvas.draw_rect(
        Rect::from_wh(wf, hf),
        &fill(Color4f::new(0.0, 0.0, 0.0, 0.55)),
    );
    // Spinner slightly above center; the label sits below it.
    let (cx, cy) = (f64::from(width) / 2.0, f64::from(height) / 2.0);
    let r = (f64::from(width.min(height)) * 0.045).clamp(16.0, 44.0);
    crate::theme::spinner(canvas, cx, cy - r, r, phase);
    let (_, metrics) = font.metrics();
    let label = "Resizing\u{2026}";
    let tw = font.measure_str(label, None).0;
    canvas.draw_str(
        label,
        Point::new((wf - tw) / 2.0, (cy + r * 0.9) as f32 - metrics.ascent),
        font,
        &fill(Color4f::new(1.0, 1.0, 1.0, 0.9)),
    );
}

fn draw_transfer_pill(
    canvas: &Canvas,
    base_font: &Font,
    text: &str,
    width: u32,
    height: u32,
    scale: f32,
) {
    draw_pill(canvas, base_font, text, width, height, 1.0, scale, true);
}

/// The capture hint / start banner: a centered pill near the bottom edge. `scale` = the display's
/// UI scale (the text size already rides in `font`).
fn draw_hint_pill(
    canvas: &Canvas,
    base_font: &Font,
    text: &str,
    width: u32,
    height: u32,
    alpha: f32,
    scale: f32,
) {
    draw_pill(canvas, base_font, text, width, height, alpha, scale, false);
}

fn draw_pill(
    canvas: &Canvas,
    base_font: &Font,
    text: &str,
    width: u32,
    height: u32,
    alpha: f32,
    scale: f32,
    centered: bool,
) {
    // The capture hint is one long line that already fills most of a 1280 px window at 100 %;
    // scaled by a 2× display it would overrun both edges, so fit it to the window (a 4 % gutter
    // keeps it off the very edge).
    let pill_w =
        |s: f32| chrome_font(base_font, s).measure_str(text, None).0 + 2.0 * base::PILL_PAD_X * s;
    let scale = fit_scale(scale, pill_w(scale), width as f32 * 0.96);
    let font = &chrome_font(base_font, scale);

    let (_, metrics) = font.metrics();
    let line_h = metrics.descent - metrics.ascent;
    let text_w = font.measure_str(text, None).0;
    let (pad_x, pad_y) = (base::PILL_PAD_X * scale, base::PILL_PAD_Y * scale);
    let w = text_w + 2.0 * pad_x;
    let h = line_h + 2.0 * pad_y;
    let x = (width as f32 - w) / 2.0;
    let y = if centered {
        (height as f32 - h) / 2.0
    } else {
        height as f32 - h - base::PILL_BOTTOM * scale
    };
    canvas.draw_rrect(
        RRect::new_rect_xy(Rect::from_xywh(x, y, w, h), h / 2.0, h / 2.0),
        &fill(Color4f::new(0.0, 0.0, 0.0, 0.62 * alpha)),
    );
    canvas.draw_str(
        text,
        Point::new(x + pad_x, y + pad_y - metrics.ascent),
        font,
        &fill(Color4f::new(1.0, 1.0, 1.0, 0.92 * alpha)),
    );
}

fn menu_tooltip_text(chip: MenuChip) -> Option<&'static str> {
    match chip {
        MenuChip::FetchFiles => Some(
            "操作步骤：将文件放入远程桌面 dianman-outgoing，点击取回后保存到本地桌面 dianman-incoming 文件夹",
        ),
        MenuChip::Codec(bit) if bit == yunhuan_core::quic::CODEC_AV1 => {
            Some("40系及以上显卡可用")
        }
        MenuChip::Codec(bit) if bit == yunhuan_core::quic::CODEC_H264 => {
            Some("低配电脑推荐使用")
        }
        _ => None,
    }
}

fn draw_menu_tooltip(
    canvas: &Canvas,
    base_font: &Font,
    panel: Rect,
    width: u32,
    scale: f32,
    text: &str,
) {
    let pill_w =
        |s: f32| chrome_font(base_font, s).measure_str(text, None).0 + 2.0 * base::PILL_PAD_X * s;
    let scale = fit_scale(scale, pill_w(scale), width as f32 * 0.96);
    let font = &chrome_font(base_font, scale);
    let (_, metrics) = font.metrics();
    let line_h = metrics.descent - metrics.ascent;
    let (pad_x, pad_y) = (base::PILL_PAD_X * scale, base::PILL_PAD_Y * scale);
    let w = font.measure_str(text, None).0 + 2.0 * pad_x;
    let h = line_h + 2.0 * pad_y;
    let x = (width as f32 - w) / 2.0;
    let y = panel.bottom + base::MENU_PANEL_GAP * scale;
    canvas.draw_rrect(
        RRect::new_rect_xy(Rect::from_xywh(x, y, w, h), h / 2.0, h / 2.0),
        &fill(Color4f::new(0.0, 0.0, 0.0, 0.88)),
    );
    canvas.draw_str(
        text,
        Point::new(x + pad_x, y + pad_y - metrics.ascent),
        font,
        &fill(Color4f::new(1.0, 1.0, 1.0, 0.96)),
    );
}

/// The CJK-capable families the menu face is resolved from, in order — the OSD's
/// monospace face is Latin-only in practice and the menu's labels are Chinese.
const MENU_FAMILIES: &[&str] = &[
    "Microsoft YaHei UI",
    "Segoe UI",
    "Noto Sans CJK SC",
    "sans-serif",
];

/// One chip in the stream control menu's panel, by identity — what a click on its rect
/// raises (see `menu_chip_at` / `SkiaOverlay::handle_pointer`).
#[derive(Clone, Copy, PartialEq, Debug)]
enum MenuChip {
    /// 编码 row: prefer this codec on the re-dial (a `quic::CODEC_*` bit, `0` = 自动).
    Codec(u8),
    /// 线路 row: false = 直连, true = 中继 (retarget the WG tunnel's upstream and
    /// re-dial — the loss probe's switch, on demand).
    Transport(bool),
    /// 统计浮层 row: true = 开 (the Compact tier), false = 关 (Off).
    StatsOn(bool),
    /// 全屏 row: toggle the session window's fullscreen state — the Ctrl+Alt+Enter
    /// chord's menu equivalent.
    Fullscreen,
    /// 文件 row: upload local files to the host's desktop.
    UploadFiles,
    /// 文件 row: pull everything in the host's outgoing dir to this machine.
    FetchFiles,
}

/// The 编码 row's chips: label + the codec bit a click prefers (`0` = 自动 — the re-dial
/// then carries no preference). Mirrors `trust::Settings::preferred_codec`'s mapping.
const CODEC_CHIPS_ENABLED: &[(&str, MenuChip, bool)] = &[
    ("自动", MenuChip::Codec(0), true),
    ("H.264", MenuChip::Codec(yunhuan_core::quic::CODEC_H264), true),
    ("H.265", MenuChip::Codec(yunhuan_core::quic::CODEC_HEVC), true),
    ("AV1", MenuChip::Codec(yunhuan_core::quic::CODEC_AV1), true),
];
/// The 统计浮层 row: 开 = the compact tier, 关 = Off.
const STATS_CHIPS_ENABLED: &[(&str, MenuChip, bool)] = &[
    ("开", MenuChip::StatsOn(true), true),
    ("关", MenuChip::StatsOn(false), true),
];

/// The menu's drawn geometry for one frame — the button pill always, plus (while open)
/// the panel, the row labels and every chip's rect with its identity. Computed ONCE per
/// draw by [`menu_layout`] and stored on the overlay, so the hit-test tests exactly what
/// was drawn (the `PointerInput` swapchain-pixels contract) instead of re-deriving a
/// layout of its own.
#[derive(Clone, Debug, PartialEq)]
struct MenuGeom {
    button: Rect,
    /// What a click toggles the panel through: while the menu is CLOSED and the pointer
    /// is captured-relative (aiming by the host cursor's rough position is unreliable —
    /// the virtual cursor drifts from it), this is the FULL-WIDTH strip of the button's
    /// height across the content's top edge — the host cursor can always reach the top
    /// of the CONTENT rect even on a letterboxed window, and x uncertainty is irrelevant.
    /// Otherwise just the button rect.
    button_hit: Rect,
    /// `None` while the panel is closed — only the button is up.
    panel: Option<Rect>,
    /// Row label rects (编码 / 统计浮层 / 全屏) — draw-only, hit tests never need them.
    labels: Vec<(&'static str, Rect)>,
    /// (label, identity, rect, enabled) per chip, row by row. A disabled chip (中继
    /// without a known relay) draws dimmed and never hit-tests.
    chips: Vec<(&'static str, MenuChip, Rect, bool)>,
}

/// The menu's whole layout for one frame: the top-center button, and — while `open` —
/// the panel under it with each chip's rect. Pure (font + size + flags in, rects out) so
/// the unit tests see the very geometry the draw and the hit-test share. `font` is the
/// menu face already sized for `scale`; every other metric is a `mod base` constant
/// times `scale`, which makes the whole layout linear in `scale` (the drawer's fit-clamp
/// relies on that). `captured_relative` widens the CLOSED menu's click zone to the
/// full-width top strip (see `MenuGeom::button_hit`). `content_top` is the video content
/// rect's top edge (`MenuModel::content_top`): the button anchors flush to IT, not the
/// window border — on a letterboxed window the black-bar band is dead space the
/// host-reported cursor can never enter. 0 on a non-letterboxed window = the old look.
/// `fullscreen` only picks the 全屏 chip's label (进入全屏 / 退出全屏) — the layout
/// itself is label-metric driven, so it absorbs either width.
fn menu_layout(
    font: &Font,
    width: u32,
    scale: f32,
    open: bool,
    captured_relative: bool,
    content_top: f32,
    fullscreen: bool,
    relay_available: bool,
) -> MenuGeom {
    let s = scale;
    // The button is a tab FLUSH to the content's top edge holding a chevron
    // drawn as geometry, so its size comes straight from the base metrics — no font
    // involved, and no text to measure.
    let button_w = (base::MENU_CHEVRON_W + 2.0 * base::MENU_BUTTON_PAD_X) * s;
    let button_h = (base::MENU_CHEVRON_H + 2.0 * base::MENU_BUTTON_PAD_Y) * s;
    let button = Rect::from_xywh((width as f32 - button_w) / 2.0, content_top, button_w, button_h);
    // The open gesture's click zone: captured-relative aiming is rough (the virtual
    // cursor drifts from the host cursor the user watches), so a CLOSED menu opens from
    // anywhere in the full-width strip across the button — riding the content's top edge
    // like the button does. A real pointer, and the open panel's close-toggle, keep the
    // precise button rect.
    let button_hit = if !open && captured_relative {
        Rect::from_xywh(0.0, content_top, width as f32, button_h)
    } else {
        button
    };
    if !open {
        return MenuGeom {
            button,
            button_hit,
            panel: None,
            labels: Vec::new(),
            chips: Vec::new(),
        };
    }
    let (_, metrics) = font.metrics();
    let line_h = metrics.descent - metrics.ascent + metrics.leading;

    // The 线路 row: 中继 is enabled only with a known relay endpoint (or while already
    // on it) — otherwise the session has nothing to switch TO (a dimmed chip says so).
    let tp_chips = [
        ("直连", MenuChip::Transport(false), true),
        ("中继", MenuChip::Transport(true), relay_available),
    ];
    // The 全屏 row is a single toggle chip; its label reads as the action it performs.
    let fs_chips = [(
        if fullscreen { "退出全屏" } else { "进入全屏" },
        MenuChip::Fullscreen,
        true,
    )];
    // The 文件 row: upload to the host desktop / pull its outgoing dir back.
    let file_chips = [
        ("发送到桌面", MenuChip::UploadFiles, true),
        ("取回文件", MenuChip::FetchFiles, true),
    ];
    let rows: &[(&'static str, &[(&'static str, MenuChip, bool)])] = &[
        ("编码", CODEC_CHIPS_ENABLED),
        ("线路", &tp_chips),
        ("统计浮层", STATS_CHIPS_ENABLED),
        ("全屏", &fs_chips),
        ("文件", &file_chips),
    ];
    let chip_h = line_h + 2.0 * base::MENU_CHIP_PAD_Y * s;
    let chip_pad_x = base::MENU_CHIP_PAD_X * s;
    let chip_gap = base::MENU_CHIP_GAP * s;
    // The label column is sized to the widest row label so every row's chips start at
    // the same x.
    let label_w = rows
        .iter()
        .map(|(label, _)| font.measure_str(label, None).0)
        .fold(0.0f32, f32::max);
    let chips_w = |chips: &[(&str, MenuChip, bool)]| {
        chips
            .iter()
            .map(|(label, _, _)| font.measure_str(label, None).0 + 2.0 * chip_pad_x)
            .sum::<f32>()
            + chip_gap * chips.len().saturating_sub(1) as f32
    };
    let content_w = rows
        .iter()
        .map(|(_, chips)| label_w + base::MENU_LABEL_GAP * s + chips_w(chips))
        .fold(0.0f32, f32::max);
    let panel_w = content_w + 2.0 * base::MENU_PANEL_PAD * s;
    let panel_h = 2.0 * base::MENU_PANEL_PAD * s
        + chip_h * rows.len() as f32
        + base::MENU_ROW_GAP * s * (rows.len() - 1) as f32;
    let panel = Rect::from_xywh(
        (width as f32 - panel_w) / 2.0,
        button.bottom() + base::MENU_PANEL_GAP * s,
        panel_w,
        panel_h,
    );
    let mut labels = Vec::new();
    let mut chips_out = Vec::new();
    for (i, (label, chips)) in rows.iter().enumerate() {
        let row_y =
            panel.top() + base::MENU_PANEL_PAD * s + (chip_h + base::MENU_ROW_GAP * s) * i as f32;
        labels.push((
            *label,
            Rect::from_xywh(panel.left() + base::MENU_PANEL_PAD * s, row_y, label_w, chip_h),
        ));
        let mut x = panel.left() + base::MENU_PANEL_PAD * s + label_w + base::MENU_LABEL_GAP * s;
        for (chip_label, chip, enabled) in *chips {
            let w = font.measure_str(chip_label, None).0 + 2.0 * chip_pad_x;
            chips_out.push((*chip_label, *chip, Rect::from_xywh(x, row_y, w, chip_h), *enabled));
            x += w + chip_gap;
        }
    }
    MenuGeom {
        button,
        button_hit,
        panel: Some(panel),
        labels,
        chips: chips_out,
    }
}

/// The button's chevron, drawn as GEOMETRY — the button holds no text, and no face can be
/// relied on to carry the glyph: a thick round-capped white stroke pointing DOWN while the
/// panel is closed and UP while it's open.
fn draw_menu_chevron(canvas: &Canvas, button: Rect, open: bool, scale: f32) {
    let (w, h) = (base::MENU_CHEVRON_W * scale, base::MENU_CHEVRON_H * scale);
    let (cx, cy) = (button.center_x(), button.center_y());
    // Closed = points down (tip below the shoulders); open flips it.
    let tip = if open { -h / 2.0 } else { h / 2.0 };
    let mut paint = stroke(
        Color4f::new(1.0, 1.0, 1.0, 0.92),
        base::MENU_CHEVRON_STROKE * scale,
    );
    paint.set_stroke_cap(skia_safe::PaintCap::Round);
    paint.set_stroke_join(skia_safe::PaintJoin::Round);
    let mut path = skia_safe::PathBuilder::new();
    path.move_to((cx - w / 2.0, cy - tip));
    path.line_to((cx, cy + tip));
    path.line_to((cx + w / 2.0, cy - tip));
    canvas.draw_path(&path.detach(), &paint);
}

/// The chip under `(x, y)` in a drawn menu geometry, if any. A disabled chip never
/// hit-tests (中继 without a known relay is draw-only).
fn menu_chip_at(geom: &MenuGeom, x: f32, y: f32) -> Option<MenuChip> {
    geom.chips
        .iter()
        .find(|(_, _, rect, enabled)| *enabled && rect.contains(Point::new(x, y)))
        .map(|(_, chip, _, _)| *chip)
}

/// The stream control menu: the top-center drop-down button (always, while the run loop
/// says the stream is live) and, while `open`, the translucent panel under it with the
/// codec / stats / fullscreen chip rows — the current selections highlighted. Drawn AFTER
/// the rest of the chrome so it sits on top. Returns the geometry drawn, which the
/// overlay stores and hit-tests against.
fn draw_menu(
    canvas: &Canvas,
    base_font: &Font,
    menu: MenuModel,
    open: bool,
    captured_relative: bool,
    width: u32,
    scale: f32,
) -> MenuGeom {
    let font_at = |s: f32| chrome_font(base_font, s);
    let geom = menu_layout(
        &font_at(scale),
        width,
        scale,
        open,
        captured_relative,
        menu.content_top,
        menu.fullscreen,
        menu.relay_available,
    );
    // The panel (the codec row is its widest row) is the menu's widest element; like
    // the hint pill, it fits itself to the window rather than letting a narrow one clip
    // its ends. Every metric is linear in the scale, so one `fit_scale` solves it.
    let content_w = geom.panel.as_ref().unwrap_or(&geom.button).width();
    let scale = fit_scale(scale, content_w, width as f32 * 0.96);
    let font = font_at(scale);
    let geom = menu_layout(
        &font,
        width,
        scale,
        open,
        captured_relative,
        menu.content_top,
        menu.fullscreen,
        menu.relay_available,
    );

    // The button — a tab pinned FLUSH to the video content's top edge (the window's top
    // border when there's no letterbox): top corners square, only the bottom corners
    // rounded, so it reads as attached to the edge.
    // (Corner order is Skia's: upper-left, upper-right, lower-right, lower-left.)
    let r = base::MENU_PANEL_RADIUS * scale;
    canvas.draw_rrect(
        RRect::new_rect_radii(
            geom.button,
            &[
                Vector::new(0.0, 0.0),
                Vector::new(0.0, 0.0),
                Vector::new(r, r),
                Vector::new(r, r),
            ],
        ),
        &fill(Color4f::new(0.0, 0.0, 0.0, 0.62)),
    );
    draw_menu_chevron(canvas, geom.button, open, scale);
    let Some(panel) = geom.panel else {
        return geom;
    };
    let (_, metrics) = font.metrics();
    // Baseline for vertically centering a line in `rect`.
    let center_y = |rect: &Rect| rect.center_y() - (metrics.ascent + metrics.descent) / 2.0;
    canvas.draw_rrect(
        RRect::new_rect_xy(panel, base::MENU_PANEL_RADIUS * scale, base::MENU_PANEL_RADIUS * scale),
        &fill(Color4f::new(11.0 / 255.0, 17.0 / 255.0, 32.0 / 255.0, 0.78)),
    );
    for (label, rect) in &geom.labels {
        canvas.draw_str(
            *label,
            Point::new(rect.left, center_y(rect)),
            &font,
            &fill(Color4f::new(1.0, 1.0, 1.0, 0.60)),
        );
    }
    for (label, chip, rect, enabled) in &geom.chips {
        let selected = match chip {
            // The negotiated codec is never 0, so 自动 only ever highlights cosmetically
            // never — a session always settles on a real codec at the Welcome.
            MenuChip::Codec(bit) => menu.codec == *bit,
            MenuChip::Transport(relay) => menu.via_relay == *relay,
            MenuChip::StatsOn(on) => menu.stats_on == *on,
            // Highlighted while fullscreen IS on — the chip's label already reads as
            // the action ("退出全屏"), the highlight carries the state.
            MenuChip::Fullscreen => menu.fullscreen,
            // The file-transfer chips are actions, not state — never highlighted.
            MenuChip::UploadFiles | MenuChip::FetchFiles => false,
        };
        let (bg, fg) = if !enabled {
            // Disabled (中继 without a known relay): drawn dim, never selected, and the
            // hit test already ignores it.
            (
                Color4f::new(1.0, 1.0, 1.0, 0.04),
                Color4f::new(1.0, 1.0, 1.0, 0.30),
            )
        } else if selected {
            (
                Color4f::new(1.0, 1.0, 1.0, 0.26),
                Color4f::new(1.0, 1.0, 1.0, 0.98),
            )
        } else {
            (
                Color4f::new(1.0, 1.0, 1.0, 0.10),
                Color4f::new(1.0, 1.0, 1.0, 0.85),
            )
        };
        canvas.draw_rrect(
            RRect::new_rect_xy(*rect, rect.height() / 2.0, rect.height() / 2.0),
            &fill(bg),
        );
        let tw = font.measure_str(label, None).0;
        canvas.draw_str(
            *label,
            Point::new(rect.center_x() - tw / 2.0, center_y(rect)),
            &font,
            &fill(fg),
        );
    }
    geom
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any resolvable face — the layout tests need real glyph metrics, not a particular
    /// family.
    fn test_font() -> Font {
        let mgr = FontMgr::new();
        let typeface = match_first_family(&mgr, MENU_FAMILIES, skia_safe::FontStyle::normal())
            .or_else(|| mgr.legacy_make_typeface(None, skia_safe::FontStyle::normal()))
            .expect("the test host has at least one font");
        Font::new(typeface, base::MENU_FONT_PX)
    }

    /// The button sits top-center, FLUSH to the content's top edge (0 when there's no
    /// letterbox — the frame's top border) at 100 % and 200 %; the panel hangs directly
    /// under it with every chip inside it and no two chips overlapping.
    #[test]
    fn menu_layout_positions() {
        // (content_top) — 0 is the non-letterboxed case; 60 stands in for the black-bar
        // band of a 16:9 stream in a 16:10 window.
        for scale in [1.0, 2.0] {
            for content_top in [0.0, 60.0] {
                let font = chrome_font(&test_font(), scale);
                let geom = menu_layout(&font, 1280, scale, true, false, content_top, false, true);
                let (w, h) = (1280.0, 800.0);
                assert!(geom.button.left >= 0.0 && geom.button.right <= w);
                // Flush to the CONTENT's top edge — attached to it, not near it, and
                // never in the letterbox band above.
                assert_eq!(geom.button.top, content_top);
                // The button's size is pure geometry (a chevron, not text): the base metrics
                // times the scale, exactly.
                assert_eq!(
                    geom.button.width(),
                    (base::MENU_CHEVRON_W + 2.0 * base::MENU_BUTTON_PAD_X) * scale
                );
                assert_eq!(
                    geom.button.height(),
                    (base::MENU_CHEVRON_H + 2.0 * base::MENU_BUTTON_PAD_Y) * scale
                );
                // Top-CENTER, within a pixel of the middle.
                assert!((geom.button.center_x() - w / 2.0).abs() <= 1.0);
                let panel = geom.panel.expect("open");
                assert!(panel.top >= geom.button.bottom());
                assert!(panel.left >= 0.0 && panel.right <= w);
                assert!(panel.bottom <= h);
                // 编码 / 线路 / 统计浮层 / 全屏 / 文件 rows; 4 codec + 2 transport +
                // 2 stats + 1 fullscreen + 2 file chips.
                assert_eq!(geom.labels.len(), 5);
                assert_eq!(geom.chips.len(), 11);
                for (i, (label, _, rect, _)) in geom.chips.iter().enumerate() {
                    assert!(rect.width() > 0.0 && rect.height() > 0.0, "{label} has area");
                    assert!(
                        rect.left >= panel.left
                            && rect.right <= panel.right
                            && rect.top >= panel.top
                            && rect.bottom <= panel.bottom,
                        "{label} inside the panel"
                    );
                    for (_, _, other, _) in geom.chips.iter().skip(i + 1) {
                        let overlaps = rect.left < other.right
                            && other.left < rect.right
                            && rect.top < other.bottom
                            && other.top < rect.bottom;
                        assert!(!overlaps, "{label} overlaps another chip");
                    }
                }
            }
        }
    }

    /// The center of every drawn chip hit-maps back to that chip (and only that one);
    /// the gap between two adjacent chips hits nothing.
    #[test]
    fn menu_layout_hit_mapping() {
        for scale in [1.0, 2.0] {
            let font = chrome_font(&test_font(), scale);
            let geom = menu_layout(&font, 1920, scale, true, false, 0.0, false, true);
            for (label, chip, rect, _) in &geom.chips {
                assert_eq!(
                    menu_chip_at(&geom, rect.center_x(), rect.center_y()),
                    Some(*chip),
                    "chip {label} at scale {scale}"
                );
            }
            // The gap between the codec row's first two chips (same row, so the gap's
            // midpoint can't land on another row's chip either).
            let a = &geom.chips[0].2;
            let b = &geom.chips[1].2;
            assert_eq!(menu_chip_at(&geom, (a.right + b.left) / 2.0, a.center_y()), None);
            // …and a point outside the panel hits nothing.
            let panel = geom.panel.expect("open");
            assert_eq!(menu_chip_at(&geom, panel.left - 10.0, panel.center_y()), None);
        }
    }

    #[test]
    fn menu_tooltip_follows_the_pointer() {
        let font = test_font();
        let geom = menu_layout(&font, 1280, 1.0, true, false, 0.0, false, true);
        let panel = geom.panel.expect("open");
        let mut overlay = SkiaOverlay::new();
        overlay.menu_open = true;
        overlay.menu_geom = Some(geom);

        for (wanted, text) in [
            (MenuChip::FetchFiles, "dianman-outgoing"),
            (MenuChip::Codec(yunhuan_core::quic::CODEC_H264), "低配电脑"),
            (MenuChip::Codec(yunhuan_core::quic::CODEC_AV1), "40系"),
        ] {
            let rect = overlay
                .menu_geom
                .as_ref()
                .and_then(|g| {
                    g.chips
                        .iter()
                        .find(|(_, chip, _, _)| *chip == wanted)
                        .map(|(_, _, rect, _)| *rect)
                })
                .expect("tooltip chip");
            assert!(overlay.handle_pointer(PointerInput::Move {
                x: rect.center_x(),
                y: rect.center_y(),
            }));
            assert_eq!(overlay.menu_tooltip, Some(wanted));
            assert!(menu_tooltip_text(wanted).unwrap().contains(text));
        }
        assert!(!overlay.handle_pointer(PointerInput::Move {
            x: panel.right + 10.0,
            y: panel.center_y(),
        }));
        assert_eq!(overlay.menu_tooltip, None);
    }

    /// The open gesture's click zone: captured-relative (rough aim by the host cursor)
    /// gets the FULL-WIDTH strip at the button's height riding the content's top edge;
    /// a real pointer — and the open panel's close-toggle — get exactly the button.
    #[test]
    fn menu_layout_button_hit_zone() {
        let font = test_font();
        // content_top = 0 (no letterbox): the strip IS the window's top strip.
        let geom = menu_layout(&font, 1280, 1.0, false, true, 0.0, false, true);
        assert_eq!(
            geom.button_hit,
            Rect::from_xywh(0.0, 0.0, 1280.0, geom.button.height()),
            "closed + captured-relative = the whole top strip"
        );
        // Letterboxed: the strip drops onto the content's top edge with the button —
        // the black-bar band above is dead space the host cursor can never enter.
        let geom = menu_layout(&font, 1280, 1.0, false, true, 60.0, false, true);
        assert_eq!(
            geom.button_hit,
            Rect::from_xywh(0.0, 60.0, 1280.0, geom.button.height()),
            "the strip rides the content edge on a letterboxed window"
        );
        let geom = menu_layout(&font, 1280, 1.0, false, false, 0.0, false, true);
        assert_eq!(geom.button_hit, geom.button, "real pointer = just the button");
        let geom = menu_layout(&font, 1280, 1.0, true, true, 0.0, false, true);
        assert_eq!(geom.button_hit, geom.button, "open panel = just the button");
    }

    /// Closed = the button alone; the codec row's identities match the `CODEC_*` bits.
    #[test]
    fn menu_layout_closed_and_codec_bits() {
        let font = test_font();
        let geom = menu_layout(&font, 1280, 1.0, false, false, 0.0, false, true);
        assert!(geom.panel.is_none());
        assert!(geom.chips.is_empty());

        let geom = menu_layout(&font, 1280, 1.0, true, false, 0.0, false, true);
        use yunhuan_core::quic::{CODEC_AV1, CODEC_H264, CODEC_HEVC};
        let codecs: Vec<u8> = geom.chips[..4]
            .iter()
            .map(|(_, chip, _, _)| match chip {
                MenuChip::Codec(bit) => *bit,
                other => panic!("the first four chips are the codec row, got {other:?}"),
            })
            .collect();
        // PyroWave is no longer a chip (the menu dropped it); HEVC shows as H.265.
        assert_eq!(codecs, vec![0, CODEC_H264, CODEC_HEVC, CODEC_AV1]);
        // The last chip is the fullscreen toggle; its label reads as the action it
        // performs, flipping with the window's state.
        assert_eq!(geom.chips[8].0, "进入全屏");
        assert_eq!(geom.chips[8].1, MenuChip::Fullscreen);
        let geom = menu_layout(&font, 1280, 1.0, true, false, 0.0, true, true);
        assert_eq!(geom.chips[8].0, "退出全屏");
        assert_eq!(geom.chips[8].1, MenuChip::Fullscreen);
    }

    /// The 线路 row: 直连 always hits; 中继 only with a known relay — without one it is
    /// draw-only (disabled, and `menu_chip_at` sees through it).
    #[test]
    fn transport_chip_disabled_without_a_relay() {
        let font = chrome_font(&test_font(), 1.0);
        let find = |geom: &MenuGeom, want: MenuChip| -> (MenuChip, skia_safe::Rect, bool) {
            let (_, chip, rect, enabled) = geom
                .chips
                .iter()
                .find(|(_, chip, _, _)| *chip == want)
                .expect("the chip exists");
            (*chip, *rect, *enabled)
        };
        // Relay known: both chips hit.
        let geom = menu_layout(&font, 1280, 1.0, true, false, 0.0, false, true);
        for want in [MenuChip::Transport(false), MenuChip::Transport(true)] {
            let (_, rect, enabled) = find(&geom, want);
            assert!(enabled);
            assert_eq!(menu_chip_at(&geom, rect.center_x(), rect.center_y()), Some(want));
        }
        // No relay: 中继 is disabled (drawn, never hit); 直连 keeps working.
        let geom = menu_layout(&font, 1280, 1.0, true, false, 0.0, false, false);
        let (_, rect, enabled) = find(&geom, MenuChip::Transport(true));
        assert!(!enabled);
        assert_eq!(menu_chip_at(&geom, rect.center_x(), rect.center_y()), None);
        let (_, rect, enabled) = find(&geom, MenuChip::Transport(false));
        assert!(enabled);
        assert_eq!(
            menu_chip_at(&geom, rect.center_x(), rect.center_y()),
            Some(MenuChip::Transport(false))
        );
    }
}
