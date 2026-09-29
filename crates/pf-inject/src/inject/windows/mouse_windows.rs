//! Resident virtual HID mouse on Windows via the UMDF minidriver (`packaging/windows/drivers/pf-mouse`).
//!
//! **Why**: with no pointing device attached (a headless streaming box — no dongle), win32k reports
//! the cursor as absent (`GetSystemMetrics(SM_MOUSEPRESENT)` = 0) and DWM never composites a cursor
//! into the pf-vdisplay frame — the streamed desktop has an invisible pointer even though
//! `SendInput` moves it. Keeping ONE virtual HID mouse devnode alive for the host's lifetime makes
//! Windows always consider a pointer present and draw the cursor — the Sunshine/Parsec-class fix,
//! with zero client changes. Injection stays [`super::sendinput`]; the report path here is
//! exercised by `punktfunk-host vmouse-spike` (on-glass validation) and is the future
//! higher-fidelity injection route.
//!
//! Transport is the **sealed pad channel** verbatim ([`PadChannel`],
//! `design/gamepad-channel-sealing.md`): an unnamed 64-B `MouseShm` DATA section the host
//! duplicates into the driver's WUDFHost, bootstrapped via the named `Global\pfmouse-boot-0`
//! mailbox. The devnode is `SwDeviceCreate`'d like a pad but held for the PROCESS lifetime (the
//! [`ensure_resident`] thread never drops it), so the pointer survives across sessions; it
//! disappears with the host service, which is exactly when nobody is streaming.

use super::brand_stamp::{stamp_driver_class_brand, stamp_registry_brand};
use super::dualsense_windows::{create_swdevice, set_swdevice_name, SwDeviceProfile};
use super::gamepad_raii::{DriverAttach, PadChannel, ProofTransport};
use anyhow::Result;
use pf_driver_proto::mouse::{
    input_report, input_report_relative, mouse_boot_name, MouseShm, MOUSE_MAGIC, MOUSE_REPORT_LEN,
};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::POINT;
use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;

const SHM_SIZE: usize = core::mem::size_of::<MouseShm>();
const OFF_IN_SEQ: usize = core::mem::offset_of!(MouseShm, in_seq);
const OFF_REPORT: usize = core::mem::offset_of!(MouseShm, report);
const OFF_DRIVER_PROTO: usize = core::mem::offset_of!(MouseShm, driver_proto);
const OFF_DRIVER_HEARTBEAT: usize = core::mem::offset_of!(MouseShm, driver_heartbeat);
const OFF_PAD_INDEX: usize = core::mem::offset_of!(MouseShm, pad_index);

/// The one resident virtual mouse: the `SwDeviceCreate`'d `pf_mouse_0` devnode (the pf-mouse HID
/// minidriver loads on it → Windows counts a pointer present) plus the sealed shared-memory
/// channel. Dropping it removes the devnode — [`ensure_resident`] therefore never drops it.
pub struct VirtualMouse {
    /// Devnode RAII (`SwDeviceClose` on drop). `None` falls back to an out-of-band devnode.
    _sw: Option<super::gamepad_raii::SwDevice>,
    channel: PadChannel,
    attach: DriverAttach,
    /// The devnode's instance id (`SWD\PUNKTFUNK\PF_MOUSE_0`) — kept for the one-shot class-key
    /// brand stamp, which can only run once the driver BINDS (the `Driver` value doesn't exist
    /// before that).
    instance_id: Option<String>,
    /// Whether the driver class key (ProviderName/DriverDesc — the "驱动程序" tab's 提供商) has
    /// been rebranded this process. One-shot per open.
    provider_stamped: bool,
    /// The button mask carried in EVERY report (absolute and relative personality alike) — the
    /// session-injection button state, so a position/wheel report never releases a held button.
    buttons: u8,
    /// Last observed driver heartbeat + when it last advanced — the stall detector (a wedged
    /// WUDFHost must flip MOUSE_READY off so injection falls back to SendInput).
    last_heartbeat: u32,
    heartbeat_advanced_at: Instant,
    stall_warned: bool,
    seq: u32,
}

impl VirtualMouse {
    /// Create the sealed channel (unnamed DATA section + `Global\pfmouse-boot-0` mailbox), stamp
    /// the index + the magic LAST, then spawn the devnode and eagerly deliver the DATA handle.
    pub fn open() -> Result<VirtualMouse> {
        let boot_name = mouse_boot_name(0);
        let mut channel = PadChannel::create(boot_name.clone(), SHM_SIZE)?;
        let base = channel.data_base();
        // SAFETY: base points at SHM_SIZE writable bytes; the OFF_* offsets are in range. Index
        // first, magic LAST — the same publish order the pads use.
        unsafe {
            std::ptr::write_unaligned(base.add(OFF_PAD_INDEX) as *mut u32, 0u32);
            std::ptr::write_unaligned(base as *mut u32, MOUSE_MAGIC);
        }
        let (hsw, instance_id) = match create_swdevice(&SwDeviceProfile {
            instance: "pf_mouse_0",
            container_tag: 0x5046_4D4F, // "PFMO" — never grouped with a pad's container
            container_index: 0,
            hwid: "pf_mouse",
            // An obviously-virtual identity (PF:MO). The synthesized USB bus tokens are inert for
            // a mouse (nothing fingerprints them); reusing the shared profile keeps one code path.
            usb_vid_pid: "VID_5046&PID_4D4F",
            usb_mi: None,
            description: "Yunhuan Virtual Mouse",
        }) {
            Ok((h, i)) => (Some(h), i),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "SwDeviceCreate failed; falling back to an out-of-band pf_mouse devnode");
                (None, None)
            }
        };
        // SwDeviceCreate REVIVES an existing devnode with its stored properties (see
        // set_swdevice_name), so a pre-existing pf_mouse_0 keeps the old name no matter what
        // description we just passed — re-stamp both name properties unconditionally, and write
        // the FriendlyName + Mfg straight into the devnode's Enum key as well: the registry
        // property store is what Device Manager actually reads, and a revived node's in-memory
        // properties (set by an OLD build's SwDeviceCreate) may not take the API update at all.
        if let Some(h) = hsw {
            set_swdevice_name(h, "Yunhuan Virtual Mouse");
        }
        if let Some(id) = instance_id.as_deref() {
            stamp_registry_brand(id, "Yunhuan Virtual Mouse");
        }
        // The DATA section goes to whoever THIS devnode says is serving it — not to whatever pid
        // the LocalService-writable mailbox names (security-review 2026-07-28).
        channel.bind_devnode(0, instance_id.clone(), ProofTransport::HidSerialString);
        let _sw = hsw.map(super::gamepad_raii::SwDevice::new);
        channel.deliver_eager(Duration::from_millis(1500));
        Ok(VirtualMouse {
            _sw,
            channel,
            attach: DriverAttach::new(
                "pf_mouse",
                "pf_mouse.inf",
                "C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Temp\\pfmouse-driver.log",
                boot_name,
                instance_id.clone(),
            ),
            instance_id,
            provider_stamped: false,
            buttons: 0,
            last_heartbeat: 0,
            heartbeat_advanced_at: Instant::now(),
            stall_warned: false,
            seq: 0,
        })
    }

    /// Publish one 8-byte report and bump `in_seq` (Release LAST) — the driver's timer completes a
    /// pended `READ_REPORT` with it. The bytes go BEFORE the seq so the driver's Acquire load of
    /// `in_seq` observes the matching report.
    fn publish_report(&mut self, r: &[u8; MOUSE_REPORT_LEN]) {
        self.seq = self.seq.wrapping_add(1).max(1); // never publish seq 0 (= "nothing yet")
        let base = self.channel.data_base();
        // SAFETY: base points at SHM_SIZE bytes; the report slot is OFF_REPORT..+8 and OFF_IN_SEQ
        // (== 4) is 4-aligned off the page-aligned base, so the AtomicU32 view is valid. The report
        // bytes are published BEFORE the seq (Release) — the driver's Acquire load of `in_seq`
        // therefore observes the matching report.
        unsafe {
            std::ptr::copy_nonoverlapping(r.as_ptr(), base.add(OFF_REPORT), r.len());
            (*(base.add(OFF_IN_SEQ) as *const AtomicU32)).store(self.seq, Ordering::Release);
        }
    }

    /// Publish an ABSOLUTE input report (id 0x01: 5-bit buttons, absolute 15-bit x/y, wheel/pan).
    pub fn send_report(&mut self, buttons: u8, x: u16, y: u16, wheel: i8, pan: i8) {
        let r = input_report(buttons, x, y, wheel, pan);
        self.publish_report(&r);
    }

    /// One injection command from the injector thread (the driver-level session mouse route).
    fn apply_inject(&mut self, cmd: MouseCmd) {
        match cmd {
            // Button state rides the RELATIVE personality with zero deltas — button changes never
            // move the cursor, and every report carries the current mask so the two personalities
            // can never disagree about which buttons are down.
            MouseCmd::Buttons(mask) => {
                self.buttons = mask & 0x1F;
                let r = input_report_relative(self.buttons, 0, 0, 0, 0);
                self.publish_report(&r);
            }
            MouseCmd::Relative { dx, dy } => {
                let r = input_report_relative(self.buttons, dx, dy, 0, 0);
                self.publish_report(&r);
            }
            MouseCmd::Absolute { x, y } => {
                let r = input_report(self.buttons, x, y, 0, 0);
                self.publish_report(&r);
            }
            MouseCmd::Wheel { wheel, pan } => {
                let r = input_report_relative(self.buttons, 0, 0, wheel, pan);
                self.publish_report(&r);
            }
            // The driver-side half of a route switch away from the driver: release everything.
            MouseCmd::ReleaseAllButtons => {
                self.buttons = 0;
                let r = input_report_relative(0, 0, 0, 0, 0);
                self.publish_report(&r);
            }
        }
    }

    /// One service tick: pump the sealed-channel delivery and feed the driver-attach health
    /// watcher (the driver's 8 ms timer stamps `driver_proto` while it has the section mapped).
    pub fn service(&mut self) {
        self.channel.pump();
        self.attach.observe(self.driver_proto());
        // One-shot: once the driver is actually BOUND (its timer stamps driver_proto), the
        // devnode's `Driver` value exists and the class key's ProviderName/DriverDesc (the
        // "驱动程序" tab) can be rebranded. A failure warns inside and is retried on the next
        // process start, not every tick.
        if !self.provider_stamped && self.driver_proto() != 0 {
            if let Some(id) = self.instance_id.as_deref() {
                stamp_driver_class_brand(id, "Yunhuan Virtual Mouse");
            }
            self.provider_stamped = true;
        }
    }

    fn driver_proto(&self) -> u32 {
        // SAFETY: base points at SHM_SIZE bytes; OFF_DRIVER_PROTO is in range.
        unsafe {
            std::ptr::read_unaligned(self.channel.data_base().add(OFF_DRIVER_PROTO) as *const u32)
        }
    }

    fn driver_heartbeat(&self) -> u32 {
        // SAFETY: base points at SHM_SIZE bytes; OFF_DRIVER_HEARTBEAT is in range.
        unsafe {
            std::ptr::read_unaligned(
                self.channel.data_base().add(OFF_DRIVER_HEARTBEAT) as *const u32
            )
        }
    }
}


/// One pending compose-kick aim, desktop coordinates: the target display's rect plus the
/// virtual-desktop bounds to normalize against (both from CCD, so they describe the CONSOLE's
/// layout whatever session this process is in). Newest-wins single slot — kicks are idempotent
/// damage nudges, queueing them would only multiply pointer blips.
struct KickAim {
    rect: (i32, i32, i32, i32),
    bounds: (i32, i32, i32, i32),
}

struct KickSlot {
    slot: Mutex<Option<KickAim>>,
    wake: Condvar,
}

static KICK: KickSlot = KickSlot {
    slot: Mutex::new(None),
    wake: Condvar::new(),
};

/// True while the keeper's mouse is open AND the pf-mouse driver is attached AND its heartbeat
/// still advances — the only state in which reports actually reach win32k. Gates BOTH the compose
/// kick and the session-injection route (`sendinput.rs`'s mouse fallback).
static MOUSE_READY: AtomicBool = AtomicBool::new(false);

/// One mouse-injection command from the injector thread to the keeper. Order is the mpsc order —
/// the route switch's flush (`ReleaseAllButtons`) interleaves correctly with the event stream.
enum MouseCmd {
    /// Set the button mask (bit0=left … bit4=X2), published as a zero-delta relative report.
    Buttons(u8),
    /// Capture-mode relative movement (i16 per report; the caller splits larger deltas).
    Relative { dx: i16, dy: i16 },
    /// Desktop-mode absolute placement, 0..=`MOUSE_ABS_MAX` over the virtual desktop.
    Absolute { x: u16, y: u16 },
    /// Wheel detents (vertical positive=up) / AC-pan detents (positive=right).
    Wheel { wheel: i8, pan: i8 },
    /// Publish buttons=0 (the driver-side half of a route switch away from the driver).
    ReleaseAllButtons,
}

static MS_TX: OnceLock<Sender<MouseCmd>> = OnceLock::new();

/// Is the driver-level mouse currently usable for session injection? The injector checks this per
/// event; `false` means the SendInput fallback serves the event.
pub(crate) fn mouse_inject_ready() -> bool {
    MOUSE_READY.load(Ordering::Relaxed)
}

/// Queue one injection command. `false` = the driver path is unavailable (not ready, or the
/// keeper is gone) and the caller MUST serve this event via `SendInput` instead.
fn enqueue(cmd: MouseCmd) -> bool {
    if !mouse_inject_ready() {
        return false;
    }
    let Some(tx) = MS_TX.get() else { return false };
    tx.send(cmd).is_ok()
}

/// Set the held-button mask on the driver mouse (bit0=left … bit4=X2 — a button CHANGE, not a
/// delta: the whole mask travels in every report).
pub(crate) fn inject_buttons(mask: u8) -> bool {
    enqueue(MouseCmd::Buttons(mask))
}

/// One relative movement report (capture mode / FPS raw input).
pub(crate) fn inject_relative(dx: i16, dy: i16) -> bool {
    enqueue(MouseCmd::Relative { dx, dy })
}

/// One absolute placement report, 0..=32767 over the virtual desktop (desktop mode).
pub(crate) fn inject_absolute(x: u16, y: u16) -> bool {
    enqueue(MouseCmd::Absolute { x, y })
}

/// Wheel detents (positive=up) / AC-pan detents (positive=right).
pub(crate) fn inject_wheel(wheel: i8, pan: i8) -> bool {
    enqueue(MouseCmd::Wheel { wheel, pan })
}

/// Release every button through the driver (best-effort) — the driver-side half of a route switch
/// away from the driver. No-op when the keeper is gone (a dead keeper means the devnode is gone
/// too, and Windows releases a removed mouse's buttons itself).
pub(crate) fn release_all_buttons_driver() {
    if let Some(tx) = MS_TX.get() {
        let _ = tx.send(MouseCmd::ReleaseAllButtons);
    }
}

/// Request a pointer jiggle on the given display through the resident virtual mouse — the
/// COMPOSE KICK's reliable arm. A report from a HID device is REAL input to win32k: it wakes a
/// powered-off display subsystem (lid-closed / display idle-off / modern standby), resets idle
/// timers, counts as user presence, and is delivered regardless of the calling process's session
/// or the active desktop — every condition under which the `SendInput` kick is silently impotent
/// (wrong session → wrong input queue; secure desktop → blocked; display-off → nothing to
/// damage). Asynchronous: the keeper thread (which owns the one process-wide mouse) executes it
/// within its tick. Returns `false` when the resident mouse isn't up (opted out, driver not
/// installed, not yet attached) — the caller falls back to `SendInput`.
pub(crate) fn hid_kick(rect: (i32, i32, i32, i32), bounds: (i32, i32, i32, i32)) -> bool {
    if !MOUSE_READY.load(Ordering::Relaxed) {
        return false;
    }
    *KICK.slot.lock().unwrap() = Some(KickAim { rect, bounds });
    KICK.wake.notify_one();
    true
}

/// Execute one compose kick on the keeper thread: park the pointer at the target rect's center,
/// dwell one composition interval, wiggle ~2 px, then put it back where it was. Every report is
/// device-level input (see [`hid_kick`]). The dwell is load-bearing (the Stage-W3 on-glass
/// finding, same as the SendInput jump path): DWM samples the cursor position at the next vsync
/// tick, so a sub-tick round trip composes nothing. The gaps also respect the driver's 8 ms
/// report timer — back-to-back writes into the single report slot would coalesce.
///
/// The restore is best-effort via `GetCursorPos`: in a wrong-session host it describes the wrong
/// session's pointer, so the console pointer is instead left near the target's center — which is
/// the streamed display, exactly where the pointer is about to be useful.
fn perform_kick(m: &mut VirtualMouse, aim: KickAim) {
    let (bx, by, bw, bh) = aim.bounds;
    if bw <= 0 || bh <= 0 {
        return;
    }
    // Field-log which kick arm fired (the SendInput arm logs in kick_dwm_compose) — a lid-closed
    // repro should show this line followed by the driver's first acquired frame.
    tracing::debug!(
        rect = ?aim.rect,
        bounds = ?aim.bounds,
        "HID compose kick — parking the pointer on the target display (display wake + damage)"
    );
    let map = |px: i32, py: i32| -> (u16, u16) {
        let nx = ((px - bx).clamp(0, bw - 1) as i64 * 0x7FFF) / i64::from(bw - 1).max(1);
        let ny = ((py - by).clamp(0, bh - 1) as i64 * 0x7FFF) / i64::from(bh - 1).max(1);
        (nx as u16, ny as u16)
    };
    let mut p = POINT::default();
    // SAFETY: plain FFI; `p` is a valid out-param for this synchronous call.
    let orig = unsafe { GetCursorPos(&mut p) }
        .is_ok()
        .then_some((p.x, p.y));
    let (rx, ry, rw, rh) = aim.rect;
    let (cx, cy) = map(rx + rw / 2, ry + rh / 2);
    // ~2 desktop pixels in HID units, at least 1 — the wiggle must actually move the pointer.
    let dx = ((2 * 0x7FFF) / bw.max(1)).max(1) as u16;
    m.send_report(m.buttons, cx, cy, 0, 0);
    std::thread::sleep(Duration::from_millis(35));
    m.send_report(m.buttons, cx.saturating_add(dx).min(0x7FFF), cy, 0, 0);
    std::thread::sleep(Duration::from_millis(35));
    match orig {
        Some((ox, oy)) => {
            let (ox, oy) = map(ox, oy);
            m.send_report(m.buttons, ox, oy, 0, 0);
        }
        None => m.send_report(m.buttons, cx, cy, 0, 0),
    }
}

/// Make sure the resident virtual mouse exists (idempotent, best-effort). Called whenever an
/// [`InjectorService`](crate::InjectorService) starts — multiple services (native +
/// GameStream) share the ONE process-wide mouse, guarded here. Spawns a keeper thread that owns
/// the devnode for the process lifetime and pumps the channel at a slow tick (delivery is eager at
/// open; the pump only handles a late WUDFHost + feeds the attach diagnostics).
///
/// `YUNHUAN_NO_VIRTUAL_MOUSE=1` opts out (diagnostics, or an operator who objects to a virtual
/// pointer device).
pub(crate) fn ensure_resident() {
    use std::sync::OnceLock;
    static STARTED: OnceLock<()> = OnceLock::new();
    STARTED.get_or_init(|| {
        if std::env::var_os("YUNHUAN_NO_VIRTUAL_MOUSE").is_some_and(|v| v != "0") {
            tracing::info!(
                "virtual HID mouse disabled (YUNHUAN_NO_VIRTUAL_MOUSE) — with no physical \
                 pointer attached, Windows will not draw a cursor into the stream"
            );
            return;
        }
        // Hand the capture crate its HID compose-kick hook (the one-way-edge inversion: pf-capture
        // never reaches back into inject). Registered exactly when the resident mouse is being
        // brought up; until the driver actually attaches, `hid_kick` reports not-ready and the
        // kick falls back to SendInput.
        let _ = pf_capture::HID_COMPOSE_KICK.set(hid_kick);
        if let Err(e) = std::thread::Builder::new()
            .name("punktfunk-vmouse".into())
            .spawn(keeper_thread)
        {
            tracing::warn!(error = %e, "virtual-mouse keeper thread spawn failed");
        }
    });
}

/// Open-with-retry, then hold + pump forever. Open only realistically fails on a mailbox squat
/// (another punktfunk-host instance) — retry slowly; a missing/failed DRIVER is not an open
/// failure (the devnode exists but nothing binds), which [`DriverAttach`] diagnoses via the pump.
/// The 5 ms `recv_timeout` doubles as the service tick: below the driver's own 8 ms report floor,
/// so injection commands add no perceptible latency (the previous 250 ms condvar tick predates
/// session injection). Readiness ([`MOUSE_READY`]) requires BOTH an attached driver and a live
/// heartbeat — a wedged WUDFHost flips it off so the injector falls back to SendInput with the
/// route-switch flush protecting held buttons.
fn keeper_thread() {
    let (tx, rx) = std::sync::mpsc::channel::<MouseCmd>();
    if MS_TX.set(tx).is_err() {
        return; // a second keeper must never own the singleton channel
    }
    loop {
        match VirtualMouse::open() {
            Ok(mut m) => {
                tracing::info!(
                    "resident virtual HID mouse created (pf_mouse — keeps SM_MOUSEPRESENT true \
                     and carries the driver-level session mouse injection route)"
                );
                loop {
                    match rx.recv_timeout(Duration::from_millis(5)) {
                        Ok(cmd) => m.apply_inject(cmd),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return, // host is shutting down
                    }
                    m.service();
                    // Readiness = driver attached AND heartbeat advancing.
                    let hb = m.driver_heartbeat();
                    if hb != m.last_heartbeat {
                        m.last_heartbeat = hb;
                        m.heartbeat_advanced_at = Instant::now();
                    }
                    let alive = m.driver_proto() != 0
                        && m.heartbeat_advanced_at.elapsed() < Duration::from_secs(2);
                    let was = MOUSE_READY.swap(alive, Ordering::Relaxed);
                    if was && !alive && !m.stall_warned {
                        m.stall_warned = true;
                        tracing::warn!(
                            "virtual mouse driver heartbeat stalled — mouse injection falls back \
                             to SendInput"
                        );
                    }
                    if !was && alive {
                        m.stall_warned = false;
                    }
                    // At most one pending compose kick per tick (see hid_kick).
                    let aim = KICK.slot.lock().unwrap().take();
                    if let Some(aim) = aim {
                        if m.driver_proto() != 0 {
                            perform_kick(&mut m, aim);
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %format!("{e:#}"),
                    "virtual HID mouse open failed — retrying in 60s (headless hosts stream an \
                     invisible cursor until it exists)"
                );
                std::thread::sleep(Duration::from_secs(60));
            }
        }
    }
}

/// `vmouse-spike` (dev validation): hold the virtual mouse and drive the REAL cursor through the
/// HID report path — proves the full chain (SwDeviceCreate → INF bind → mshidumdf → mouhid →
/// win32k) on-glass. Run with the host service STOPPED (the resident mouse owns the mailbox name
/// otherwise). Verify while it holds: `Get-PnpDevice` shows the pf_mouse devnode + a HID child,
/// `GetSystemMetrics(SM_MOUSEPRESENT)` = 1 with no physical mouse, and the cursor sweeps a
/// horizontal line mid-screen.
pub fn spike_hold(secs: u64) -> Result<()> {
    let mut m = VirtualMouse::open()?;
    println!("virtual HID mouse devnode up (5046:4D4F) — waiting for the driver to attach…");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while m.driver_proto() == 0 && std::time::Instant::now() < deadline {
        m.service();
        std::thread::sleep(Duration::from_millis(50));
    }
    if m.driver_proto() == 0 {
        println!(
            "driver never attached (10s). Install it: punktfunk-host.exe driver install --gamepad \
             --dir <stage>  (pf_mouse.inf ships with the gamepad drivers); see the WARN above."
        );
    } else {
        println!(
            "driver attached (proto {}). Sweeping the cursor for {secs}s — watch the glass: the \
             pointer should glide left↔right across mid-screen; wheel ticks every second.",
            m.driver_proto()
        );
    }
    let t0 = std::time::Instant::now();
    let mut i: u64 = 0;
    let beat_before = m.driver_heartbeat();
    while t0.elapsed() < Duration::from_secs(secs) {
        // Triangle-wave X sweep over the middle 3/4 of the axis, fixed mid-screen Y; one wheel
        // tick per second so scroll delivery is visible too.
        let phase = (i % 240) as i32; // 240 steps × 16 ms ≈ 4 s per round trip
        let tri = if phase < 120 { phase } else { 240 - phase };
        let x = 4096 + (tri as u32 * (24576 / 120)) as u16;
        let wheel: i8 = if i % 60 == 0 { 1 } else { 0 };
        m.send_report(0, x, 0x4000, wheel, 0);
        m.service();
        i += 1;
        std::thread::sleep(Duration::from_millis(16));
    }
    let beat = m.driver_heartbeat();
    println!(
        "vmouse-spike: done (driver heartbeat advanced {} ticks — {}). Devnode removed on exit.",
        beat.wrapping_sub(beat_before),
        if beat != beat_before {
            "driver alive"
        } else {
            "driver NOT ticking"
        }
    );
    Ok(())
}

/// **Channel-proof probe** — settles, on a real box, the one thing the design could not settle by
/// reading: which HID IOCTL hidclass actually forwards to a UMDF HID minidriver.
///
/// The pad channel hands a pad's whole input surface to whichever process the DEVNODE names
/// (`pf_driver_proto::gamepad::ChannelProof`), because the bootstrap mailbox is writable by
/// LocalService and therefore cannot be trusted to name it (security-review 2026-07-28). For the two
/// HID minidrivers that answer travels as a HID string, and both `HidD_GetIndexedString` and a
/// direct arbitrary-index `IOCTL_HID_GET_STRING` are wired up so only one of them has to work. This
/// prints which one did.
///
/// Self-contained: it spins up its OWN throwaway `pf_mouse_probe` devnode at pad index 9, so it can
/// run alongside a live host without touching the resident mouse (index 0) or its mailbox, and the
/// devnode disappears when the command exits. Needs the pf_mouse driver installed
/// (`punktfunk-host.exe driver install --gamepad`).
pub fn channel_proof_probe() -> Result<()> {
    use crate::channel_proof::{self, ProofTransport};

    /// A pad index no real pad uses, so the proof's index check is actually exercised and the
    /// probe can never be confused with the resident mouse at 0.
    const PROBE_INDEX: u8 = 9;

    println!("creating a throwaway pf_mouse devnode (pad index {PROBE_INDEX})…");
    let (hsw, instance_id) = create_swdevice(&SwDeviceProfile {
        instance: "pf_mouse_probe",
        container_tag: 0x5046_4D4F, // "PFMO"
        container_index: PROBE_INDEX,
        hwid: "pf_mouse",
        usb_vid_pid: "VID_5046&PID_4D4F",
        usb_mi: None,
        description: "Yunhuan Virtual Mouse (channel-proof probe)",
    })?;
    // Same revive-stale-properties caveat as the resident mouse: re-stamp the name.
    set_swdevice_name(hsw, "Yunhuan Virtual Mouse (channel-proof probe)");
    let _sw = super::gamepad_raii::SwDevice::new(hsw);
    let Some(instance_id) = instance_id else {
        anyhow::bail!("SwDeviceCreate reported no instance id — cannot look the devnode up");
    };
    stamp_registry_brand(&instance_id, "Yunhuan Virtual Mouse (channel-proof probe)");

    // PnP has to start the driver and hidclass has to publish the collection interface; both happen
    // in tens of milliseconds, but poll rather than sleep a fixed amount so a slow box still reports.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let report = loop {
        let r = channel_proof::diagnose(
            &instance_id,
            ProofTransport::HidSerialString,
            PROBE_INDEX as u32,
        );
        if r.contains("ChannelProof") || std::time::Instant::now() >= deadline {
            break r;
        }
        std::thread::sleep(Duration::from_millis(250));
    };
    println!("\n{report}");

    match channel_proof::probe_pid(
        &instance_id,
        ProofTransport::HidSerialString,
        PROBE_INDEX as u32,
    ) {
        Ok(pid) => println!(
            "RESULT: the devnode proved its driver is pid {pid} — the HID channel proof WORKS on \
             this build of Windows, so the pad channel never has to trust the mailbox."
        ),
        Err(e) => println!(
            "RESULT: no usable channel proof ({e:#}).\n\
             If BOTH HID lines above say \"call failed\", hidclass on this build forwards neither \
             IOCTL to a UMDF minidriver and the HID pads/mouse need a different transport (the \
             xusb leg is unaffected — it owns its own device interface). If one says \"answered, \
             but not a proof\", an OLD pf_mouse driver is installed: reinstall with\n\
             \x20  punktfunk-host.exe driver install --gamepad"
        ),
    }
    Ok(())
}
