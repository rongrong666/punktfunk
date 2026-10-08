//! Resident virtual HID mouse + keyboard via the UMDF minidriver
//! (`packaging/windows/drivers/pf-mouse`).
//!
//! With no pointing device, win32k reports `SM_MOUSEPRESENT` = 0 and DWM never composites a
//! cursor into the pf-vdisplay frame. One `pf_mouse_0` devnode for the host process lifetime
//! makes Windows draw it. The host also sends its mouse and keyboard input through the same
//! device ([`with_hid`]): a HID report reaches raw input with a device handle and no injected
//! flag, which kernel anti-cheat requires (the upstream v0.43.1 unified-device design this file
//! ports). `SendInput` stays the fallback for what the device cannot carry (text, touch,
//! off-primary absolute points, a stale/legacy driver).
//!
//! Transport is the sealed pad channel ([`PadChannel`], `design/gamepad-channel-sealing.md`):
//! the unnamed `MouseShm` duplicated into WUDFHost, bootstrapped via `Global\pfmouse-boot-0`.
//! Reports travel in order through [`MouseShm::ring`]; a write to the vendor doorbell collection
//! makes the driver drain it at once (the 8 ms timer backs that up). [`ensure_resident`] never
//! drops the devnode; it dies with the host service.

use super::brand_stamp::{stamp_driver_class_brand, stamp_registry_brand};
use super::dualsense_windows::{create_swdevice, set_swdevice_name, SwDeviceProfile};
use super::gamepad_raii::{DriverAttach, PadChannel, ProofTransport};
use anyhow::{Context, Result};
use pf_driver_proto::mouse::{
    abs_report, keyboard_report, mouse_boot_name, relative_report, ring_slot_off, MouseShm,
    DOORBELL_REPORT_ID, DOORBELL_USAGE_PAGE, KEYBOARD_BITMAP_LEN, MOUSE_FEATURE_RING, MOUSE_MAGIC,
    MOUSE_RING_LEN,
};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};

const SHM_SIZE: usize = core::mem::size_of::<MouseShm>();
const OFF_DRIVER_PROTO: usize = core::mem::offset_of!(MouseShm, driver_proto);
const OFF_DRIVER_HEARTBEAT: usize = core::mem::offset_of!(MouseShm, driver_heartbeat);
const OFF_PAD_INDEX: usize = core::mem::offset_of!(MouseShm, pad_index);
const OFF_MAGIC: usize = core::mem::offset_of!(MouseShm, magic);
const OFF_FEATURES: usize = core::mem::offset_of!(MouseShm, driver_features);
const OFF_RING_HEAD: usize = core::mem::offset_of!(MouseShm, ring_head);
const OFF_RING_TAIL: usize = core::mem::offset_of!(MouseShm, ring_tail);
const OFF_WHEEL_COUNTS: usize = core::mem::offset_of!(MouseShm, wheel_counts);
const OFF_PAN_COUNTS: usize = core::mem::offset_of!(MouseShm, pan_counts);

const GENERIC_WRITE: u32 = 0x4000_0000;
/// The driver's timer stamps the heartbeat every 8–16 ms; a second without one means it stopped
/// taking reports.
const DRIVER_STALE: Duration = Duration::from_secs(1);
/// Between doorbell lookups while hidclass has not published the collection yet.
const DOORBELL_RETRY: Duration = Duration::from_secs(1);
/// `YUNHUAN_HID_INPUT=0` keeps every event on `SendInput` (upstream's `PUNKTFUNK_HID_INPUT`,
/// bridged onto the legacy name by the env-prefix migration).
const HID_INPUT_ENV: &str = "YUNHUAN_HID_INPUT";

// ── shm view helpers over the channel's mapped base (the section is page-aligned) ──────────────

/// Read a u32 at `off` in the DATA section with the given ordering. `base` is the page-aligned
/// mapping base (`PadChannel::data_base`), so any in-struct offset is 4-aligned.
fn shm_load(base: *const u8, off: usize, order: Ordering) -> u32 {
    // SAFETY: the view is `SHM_SIZE` bytes; `off` is a pinned MouseShm offset, 4-aligned and in
    // range, so the AtomicU32 view is valid.
    unsafe { (*(base.add(off) as *const AtomicU32)).load(order) }
}

/// Store a u32 at `off` with the given ordering.
fn shm_store(base: *mut u8, off: usize, v: u32, order: Ordering) {
    // SAFETY: as `shm_load`.
    unsafe { (*(base.add(off) as *const AtomicU32)).store(v, order) }
}

/// Copy `src` into the section at `off`.
fn shm_write(base: *mut u8, off: usize, src: &[u8]) {
    // SAFETY: `off..off+src.len()` is within the section (ring slots are pre-bounded).
    unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), base.add(off), src.len()) }
}

/// Process-lifetime `pf_mouse_0` plus sealed `MouseShm`. Dropping it removes the device.
pub struct VirtualMouse {
    /// Devnode RAII (`SwDeviceClose` on drop). `None` falls back to an out-of-band devnode.
    _sw: Option<super::gamepad_raii::SwDevice>,
    channel: PadChannel,
    attach: DriverAttach,
    /// The devnode the doorbell collection hangs off. `None` on the out-of-band path.
    instance_id: Option<String>,
    /// Whether the driver class key (ProviderName/DriverDesc) has been rebranded — one-shot per
    /// open, once the driver BINDS (the `Driver` value doesn't exist before that).
    provider_stamped: bool,
    /// Console host with HID input allowed (`YUNHUAN_HID_INPUT` not `0`).
    route_input: bool,
    /// Write handle on the doorbell collection; `None` until hidclass publishes it.
    doorbell: Option<OwnedHandle>,
    doorbell_next_try: Instant,
    /// Heartbeat last seen, and when it last moved.
    beat: (u32, Instant),
    /// Whether the last [`Self::ready`] said yes, to log each change once.
    was_ready: bool,
    full_warned: bool,
    /// What the device reports held, in HID button order (primary, secondary, middle, X1, X2).
    buttons: u8,
    keys: [u8; KEYBOARD_BITMAP_LEN],
    /// Wheel and pan motion below one count, in 1/120 counts.
    wheel_rem: [i64; 2],
}

// SAFETY: the non-`Send` parts are the mapped section view pointer and the `HSWDEVICE` handle.
// Both are process-wide, not thread-affine, and every access goes through `RESIDENT`'s mutex or
// the one thread that owns a spike's instance.
unsafe impl Send for VirtualMouse {}

impl VirtualMouse {
    /// Unnamed DATA + `Global\pfmouse-boot-0`, stamp the index + the magic LAST, then spawn the
    /// devnode and eagerly deliver the DATA handle (the exact bring-up order the pads use).
    pub fn open() -> Result<VirtualMouse> {
        let boot_name = mouse_boot_name(0);
        let mut channel = PadChannel::create(boot_name.clone(), SHM_SIZE)?;
        let base = channel.data_base();
        // SAFETY: base points at SHM_SIZE writable bytes; the offsets are pinned MouseShm fields.
        // Index first, magic LAST — the same publish order the pads use.
        unsafe {
            std::ptr::write_unaligned(base.add(OFF_PAD_INDEX) as *mut u32, 0u32);
            std::ptr::write_unaligned(base.add(OFF_MAGIC) as *mut u32, MOUSE_MAGIC);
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
        // The brand stamps (ours — upstream carries none): SwDeviceCreate REVIVES an existing
        // devnode with its stored properties, so re-stamp the name unconditionally, and write
        // FriendlyName + Mfg straight into the devnode's Enum key as well.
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
            route_input: std::env::var_os(HID_INPUT_ENV).is_none_or(|v| v != "0"),
            doorbell: None,
            doorbell_next_try: Instant::now(),
            beat: (0, Instant::now()),
            was_ready: false,
            full_warned: false,
            buttons: 0,
            keys: [0; KEYBOARD_BITMAP_LEN],
            wheel_rem: [0; 2],
        })
    }

    /// Pump sealed-channel delivery and feed the attach watcher (the driver's 8 ms timer stamps
    /// `driver_proto`). Also fires the one-shot class-key brand stamp once the driver binds.
    pub fn service(&mut self) {
        self.channel.pump();
        self.attach.observe(self.driver_proto());
        if !self.provider_stamped && self.driver_proto() != 0 {
            if let Some(id) = self.instance_id.as_deref() {
                stamp_driver_class_brand(id, "Yunhuan Virtual Mouse");
            }
            self.provider_stamped = true;
        }
    }

    /// The driver drains the ring (the ring feature bit is set) and ticked within
    /// [`DRIVER_STALE`].
    fn ready(&mut self) -> bool {
        let base = self.channel.data_base();
        let ring = shm_load(base, OFF_FEATURES, Ordering::Acquire) & MOUSE_FEATURE_RING != 0;
        let hb = shm_load(base, OFF_DRIVER_HEARTBEAT, Ordering::Relaxed);
        if hb != self.beat.0 {
            self.beat = (hb, Instant::now());
        }
        let ready = ring && self.beat.1.elapsed() < DRIVER_STALE;
        if ready != self.was_ready {
            self.was_ready = ready;
            if ready {
                tracing::info!("input: mouse and keyboard go through the virtual HID device");
            } else {
                tracing::warn!(
                    driver_ring = ring,
                    "input: virtual HID device not taking reports — using SendInput"
                );
            }
        }
        ready
    }

    /// Queue one report, ringing the doorbell when the driver may have stopped draining.
    fn push(&mut self, report: &[u8]) {
        let base = self.channel.data_base();
        let head = shm_load(base, OFF_RING_HEAD, Ordering::Relaxed);
        let tail = shm_load(base, OFF_RING_TAIL, Ordering::SeqCst);
        if head.wrapping_sub(tail) as usize >= MOUSE_RING_LEN {
            if !std::mem::replace(&mut self.full_warned, true) {
                tracing::warn!("virtual HID ring full — the driver stopped taking reports");
            }
            return;
        }
        self.full_warned = false;
        shm_write(base, ring_slot_off(head), report);
        shm_store(base, OFF_RING_HEAD, head.wrapping_add(1), Ordering::SeqCst);
        // SeqCst against the driver's tail store and head load: its drain either sees this
        // report or stopped where this load sees it.
        if shm_load(base, OFF_RING_TAIL, Ordering::SeqCst) == head {
            self.ring_doorbell();
        }
    }

    /// Make the driver drain now. Without a doorbell its timer drains within a tick.
    fn ring_doorbell(&mut self) {
        if self.doorbell.is_none() && Instant::now() >= self.doorbell_next_try {
            self.doorbell_next_try = Instant::now() + DOORBELL_RETRY;
            self.doorbell = self.open_doorbell();
        }
        let Some(h) = &self.doorbell else {
            return;
        };
        let mut written = 0u32;
        // SAFETY: `h` is a live write handle owned by `self`; the buffer and `written` outlive
        // this synchronous call.
        let r = unsafe {
            WriteFile(
                HANDLE(h.as_raw_handle()),
                Some(&[DOORBELL_REPORT_ID, 0]),
                Some(&mut written),
                None,
            )
        };
        if let Err(e) = r {
            tracing::debug!(error = %e, "virtual HID doorbell write failed — reopening");
            self.doorbell = None;
        }
    }

    fn open_doorbell(&self) -> Option<OwnedHandle> {
        let path = crate::channel_proof::hid_collection_path(
            self.instance_id.as_deref()?,
            DOORBELL_USAGE_PAGE,
            1,
        )?;
        open_for_write(&path)
            .inspect_err(|e| tracing::debug!(error = %format!("{e:#}"), "virtual HID doorbell open"))
            .ok()
    }

    /// Relative pointer motion, split into reports of at most ±32767.
    pub fn move_by(&mut self, mut dx: i32, mut dy: i32) {
        const MAX: i32 = i16::MAX as i32;
        while dx != 0 || dy != 0 {
            let (sx, sy) = (dx.clamp(-MAX, MAX), dy.clamp(-MAX, MAX));
            self.push(&relative_report(self.buttons, sx as i16, sy as i16, 0, 0));
            (dx, dy) = (dx - sx, dy - sy);
        }
    }

    /// Absolute pointer position on the primary monitor, `0..=32767` per axis.
    pub fn move_to(&mut self, x: u16, y: u16) {
        self.push(&abs_report(x, y));
    }

    /// Button `bit` (HID order: primary, secondary, middle, X1, X2) down or up. Buttons travel
    /// the relative collection whichever collection moved the pointer.
    pub fn button(&mut self, bit: u8, down: bool) {
        let held = if down {
            self.buttons | 1 << bit
        } else {
            self.buttons & !(1 << bit)
        };
        if held != self.buttons {
            self.buttons = held;
            self.push(&relative_report(held, 0, 0, 0, 0));
        }
    }

    /// Wheel motion in 1/120 notches, scaled to the counts per notch Windows set up via the
    /// Resolution Multiplier feature report.
    pub fn scroll(&mut self, horizontal: bool, v120: i32) {
        let base = self.channel.data_base();
        let off = if horizontal {
            OFF_PAN_COUNTS
        } else {
            OFF_WHEEL_COUNTS
        };
        let per_notch = i64::from(shm_load(base, off, Ordering::Relaxed).max(1));
        let axis = usize::from(horizontal);
        let total = self.wheel_rem[axis] + i64::from(v120) * per_notch;
        let mut counts = total / 120;
        self.wheel_rem[axis] = total - counts * 120;
        while counts != 0 {
            let c = counts.clamp(-i64::from(i16::MAX), i64::from(i16::MAX));
            let (wheel, pan) = if horizontal { (0, c) } else { (c, 0) };
            self.push(&relative_report(
                self.buttons,
                0,
                0,
                wheel as i16,
                pan as i16,
            ));
            counts -= c;
        }
    }

    /// Key `usage` (keyboard page) down or up. A repeated down changes nothing: Windows repeats
    /// a held HID key itself.
    pub fn key(&mut self, usage: u8, down: bool) {
        let Some(byte) = self.keys.get_mut(usize::from(usage / 8)) else {
            return;
        };
        let bit = 1 << (usage % 8);
        let held = if down { *byte | bit } else { *byte & !bit };
        if held != *byte {
            *byte = held;
            let report = keyboard_report(&self.keys);
            self.push(&report);
        }
    }

    /// Whether the doorbell collection is open, so reports leave without waiting for a tick.
    pub fn doorbell_open(&self) -> bool {
        self.doorbell.is_some()
    }

    fn driver_proto(&self) -> u32 {
        shm_load(self.channel.data_base(), OFF_DRIVER_PROTO, Ordering::Relaxed)
    }

    fn driver_heartbeat(&self) -> u32 {
        shm_load(
            self.channel.data_base(),
            OFF_DRIVER_HEARTBEAT,
            Ordering::Relaxed,
        )
    }
}

/// `CreateFileW` for writing, as a HID vendor collection allows.
fn open_for_write(path: &str) -> Result<OwnedHandle> {
    let wide = HSTRING::from(path);
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path for the duration of the call; the
    // returned handle is owned solely by the `OwnedHandle` built from it.
    let h = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
        .with_context(|| format!("open {path} for write"))?
    };
    // SAFETY: `h` is the fresh handle just opened, moved into a single owner that closes it.
    Ok(unsafe { OwnedHandle::from_raw_handle(h.0 as _) })
}

/// The resident device, once the keeper opened it.
static RESIDENT: Mutex<Option<VirtualMouse>> = Mutex::new(None);

/// Run `f` on the resident device when it carries this host's input: HID input allowed
/// (`YUNHUAN_HID_INPUT` not `0`) and a driver taking reports. `None` = use `SendInput`.
pub(crate) fn with_hid<R>(f: impl FnOnce(&mut VirtualMouse) -> R) -> Option<R> {
    let mut resident = RESIDENT.lock().unwrap_or_else(PoisonError::into_inner);
    let m = resident.as_mut()?;
    (m.route_input && m.ready()).then(|| f(m))
}

/// Ensure the one process-wide virtual mouse exists (idempotent, best-effort). Called from
/// [`crate::InjectorService::start`] next to the other residents; native + GameStream share it.
/// The keeper thread owns the devnode for the process lifetime.
///
/// `YUNHUAN_NO_VIRTUAL_MOUSE=1` opts out (diagnostics, or an operator who objects to a virtual
/// pointer device — injection then always falls back to SendInput).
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
        if let Err(e) = std::thread::Builder::new()
            .name("punktfunk-vmouse".into())
            .spawn(keeper_thread)
        {
            tracing::warn!(error = %e, "virtual-mouse keeper thread spawn failed");
        }
    });
}

/// Open-with-retry, then publish the device to [`RESIDENT`] and pump it every 250 ms. Open only
/// realistically fails on a mailbox squat (another punktfunk-host instance) — retry slowly; a
/// missing/failed DRIVER is not an open failure ([`DriverAttach`] diagnoses via the pump).
fn keeper_thread() {
    loop {
        match VirtualMouse::open() {
            Ok(m) => {
                tracing::info!(
                    "resident virtual HID mouse created (pf_mouse — keeps SM_MOUSEPRESENT true \
                     and carries the driver-level session input route)"
                );
                *RESIDENT.lock().unwrap_or_else(PoisonError::into_inner) = Some(m);
                loop {
                    if let Some(m) = RESIDENT
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .as_mut()
                    {
                        m.service();
                    }
                    std::thread::sleep(Duration::from_millis(250));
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

/// Open a stand-alone device for the devtests and wait up to 10 s for its driver to take
/// reports. Stop the host service first: it owns the mailbox.
pub fn open_for_spike() -> Result<VirtualMouse> {
    let mut m = VirtualMouse::open()?;
    println!("virtual HID devnode up (5046:4D4F) — waiting for the driver to take reports…");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !m.ready() && Instant::now() < deadline {
        m.service();
        std::thread::sleep(Duration::from_millis(50));
    }
    if m.driver_proto() == 0 {
        anyhow::bail!(
            "the pf_mouse driver never attached. Install it: yunhuan-host.exe driver install \
             --gamepad --dir <stage>"
        );
    }
    if !m.ready() {
        anyhow::bail!("the installed pf_mouse driver predates the report ring — reinstall it");
    }
    Ok(m)
}

/// `vmouse-spike`: drive the real cursor through HID reports for `secs`. The default sweep
/// glides the pointer left↔right at mid-screen with a wheel notch every second. `--relative`
/// instead counts down 5 s to focus a game, then yaws the view and clicks every 2 s.
pub fn spike_hold(secs: u64, relative: bool) -> Result<()> {
    let mut m = open_for_spike()?;
    if relative {
        println!("Focus the game now: relative motion starts in 5 s.");
        for left in (1..=5).rev() {
            println!("  {left}…");
            m.service();
            std::thread::sleep(Duration::from_secs(1));
        }
        println!(
            "Relative reports for {secs}s: the view should yaw left↔right, firing every 2 s. \
             A still view means the game ignores this device."
        );
    } else {
        println!("Sweeping the cursor for {secs}s — it should glide left↔right across mid-screen.");
    }
    let t0 = Instant::now();
    let beat_before = m.driver_heartbeat();
    let mut i: u64 = 0;
    while t0.elapsed() < Duration::from_secs(secs) {
        let phase = (i % 240) as u16; // 240 steps × 16 ms ≈ 4 s per round trip
        if relative {
            m.move_by(if phase < 120 { 6 } else { -6 }, 0);
            m.button(0, (60..66).contains(&(phase % 120)));
        } else {
            let tri = if phase < 120 { phase } else { 240 - phase };
            m.move_to(4096 + tri * (24576 / 120), 0x4000);
            if i % 60 == 0 {
                m.scroll(false, 120);
            }
        }
        m.service();
        i += 1;
        std::thread::sleep(Duration::from_millis(16));
    }
    m.button(0, false); // never leave the button down
    let ticks = m.driver_heartbeat().wrapping_sub(beat_before);
    println!(
        "vmouse-spike: done (driver timer ≈{:.0} Hz). Devnode removed on exit.",
        f64::from(ticks) / t0.elapsed().as_secs_f64()
    );
    Ok(())
}

/// Throwaway `pf_mouse_probe` at pad index 9: print which HID IOCTL hidclass forwards to a UMDF
/// minidriver (`HidD_GetIndexedString` vs `IOCTL_HID_GET_STRING`). The mailbox is
/// LocalService-writable so the pad channel trusts the devnode's
/// [`pf_driver_proto::gamepad::ChannelProof`] instead. Needs `pf_mouse` installed.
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
    set_swdevice_name(hsw, "Yunhuan Virtual Mouse (channel-proof probe)");
    let _sw = super::gamepad_raii::SwDevice::new(hsw);
    let Some(instance_id) = instance_id else {
        anyhow::bail!("SwDeviceCreate reported no instance id — cannot look the devnode up");
    };

    // PnP has to start the driver and hidclass has to publish the collection interface; both
    // happen in tens of milliseconds, but poll rather than sleep a fixed amount so a slow box
    // still reports.
    let deadline = Instant::now() + Duration::from_secs(10);
    let report = loop {
        let r = channel_proof::diagnose(
            &instance_id,
            ProofTransport::HidSerialString,
            PROBE_INDEX as u32,
        );
        if r.contains("ChannelProof") || Instant::now() >= deadline {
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
             \x20  yunhuan-host.exe driver install --gamepad"
        ),
    }
    Ok(())
}
