//! Driver-level virtual HID keyboard on Windows (`packaging/windows/drivers/pf-keyboard`) — the
//! session keyboard injection route that replaces `SendInput` whenever the driver is present.
//!
//! **Why**: `SendInput` keyboard events are user-mode synthesis — they carry LLKHF_INJECTED
//! (anti-cheat and some games filter or flag them) and lose to any UI that inspects device
//! provenance. A real HID keyboard devnode feeding reports through kbdclass is indistinguishable
//! from physical input to the OS. The devnode is `SwDeviceCreate`'d like the resident mouse
//! (`SWD\PUNKTFUNK\PF_KEYBOARD_0`, enumerator `punktfunk`) and held by the keeper thread for the
//! process lifetime; reports travel the **sealed pad channel** verbatim
//! (`pf_driver_proto::keyboard::KeyboardShm`) exactly like the mouse.
//!
//! **Report model**: the host publishes the FULL boot-keyboard state (modifier byte + six slots)
//! on every change — keyboards are state devices, not event devices, so a lost publish can never
//! wedge a key (the next change republishes the whole state; and `release_all` before any
//! fallback transition clears it explicitly — see `sendinput.rs`'s route switch, the stuck-key
//! guard). The driver completes a pended READ_REPORT on its 8 ms timer, so the wire latency
//! floor is ~8 ms — the same cadence the pads run at. OS-level key repeat needs NO host traffic:
//! a held key is one published report and kbdclass repeats it exactly like a physical keyboard
//! (a client that sends its own repeat KeyDown events is deduped by the state machine — pressing
//! an already-pressed key changes nothing).
//!
//! **Fallback**: `inject_key` answers `false` whenever the driver path is not READY (devnode
//! creation failed, driver not installed/attached, keeper dead) and the caller
//! (`sendinput.rs`) injects via `SendInput` instead — the same degradation model as
//! `mouse_windows.rs`'s out-of-band fallback.

use super::brand_stamp::{stamp_driver_class_brand, stamp_registry_brand};
use super::dualsense_windows::{create_swdevice, set_swdevice_name, SwDeviceProfile};
use super::gamepad_raii::{DriverAttach, PadChannel, ProofTransport};
use anyhow::Result;
use pf_driver_proto::keyboard::{
    input_report, keyboard_boot_name, KeyboardShm, KEYBOARD_MAGIC, KEYBOARD_REPORT_LEN,
    ROLLOVER_USAGE,
};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const SHM_SIZE: usize = core::mem::size_of::<KeyboardShm>();
const OFF_IN_SEQ: usize = core::mem::offset_of!(KeyboardShm, in_seq);
const OFF_REPORT: usize = core::mem::offset_of!(KeyboardShm, report);
const OFF_DRIVER_PROTO: usize = core::mem::offset_of!(KeyboardShm, driver_proto);
const OFF_DRIVER_HEARTBEAT: usize = core::mem::offset_of!(KeyboardShm, driver_heartbeat);
const OFF_PAD_INDEX: usize = core::mem::offset_of!(KeyboardShm, pad_index);

/// The one resident virtual keyboard: the `SwDeviceCreate`'d `pf_keyboard_0` devnode plus the
/// sealed shared-memory channel. Owned by the keeper thread for the process lifetime — dropping
/// it removes the devnode.
struct VirtualKeyboard {
    /// Devnode RAII (`SwDeviceClose` on drop).
    _sw: Option<super::gamepad_raii::SwDevice>,
    channel: PadChannel,
    attach: DriverAttach,
    /// The devnode's instance id — kept for the one-shot class-key brand stamp, which can only
    /// run once the driver BINDS (the `Driver` value doesn't exist before that).
    instance_id: Option<String>,
    provider_stamped: bool,
    state: BootKeyboardState,
    seq: u32,
    /// Last observed driver heartbeat + when it last advanced — the stall detector (a wedged
    /// WUDFHost must flip us back to not-READY so injection falls back to SendInput).
    last_heartbeat: u32,
    heartbeat_advanced_at: Instant,
    stall_warned: bool,
}

/// The boot-keyboard state machine: the modifier mask plus the pressed non-modifier usages in
/// press order. Pure (no I/O) so every transition is unit-tested on any dev box.
struct BootKeyboardState {
    modifiers: u8,
    keys: Vec<u8>,
}

impl BootKeyboardState {
    fn new() -> Self {
        BootKeyboardState {
            modifiers: 0,
            keys: Vec::new(),
        }
    }

    /// Render the current state as a boot report. Overflow policy for >6 simultaneous
    /// non-modifier keys: stuff ALL six slots with `ErrorRollOver` (0x01) — the HID boot
    /// protocol's own answer, what a real NKRO-less keyboard does (the alternative, silently
    /// keeping the first six, would press keys the user never held and release ones they do).
    fn report(&self) -> [u8; KEYBOARD_REPORT_LEN] {
        let mut slots = [0u8; 6];
        if self.keys.len() > 6 {
            slots = [ROLLOVER_USAGE; 6];
        } else {
            slots[..self.keys.len()].copy_from_slice(&self.keys);
        }
        input_report(self.modifiers, &slots)
    }

    /// Apply a press; `Some(report)` when the state changed (a repeat press of an already-held
    /// key is a no-op — see the module doc on OS-level repeat).
    fn press(&mut self, usage: u8) -> Option<[u8; KEYBOARD_REPORT_LEN]> {
        if let Some(bit) = modifier_bit(usage) {
            if self.modifiers & bit != 0 {
                return None;
            }
            self.modifiers |= bit;
            return Some(self.report());
        }
        if self.keys.contains(&usage) {
            return None;
        }
        self.keys.push(usage);
        Some(self.report())
    }

    fn release(&mut self, usage: u8) -> Option<[u8; KEYBOARD_REPORT_LEN]> {
        if let Some(bit) = modifier_bit(usage) {
            if self.modifiers & bit == 0 {
                return None;
            }
            self.modifiers &= !bit;
            return Some(self.report());
        }
        let before = self.keys.len();
        self.keys.retain(|k| *k != usage);
        (self.keys.len() != before).then(|| self.report())
    }

    /// The all-up report, or `None` when nothing was down (no HID traffic for a no-op).
    fn release_all(&mut self) -> Option<[u8; KEYBOARD_REPORT_LEN]> {
        if self.modifiers == 0 && self.keys.is_empty() {
            return None;
        }
        self.modifiers = 0;
        self.keys.clear();
        Some(self.report())
    }
}

/// The modifier bit (E0=bit0 LeftControl … E7=bit7 RightGUI) for a usage, or `None` for
/// non-modifier keys.
fn modifier_bit(usage: u8) -> Option<u8> {
    (0xE0..=0xE7)
        .contains(&usage)
        .then(|| 1u8 << (usage - 0xE0))
}

/// Set-1 make scancode (+ extended flag) → HID usage-page-0x07 code. Pure table: BOTH scancodes
/// and HID usages name PHYSICAL positions (US reference layout), so the translation is fixed and
/// layout-independent — the layout semantics were already resolved upstream (sendinput.rs's
/// positional table / `MapVirtualKeyExW`, exactly as for `SendInput`), and this table is the
/// shared tail of both routes. `None` = no mapping (the caller drops the event, same as the
/// SendInput path's unmappable-VK drop).
pub(crate) fn scan_ex_to_hid_usage(scan: u16, extended: bool) -> Option<u8> {
    if extended {
        return Some(match scan {
            0x1C => 0x58, // Numpad Enter
            0x1D => 0xE4, // Right Control
            0x35 => 0x54, // Numpad /
            0x37 => 0x46, // Print Screen / SysRq
            0x38 => 0xE6, // Right Alt
            0x46 => 0x48, // Pause
            0x47 => 0x4A, // Home
            0x48 => 0x52, // Up
            0x49 => 0x4B, // Page Up
            0x4B => 0x50, // Left
            0x4D => 0x4F, // Right
            0x4F => 0x4D, // End
            0x50 => 0x51, // Down
            0x51 => 0x4E, // Page Down
            0x52 => 0x49, // Insert
            0x53 => 0x4C, // Delete
            0x5B => 0xE3, // Left GUI (Win)
            0x5C => 0xE7, // Right GUI (Win)
            0x5D => 0x65, // Menu (Application)
            _ => return None,
        });
    }
    Some(match scan {
        0x01 => 0x29,                    // Escape
        0x02..=0x0A => scan as u8 - 0x02 + 0x1E, // 1..9 → 0x1E..0x26
        0x0B => 0x27,                    // 0
        0x0C => 0x2D,                    // -_
        0x0D => 0x2E,                    // =+
        0x0E => 0x2A,                    // Backspace
        0x0F => 0x2B,                    // Tab
        0x10 => 0x14,                    // Q
        0x11 => 0x1A,                    // W
        0x12 => 0x08,                    // E
        0x13 => 0x15,                    // R
        0x14 => 0x17,                    // T
        0x15 => 0x1C,                    // Y
        0x16 => 0x18,                    // U
        0x17 => 0x0C,                    // I
        0x18 => 0x12,                    // O
        0x19 => 0x13,                    // P
        0x1A => 0x2F,                    // [{
        0x1B => 0x30,                    // ]}
        0x1C => 0x28,                    // Enter
        0x1D => 0xE0,                    // Left Control
        0x1E => 0x04,                    // A
        0x1F => 0x16,                    // S
        0x20 => 0x07,                    // D
        0x21 => 0x09,                    // F
        0x22 => 0x0A,                    // G
        0x23 => 0x0B,                    // H
        0x24 => 0x0D,                    // J
        0x25 => 0x0E,                    // K
        0x26 => 0x0F,                    // L
        0x27 => 0x33,                    // ;:
        0x28 => 0x34,                    // '"
        0x29 => 0x35,                    // `~
        0x2A => 0xE1,                    // Left Shift
        0x2B => 0x31,                    // \|
        0x2C => 0x1D,                    // Z
        0x2D => 0x1B,                    // X
        0x2E => 0x06,                    // C
        0x2F => 0x19,                    // V
        0x30 => 0x05,                    // B
        0x31 => 0x11,                    // N
        0x32 => 0x10,                    // M
        0x33 => 0x36,                    // ,<
        0x34 => 0x37,                    // .>
        0x35 => 0x38,                    // /?
        0x36 => 0xE5,                    // Right Shift
        0x37 => 0x55,                    // Numpad *
        0x38 => 0xE2,                    // Left Alt
        0x39 => 0x2C,                    // Space
        0x3A => 0x39,                    // Caps Lock
        0x3B..=0x44 => scan as u8 - 0x3B + 0x3A, // F1..F10 → 0x3A..0x43
        0x45 => 0x53,                    // Num Lock
        0x46 => 0x47,                    // Scroll Lock
        0x47 => 0x5F,                    // Numpad 7 / Home
        0x48 => 0x60,                    // Numpad 8 / Up
        0x49 => 0x61,                    // Numpad 9 / PgUp
        0x4A => 0x56,                    // Numpad -
        0x4B => 0x5C,                    // Numpad 4 / Left
        0x4C => 0x5D,                    // Numpad 5
        0x4D => 0x5E,                    // Numpad 6 / Right
        0x4E => 0x57,                    // Numpad +
        0x4F => 0x59,                    // Numpad 1 / End
        0x50 => 0x5A,                    // Numpad 2 / Down
        0x51 => 0x5B,                    // Numpad 3 / PgDn
        0x52 => 0x62,                    // Numpad 0 / Ins
        0x53 => 0x63,                    // Numpad . / Del
        0x56 => 0x64,                    // ISO 102nd key (<>|)
        0x57 => 0x44,                    // F11
        0x58 => 0x45,                    // F12
        _ => return None,
    })
}

/// One keyboard command from the injector thread to the keeper. Order is the mpsc order — the
/// stuck-key guard's flush (`ReleaseAll` from a route switch, then fresh presses) interleaves
/// correctly with the key stream by construction.
enum KbCmd {
    Key { usage: u8, down: bool },
    /// Publish the all-up report (the driver-side half of a route switch away from the driver).
    ReleaseAll,
}

static KB_TX: OnceLock<Sender<KbCmd>> = OnceLock::new();
/// True while the keeper's keyboard is open AND the pf-keyboard driver is attached (its 8 ms
/// timer stamps `driver_proto`) — the only state in which reports reach win32k.
static KEYBOARD_READY: AtomicBool = AtomicBool::new(false);

/// Is the driver-level keyboard currently usable? The injector checks this per event; a `false`
/// means the SendInput fallback serves this event.
pub(crate) fn keyboard_ready() -> bool {
    KEYBOARD_READY.load(Ordering::Relaxed)
}

/// Queue one key transition to the driver keyboard. `false` = the driver path is unavailable
/// (not ready, or the keeper is gone) and the caller MUST inject this event via `SendInput`
/// instead — dropping it would risk a stuck key (the matching up event could land on the other
/// route).
pub(crate) fn inject_key(usage: u8, down: bool) -> bool {
    if !keyboard_ready() {
        return false;
    }
    let Some(tx) = KB_TX.get() else { return false };
    tx.send(KbCmd::Key { usage, down }).is_ok()
}

/// Publish the all-up report through the driver (best-effort) — the driver-side half of a route
/// switch away from the driver. No-op when the keeper is gone (a dead keeper means the devnode
/// is gone too, and Windows releases a removed keyboard's keys itself).
pub(crate) fn release_all_driver() {
    if let Some(tx) = KB_TX.get() {
        let _ = tx.send(KbCmd::ReleaseAll);
    }
}

impl VirtualKeyboard {
    /// Create the sealed channel (unnamed DATA section + `Global\pfkbd-boot-0` mailbox), stamp
    /// the index + the magic LAST, then spawn the devnode and eagerly deliver the DATA handle —
    /// the exact bring-up order the mouse uses.
    fn open() -> Result<VirtualKeyboard> {
        let boot_name = keyboard_boot_name(0);
        let mut channel = PadChannel::create(boot_name.clone(), SHM_SIZE)?;
        let base = channel.data_base();
        // SAFETY: base points at SHM_SIZE writable bytes; the OFF_* offsets are in range. Index
        // first, magic LAST — the same publish order the pads/mouse use.
        unsafe {
            std::ptr::write_unaligned(base.add(OFF_PAD_INDEX) as *mut u32, 0u32);
            std::ptr::write_unaligned(base as *mut u32, KEYBOARD_MAGIC);
        }
        let (hsw, instance_id) = match create_swdevice(&SwDeviceProfile {
            instance: "pf_keyboard_0",
            container_tag: 0x5046_4B42, // "PFKB" — never grouped with another device's container
            container_index: 0,
            hwid: "pf_keyboard",
            // An obviously-virtual identity (PF:KB), same policy as the mouse's PF:MO.
            usb_vid_pid: "VID_5046&PID_4B42",
            usb_mi: None,
            description: "Yunhuan Virtual Keyboard",
        }) {
            Ok((h, i)) => (Some(h), i),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "keyboard SwDeviceCreate failed; keyboard injection stays on SendInput");
                (None, None)
            }
        };
        // Same revive-stale-properties caveat as the mouse (see set_swdevice_name /
        // brand_stamp): re-stamp the name unconditionally.
        if let Some(h) = hsw {
            set_swdevice_name(h, "Yunhuan Virtual Keyboard");
        }
        if let Some(id) = instance_id.as_deref() {
            stamp_registry_brand(id, "Yunhuan Virtual Keyboard");
        }
        channel.bind_devnode(0, instance_id.clone(), ProofTransport::HidSerialString);
        let _sw = hsw.map(super::gamepad_raii::SwDevice::new);
        channel.deliver_eager(Duration::from_millis(1500));
        Ok(VirtualKeyboard {
            _sw,
            channel,
            attach: DriverAttach::new(
                "pf_keyboard",
                "pf_keyboard.inf",
                "C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Temp\\pfkbd-driver.log",
                boot_name,
                instance_id.clone(),
            ),
            instance_id,
            provider_stamped: false,
            state: BootKeyboardState::new(),
            seq: 0,
            last_heartbeat: 0,
            heartbeat_advanced_at: Instant::now(),
            stall_warned: false,
        })
    }

    /// Publish a report (bump `in_seq` Release LAST) — the driver's Acquire load of `in_seq`
    /// observes the matching report bytes.
    fn publish(&mut self, report: &[u8; KEYBOARD_REPORT_LEN]) {
        self.seq = self.seq.wrapping_add(1).max(1); // never publish seq 0 (= "nothing yet")
        let base = self.channel.data_base();
        // SAFETY: base points at SHM_SIZE bytes; the report slot is OFF_REPORT..+9 and OFF_IN_SEQ
        // is 4-aligned off the page-aligned base, so the AtomicU32 view is valid. The report
        // bytes are published BEFORE the seq (Release) — the driver's Acquire load of `in_seq`
        // therefore observes the matching report.
        unsafe {
            std::ptr::copy_nonoverlapping(report.as_ptr(), base.add(OFF_REPORT), report.len());
            (*(base.add(OFF_IN_SEQ) as *const AtomicU32)).store(self.seq, Ordering::Release);
        }
    }

    fn apply(&mut self, cmd: KbCmd) {
        let report = match cmd {
            KbCmd::Key { usage, down } => {
                if down {
                    self.state.press(usage)
                } else {
                    self.state.release(usage)
                }
            }
            KbCmd::ReleaseAll => self.state.release_all(),
        };
        if let Some(report) = report {
            self.publish(&report);
        }
    }

    /// One keeper tick: drain the command queue, pump the sealed channel, feed the attach
    /// watcher, and publish readiness (attach + heartbeat liveness).
    fn service(&mut self, rx: &Receiver<KbCmd>) {
        while let Ok(cmd) = rx.try_recv() {
            self.apply(cmd);
        }
        self.channel.pump();
        let proto = self.driver_proto();
        self.attach.observe(proto);
        // One-shot class-key brand stamp once the driver BINDS (same as the mouse).
        if !self.provider_stamped && proto != 0 {
            if let Some(id) = self.instance_id.as_deref() {
                stamp_driver_class_brand(id, "Yunhuan Virtual Keyboard");
            }
            self.provider_stamped = true;
        }
        // Readiness = driver attached AND its heartbeat still advances. A stalled heartbeat means
        // a wedged WUDFHost: flip to not-ready so the injector falls back to SendInput (with the
        // route-switch flush protecting held keys).
        let hb = self.driver_heartbeat();
        if hb != self.last_heartbeat {
            self.last_heartbeat = hb;
            self.heartbeat_advanced_at = Instant::now();
        }
        let alive = proto != 0 && self.heartbeat_advanced_at.elapsed() < Duration::from_secs(2);
        let was = KEYBOARD_READY.swap(alive, Ordering::Relaxed);
        if was && !alive && !self.stall_warned {
            self.stall_warned = true;
            tracing::warn!(
                "virtual keyboard driver heartbeat stalled — keyboard injection falls back to \
                 SendInput for this session"
            );
        }
        if !was && alive {
            self.stall_warned = false;
            tracing::info!("virtual keyboard driver attached — keyboard injection is driver-level now");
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

/// Make sure the resident virtual keyboard exists (idempotent, best-effort). Called from
/// [`crate::InjectorService::start`] next to the resident mouse. `YUNHUAN_NO_VIRTUAL_KEYBOARD=1`
/// opts out (diagnostics): injection then always falls back to `SendInput`.
pub(crate) fn ensure_resident() {
    static STARTED: OnceLock<()> = OnceLock::new();
    STARTED.get_or_init(|| {
        if std::env::var_os("YUNHUAN_NO_VIRTUAL_KEYBOARD").is_some_and(|v| v != "0") {
            tracing::info!(
                "virtual HID keyboard disabled (YUNHUAN_NO_VIRTUAL_KEYBOARD) — keyboard injection \
                 stays on SendInput"
            );
            return;
        }
        if let Err(e) = std::thread::Builder::new()
            .name("punktfunk-vkbd".into())
            .spawn(keeper_thread)
        {
            tracing::warn!(error = %e, "virtual-keyboard keeper thread spawn failed");
        }
    });
}

/// Open-with-retry, then hold + pump forever. `recv_timeout` doubles as the service tick: 5 ms is
/// below the driver's own 8 ms report floor, so it adds no perceptible latency while keeping the
/// attach watcher and the command drain prompt.
fn keeper_thread() {
    let (tx, rx) = std::sync::mpsc::channel::<KbCmd>();
    if KB_TX.set(tx).is_err() {
        return; // a second keeper must never own the singleton channel
    }
    loop {
        match VirtualKeyboard::open() {
            Ok(mut kb) => {
                tracing::info!(
                    "resident virtual HID keyboard created (pf_keyboard — driver-level session \
                     keyboard injection; SendInput stays the fallback)"
                );
                loop {
                    match rx.recv_timeout(Duration::from_millis(5)) {
                        Ok(cmd) => kb.apply(cmd),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return, // host is shutting down
                    }
                    kb.service(&rx);
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %format!("{e:#}"),
                    "virtual HID keyboard open failed — retrying in 60s (keyboard injection uses \
                     SendInput until it exists)"
                );
                std::thread::sleep(Duration::from_secs(60));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys_of(report: &[u8; KEYBOARD_REPORT_LEN]) -> &[u8] {
        &report[3..]
    }

    #[test]
    fn modifier_press_goes_to_the_modifier_byte() {
        let mut s = BootKeyboardState::new();
        let r = s.press(0xE1).unwrap(); // Left Shift
        assert_eq!(r[1], 0x02);
        assert_eq!(keys_of(&r), &[0; 6]);
        // Repeat press is a no-op (client-side repeat dedup; the OS repeats a held key itself).
        assert!(s.press(0xE1).is_none());
        let r = s.release(0xE1).unwrap();
        assert_eq!(r[1], 0x00);
        assert!(s.release(0xE1).is_none());
    }

    #[test]
    fn keys_fill_slots_in_press_order_and_release_shifts() {
        let mut s = BootKeyboardState::new();
        s.press(0x04).unwrap(); // A
        s.press(0x1D).unwrap(); // Z
        s.press(0x28).unwrap(); // Enter
        let r = s.release(0x1D).unwrap();
        assert_eq!(&keys_of(&r)[..2], &[0x04, 0x28]);
        let r = s.release_all().unwrap();
        assert_eq!(r[1], 0);
        assert_eq!(keys_of(&r), &[0; 6]);
        // All-up on an empty state publishes nothing.
        assert!(s.release_all().is_none());
    }

    #[test]
    fn seven_keys_rollover_fills_all_slots_with_error() {
        let mut s = BootKeyboardState::new();
        for u in [0x04, 0x05, 0x06, 0x07, 0x08, 0x09] {
            assert!(s.press(u).is_some());
        }
        let r = s.press(0x0A).unwrap(); // the 7th key → ErrorRollOver everywhere
        assert_eq!(keys_of(&r), &[ROLLOVER_USAGE; 6]);
        // Releasing back under the limit restores the real slots (the 7th key was tracked).
        let r = s.release(0x04).unwrap();
        assert_eq!(&keys_of(&r)[..6], &[0x05, 0x06, 0x07, 0x08, 0x09, 0x0A]);
        // Modifiers do NOT count toward the six.
        let mut s = BootKeyboardState::new();
        for u in [0xE0, 0xE1, 0xE2, 0xE3] {
            s.press(u).unwrap();
        }
        for u in [0x04, 0x05, 0x06, 0x07, 0x08, 0x09] {
            assert!(s.press(u).is_some());
        }
        let r = s.report();
        assert_eq!(r[1], 0x0F);
        assert_eq!(&keys_of(&r)[..6], &[0x04, 0x05, 0x06, 0x07, 0x08, 0x09]);
    }

    #[test]
    fn scancode_table_covers_the_common_keys() {
        // Letters/digits via the plain set-1 codes.
        assert_eq!(scan_ex_to_hid_usage(0x1E, false), Some(0x04)); // A
        assert_eq!(scan_ex_to_hid_usage(0x2C, false), Some(0x1D)); // Z
        assert_eq!(scan_ex_to_hid_usage(0x02, false), Some(0x1E)); // 1
        assert_eq!(scan_ex_to_hid_usage(0x0B, false), Some(0x27)); // 0
        // Function row, nav, modifiers.
        assert_eq!(scan_ex_to_hid_usage(0x3B, false), Some(0x3A)); // F1
        assert_eq!(scan_ex_to_hid_usage(0x58, false), Some(0x45)); // F12
        assert_eq!(scan_ex_to_hid_usage(0x1D, false), Some(0xE0)); // LCtrl
        assert_eq!(scan_ex_to_hid_usage(0x1D, true), Some(0xE4)); // RCtrl
        assert_eq!(scan_ex_to_hid_usage(0x38, true), Some(0xE6)); // RAlt
        assert_eq!(scan_ex_to_hid_usage(0x53, true), Some(0x4C)); // Delete (extended)
        assert_eq!(scan_ex_to_hid_usage(0x53, false), Some(0x63)); // Numpad . (plain)
        assert_eq!(scan_ex_to_hid_usage(0x5B, true), Some(0xE3)); // LWin
        assert_eq!(scan_ex_to_hid_usage(0x46, true), Some(0x48)); // Pause
        // Unmapped stays unmapped (the caller drops it, like the SendInput path).
        assert_eq!(scan_ex_to_hid_usage(0x7E, false), None);
    }

    #[test]
    fn modifier_bits_match_the_boot_protocol_order() {
        assert_eq!(modifier_bit(0xE0), Some(0x01)); // LeftControl
        assert_eq!(modifier_bit(0xE1), Some(0x02)); // LeftShift
        assert_eq!(modifier_bit(0xE2), Some(0x04)); // LeftAlt
        assert_eq!(modifier_bit(0xE3), Some(0x08)); // LeftGUI
        assert_eq!(modifier_bit(0xE4), Some(0x10)); // RightControl
        assert_eq!(modifier_bit(0xE7), Some(0x80)); // RightGUI
        assert_eq!(modifier_bit(0x04), None);
    }
}
