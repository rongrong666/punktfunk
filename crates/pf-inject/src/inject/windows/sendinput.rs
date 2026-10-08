//! Windows input injection via `SendInput` (Win32 KeyboardAndMouse) — the Windows analogue of
//! [`super::wlr`]: absolute mouse mapped over the streamed output's rect
//! ([`crate::stream_target`]), relative mouse for games, scancode keyboard, scroll, buttons. Survives UAC/lock desktop switches with Sunshine's
//! retry-on-failure model: the thread stays bound to its desktop and only reattaches
//! (`OpenInputDesktop`/`SetThreadDesktop`) when `SendInput` reports a short write (the input
//! desktop switched) — no per-event reattach overhead.
//!
//! Mouse and key events go out through the resident HID device first
//! ([`crate::mouse_windows::with_hid`], the upstream v0.43.1 unified-device design): a HID
//! report reaches raw input with a device handle and no injected flag, which kernel anti-cheat
//! requires. `SendInput` keeps text, touch, seat/primary-off-screen points, and whatever the
//! device can't carry (a stale or ring-less legacy driver — `with_hid` answers None).
//!
//! **Keyboard conventions** (see [`crate::KEY_FLAG_SEMANTIC_VK`]): first-party punktfunk
//! clients send **US-positional** VKs (the physical key's US-layout VK — layout-independent by
//! construction, the mirror of the Linux host's `vk_to_evdev`), resolved here through the fixed
//! [`positional_vk_to_scan`] table. GameStream/Moonlight clients send **layout-semantic** VKs
//! (Sunshine's model), resolved under the foreground app's layout. Never resolve a positional VK
//! through a layout: this thread runs in the SYSTEM service, whose layout is unrelated to the
//! user's, and any layout re-reads a *position* as a *character* — on a German host that is
//! exactly the y↔z swap / ü-on-ö scramble.

use anyhow::Result;
use yunhuan_core::input::{InputEvent, InputKind};
use std::mem::size_of;
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, OpenInputDesktop, SetThreadDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS,
    HDESK,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyboardLayout, MapVirtualKeyExW, SendInput, HKL, INPUT, INPUT_0, INPUT_KEYBOARD,
    INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE,
    KEYEVENTF_UNICODE, MAPVK_VK_TO_VSC_EX, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK,
    MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, MOUSE_EVENT_FLAGS,
    VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

use super::InputInjector;

const GENERIC_ALL: u32 = 0x1000_0000;
const XBUTTON1: u32 = 0x0001;
const XBUTTON2: u32 = 0x0002;

pub struct SendInputInjector {
    desktop: Option<HDESK>,
    /// PT_TOUCH synthetic device, created on the first wire-touch event (a session that never
    /// touches never creates one). `None` after a failed create (pre-1809) — touch then stays
    /// the historical no-op.
    touch: Option<crate::pen::SyntheticTouch>,
    touch_failed: bool,
}

// SAFETY: `SendInputInjector` holds only an `Option<HDESK>` (a desktop handle). The host creates
// and drives it from a single dedicated injector thread; the handle is opened, rebound, and
// closed on whichever thread owns the value, and the type is not `Sync`, so there is never
// concurrent access. A desktop `HDESK` is not thread-affine for ownership (`CloseDesktop` works
// from any thread; `SetThreadDesktop` rebinds the current thread), so transferring ownership via
// `Send` is sound.
unsafe impl Send for SendInputInjector {}

impl SendInputInjector {
    pub fn open() -> Result<Self> {
        let mut me = Self {
            desktop: None,
            touch: None,
            touch_failed: false,
        };
        me.reattach_input_desktop(); // best-effort
        tracing::info!("SendInput injector ready (Win32 KeyboardAndMouse)");
        Ok(me)
    }

    /// Bind this thread to the desktop currently receiving input. UAC / lock screen / Ctrl-Alt-Del
    /// swap the input desktop; `SendInput` silently no-ops unless our thread is on it.
    fn reattach_input_desktop(&mut self) {
        // SAFETY: `OpenInputDesktop`/`SetThreadDesktop`/`CloseDesktop` are FFI calls passed only
        // by-value args (constant desktop flags, a `bool`, an access mask). `OpenInputDesktop`
        // yields an owned `HDESK` only on `Ok`; we then either install it with `SetThreadDesktop`
        // (closing the previously-owned handle exactly once) or close the fresh handle on failure —
        // so every handle is closed exactly once and none is used after close. `SetThreadDesktop`
        // only rebinds this calling thread, which is where the injector runs.
        unsafe {
            match OpenInputDesktop(
                DESKTOP_CONTROL_FLAGS(0),
                false,
                DESKTOP_ACCESS_FLAGS(GENERIC_ALL),
            ) {
                Ok(h) => {
                    if SetThreadDesktop(h).is_ok() {
                        if let Some(old) = self.desktop.replace(h) {
                            let _ = CloseDesktop(old);
                        }
                    } else {
                        let _ = CloseDesktop(h);
                    }
                }
                Err(_) => { /* not privileged enough for the secure desktop; stay put */ }
            }
        }
    }

    /// Inject with Sunshine's retry-on-failure model: the thread stays bound to whatever desktop it
    /// last attached to (no per-event `OpenInputDesktop`/`SetThreadDesktop` — two syscalls saved on
    /// every mouse move), and only when `SendInput` reports a short write (0 = the input desktop
    /// switched out from under us, e.g. into UAC/lock) do we reattach to the now-current input
    /// desktop and retry once — the TAIL only: the first `n` events were injected, and re-sending
    /// them duplicates real input (a repeated character on the text path, a second click).
    fn send(&mut self, inputs: &[INPUT]) -> Result<()> {
        // SAFETY: `inputs` is a live `&[INPUT]` slice that outlives this synchronous `SendInput`
        // call; `size_of::<INPUT>()` is the exact per-element stride Win32 requires as `cbSize`. The
        // call only reads the array (one event per element) and returns the count injected.
        let n = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
        if n as usize == inputs.len() {
            return Ok(());
        }
        // Short write → the input desktop likely changed. Reattach + retry the tail.
        self.reattach_input_desktop();
        let rest = &inputs[n as usize..];
        // SAFETY: same as the first `SendInput` — `rest` borrows the identical live slice, which
        // outlives the call, and `cbSize == size_of::<INPUT>()`.
        let n2 = unsafe { SendInput(rest, size_of::<INPUT>() as i32) };
        if n2 as usize != rest.len() {
            anyhow::bail!(
                "SendInput injected {}/{} events (blocked desktop?)",
                n as usize + n2 as usize,
                inputs.len()
            );
        }
        Ok(())
    }

    /// Send `event` as a report from the resident HID device, which raw input and anti-cheat
    /// read as hardware. `false` leaves it to `SendInput`: no device / not ready (a stale or
    /// ring-less legacy driver), text, touch, an unmapped key, or an absolute point off the
    /// primary monitor (mouhid maps an absolute HID pointer onto the primary only).
    fn inject_hid(&mut self, event: &InputEvent) -> bool {
        use crate::mouse_windows::with_hid;
        let down = matches!(event.kind, InputKind::MouseButtonDown | InputKind::KeyDown);
        match event.kind {
            InputKind::MouseMove => with_hid(|m| m.move_by(event.x, event.y)).is_some(),
            InputKind::MouseMoveAbs => abs_desktop_px(event)
                .and_then(crate::stream_target::primary_hid_abs)
                .and_then(|(x, y)| with_hid(|m| m.move_to(x, y)))
                .is_some(),
            InputKind::MouseButtonDown | InputKind::MouseButtonUp => hid_button_bit(event.code)
                .and_then(|bit| with_hid(|m| m.button(bit, down)))
                .is_some(),
            InputKind::MouseScroll => {
                let horizontal = event.code == 1;
                with_hid(|m| m.scroll(horizontal, event.x)).is_some()
            }
            InputKind::KeyDown | InputKind::KeyUp => {
                let vk = (event.code & 0xff) as u16;
                let semantic = (event.flags & crate::KEY_FLAG_SEMANTIC_VK) != 0;
                let usage = if vk == crate::keymap::VK_PAUSE {
                    Some(crate::keymap::HID_USAGE_PAUSE)
                } else {
                    key_scan(vk, semantic, |vk| scan_ex(vk, semantic))
                        .and_then(|(scan, ext)| crate::keymap::scan_to_hid_usage(scan, ext))
                };
                usage.and_then(|u| with_hid(|m| m.key(u, down))).is_some()
            }
            _ => false,
        }
    }
}

impl Drop for SendInputInjector {
    fn drop(&mut self) {
        if let Some(h) = self.desktop.take() {
            // SAFETY: `h` is the `HDESK` this injector owned (moved out of `self.desktop`);
            // `CloseDesktop` runs once here in `Drop` on that still-valid handle, with no later use —
            // no double close.
            unsafe {
                let _ = CloseDesktop(h);
            }
        }
    }
}

impl InputInjector for SendInputInjector {
    fn inject(&mut self, event: &InputEvent) -> Result<()> {
        // No per-event desktop reattach — `send` reattaches lazily only on a short write (desktop
        // switch). The injector is bound to the input desktop at open() and follows switches on demand.
        if self.inject_hid(event) {
            return Ok(());
        }
        match event.kind {
            InputKind::MouseMove => {
                let mi = MOUSEINPUT {
                    dx: event.x,
                    dy: event.y,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE,
                    time: 0,
                    dwExtraInfo: 0,
                };
                self.send(&[mouse(mi)])
            }
            InputKind::MouseMoveAbs => {
                abs_move_input(event).map_or(Ok(()), |mi| self.send(&[mouse(mi)]))
            }
            InputKind::MouseButtonDown | InputKind::MouseButtonUp => {
                let down = event.kind == InputKind::MouseButtonDown;
                button_flags(event.code as u16, down).map_or(Ok(()), |(flag, data)| {
                    self.send(&[mouse(MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: data,
                        dwFlags: flag,
                        time: 0,
                        dwExtraInfo: 0,
                    })])
                })
            }
            InputKind::MouseScroll => {
                // GameStream WHEEL_DELTA(120) units. Windows WHEEL positive=up (matches GameStream —
                // no flip, unlike Wayland); HWHEEL positive=right (matches). x is 120-scaled already.
                let horizontal = event.code == 1;
                let mi = MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: event.x as u32, // signed wheel delta reinterpreted as DWORD
                    dwFlags: if horizontal {
                        MOUSEEVENTF_HWHEEL
                    } else {
                        MOUSEEVENTF_WHEEL
                    },
                    time: 0,
                    dwExtraInfo: 0,
                };
                self.send(&[mouse(mi)])
            }
            InputKind::KeyDown | InputKind::KeyUp => {
                let down = event.kind == InputKind::KeyDown;
                let vk = (event.code & 0xff) as u16;
                let semantic = (event.flags & crate::KEY_FLAG_SEMANTIC_VK) != 0;
                key_input(vk, semantic, down, |vk| scan_ex(vk, semantic))
                    .map_or(Ok(()), |ki| self.send(&[key(ki)]))
            }
            InputKind::TextInput => {
                let inputs: Vec<INPUT> = text_units(event.code).into_iter().map(key).collect();
                if inputs.is_empty() {
                    return Ok(());
                }
                self.send(&inputs)
            }
            // Gamepad goes through the XUSB backend.
            InputKind::GamepadButton
            | InputKind::GamepadAxis
            | InputKind::GamepadState
            | InputKind::GamepadRemove
            | InputKind::GamepadArrival => Ok(()),
            // The client can't capture Ctrl+Alt+Del (Winlogon owns it below every user-mode
            // hook), so it asks the host to raise the SAS itself. This session-1 serve process
            // CANNOT do it (an unsigned app's sas.dll!SendSAS is silently refused even at
            // SoftwareSASGeneration=3 — see sas.rs), so the session-0 supervisor does it via
            // the shared event; a bare `serve` on a dev box (no listener) falls back to a
            // direct call. Warn once on failure, not per press.
            InputKind::SecureAttention => {
                static SAS_FAILED: std::sync::atomic::AtomicBool =
                    std::sync::atomic::AtomicBool::new(false);
                let result = match crate::sas::request_sas() {
                    Ok(true) => {
                        tracing::info!("SAS: SecureAttention received — signalled the session-0 supervisor");
                        Ok(())
                    }
                    Ok(false) => match crate::sas::send_sas() {
                        Ok(()) => {
                            tracing::info!(
                                "SAS: SecureAttention received — raised directly (no supervisor listening)"
                            );
                            Ok(())
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                };
                if let Err(e) = result {
                    if !SAS_FAILED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                        tracing::warn!(error = %format!("{e:#}"), "SAS request failed");
                    }
                }
                Ok(())
            }
            // Wire touch → the PT_TOUCH synthetic pointer device (design/pen-tablet-input.md
            // §6; closes the historical SendInput no-op). Lazily created — a session that never
            // touches never creates one; a pre-1809 create failure latches back to the no-op.
            InputKind::TouchDown | InputKind::TouchMove | InputKind::TouchUp => {
                if self.touch.is_none() && !self.touch_failed {
                    match crate::pen::SyntheticTouch::create() {
                        Ok(t) => self.touch = Some(t),
                        Err(e) => {
                            self.touch_failed = true;
                            tracing::warn!(
                                error = %format!("{e:#}"),
                                "touch: synthetic pointer unavailable — wire touch stays a no-op"
                            );
                        }
                    }
                }
                if let Some(t) = self.touch.as_mut() {
                    t.apply(event);
                }
                Ok(())
            }
        }
    }
}

/// Client (0..w,0..h) → the STREAMED output's desktop rect ([`crate::stream_target`]; the whole
/// virtual desktop only as fallback) → 0..65535 over the virtual desktop for
/// MOUSEEVENTF_VIRTUALDESK. Mapping over the desktop alone is the Extend-topology offset bug the
/// pen plane exposed (design/pen-tablet-input.md): correct only when the streamed display IS the
/// whole desktop. `None` for a zero extent, which the contract drops.
fn abs_move_input(event: &InputEvent) -> Option<MOUSEINPUT> {
    let (ax, ay) = crate::stream_target::desktop_px_to_virtualdesk(abs_desktop_px(event)?);
    Some(MOUSEINPUT {
        dx: ax,
        dy: ay,
        mouseData: 0,
        dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        time: 0,
        dwExtraInfo: 0,
    })
}

/// The streamed-output desktop pixel an absolute move names. `None` for a zero extent.
fn abs_desktop_px(event: &InputEvent) -> Option<(i32, i32)> {
    let w = (event.flags >> 16) & 0xffff;
    let h = event.flags & 0xffff;
    if w == 0 || h == 0 {
        return None; // contract: drop zero extent
    }
    let cx = (event.x.clamp(0, w as i32)) as f64 / w as f64;
    let cy = (event.y.clamp(0, h as i32)) as f64 / h as f64;
    Some(crate::stream_target::map_normalized(cx, cy))
}

/// Wire button 1..=5 (left, middle, right, X1, X2) → HID button bit (primary, secondary, middle,
/// X1, X2). The two orders differ: wire 2 is the MIDDLE button, which HID numbers third.
fn hid_button_bit(code: u32) -> Option<u8> {
    Some(match code {
        1 => 0, // left → primary
        2 => 2, // middle → middle
        3 => 1, // right → secondary
        4 => 3, // X1
        5 => 4, // X2
        _ => return None,
    })
}

/// Wire mouse-button code (1=left, 2=middle, 3=right, 4/5=X) → the SendInput flag + data pair.
fn button_flags(code: u16, down: bool) -> Option<(MOUSE_EVENT_FLAGS, u32)> {
    Some(match code {
        1 => (
            if down {
                MOUSEEVENTF_LEFTDOWN
            } else {
                MOUSEEVENTF_LEFTUP
            },
            0,
        ),
        2 => (
            if down {
                MOUSEEVENTF_MIDDLEDOWN
            } else {
                MOUSEEVENTF_MIDDLEUP
            },
            0,
        ),
        3 => (
            if down {
                MOUSEEVENTF_RIGHTDOWN
            } else {
                MOUSEEVENTF_RIGHTUP
            },
            0,
        ),
        4 => (
            if down {
                MOUSEEVENTF_XDOWN
            } else {
                MOUSEEVENTF_XUP
            },
            XBUTTON1,
        ),
        5 => (
            if down {
                MOUSEEVENTF_XDOWN
            } else {
                MOUSEEVENTF_XUP
            },
            XBUTTON2,
        ),
        _ => return None,
    })
}

/// One key edge as a scancode input ([`key_scan`]). Pause make is E1 1D 45: scancode 0x45 is
/// NumLock and KEYEVENTF_EXTENDEDKEY invents E0+45, so Pause goes by `wVk` instead.
fn key_input(
    vk: u16,
    semantic: bool,
    down: bool,
    map: impl FnOnce(u16) -> u32,
) -> Option<KEYBDINPUT> {
    if vk == crate::keymap::VK_PAUSE {
        return Some(KEYBDINPUT {
            wVk: VIRTUAL_KEY(vk),
            wScan: 0,
            dwFlags: if down {
                KEYBD_EVENT_FLAGS(0)
            } else {
                KEYEVENTF_KEYUP
            },
            time: 0,
            dwExtraInfo: 0,
        });
    }
    let (scan, extended) = key_scan(vk, semantic, map)?;
    let mut flags = KEYEVENTF_SCANCODE;
    if extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if !down {
        flags |= KEYEVENTF_KEYUP;
    }
    Some(KEYBDINPUT {
        wVk: VIRTUAL_KEY(0),
        wScan: scan,
        dwFlags: flags,
        time: 0,
        dwExtraInfo: 0,
    })
}
use windows::Win32::UI::Input::KeyboardAndMouse::KEYBD_EVENT_FLAGS;

/// A key's set-1 scancode and E0 flag. Positional wire VKs (first-party clients) resolve through
/// the fixed US table — never through a layout (module docs). The table covers only the
/// layout-VARIANT typing area; everything else (F-row, nav, numpad, modifiers) is
/// layout-invariant and falls through to `map` (`MapVirtualKeyExW` — same result under any
/// layout, with its proven extended-bit handling). Semantic VKs (Moonlight) skip the table and
/// resolve under the FOREGROUND app's layout. 0 = unmappable → `None`.
fn key_scan(vk: u16, semantic: bool, map: impl FnOnce(u16) -> u32) -> Option<(u16, bool)> {
    let table = if semantic {
        None
    } else {
        positional_vk_to_scan(vk)
    };
    match table {
        // Typing area: never E0-extended (except where the table says otherwise, e.g. keypad Enter).
        Some(scan) => Some((scan, crate::keymap::vk_forced_extended(vk))),
        None => {
            let sc_ex = map(vk);
            (sc_ex != 0).then(|| {
                (
                    (sc_ex & 0xff) as u16,
                    (sc_ex & 0xe000) == 0xe000 || crate::keymap::vk_forced_extended(vk),
                )
            })
        }
    }
}

/// `MapVirtualKeyExW` VK → extended scancode, under the foreground app's layout for a semantic
/// VK and this thread's otherwise. 0 = unmappable.
fn scan_ex(vk: u16, semantic: bool) -> u32 {
    let hkl = if semantic { foreground_hkl() } else { None };
    // SAFETY: `MapVirtualKeyExW` is a pure value translation (VK → scancode); all three args are
    // by-value (`u32`, the `MAPVK_VK_TO_VSC_EX` map-type constant, an optional `HKL` handle used
    // only as a lookup key). It dereferences no pointer and returns a `u32`.
    unsafe { MapVirtualKeyExW(vk as u32, MAPVK_VK_TO_VSC_EX, hkl) }
}

/// Committed IME text: one Unicode scalar per event, injected as `KEYEVENTF_UNICODE` packets
/// (wScan = UTF-16 unit, no scancode/layout involved — the receiving app gets the character
/// verbatim via WM_CHAR). An astral-plane scalar (emoji) is its surrogate pair, each unit
/// down+up in order — exactly how Windows expects supplementary characters from unicode
/// injection. Empty for a lone surrogate, an out-of-range code, or a control character, which
/// rides the VK path (Enter/Backspace/Tab).
fn text_units(code: u32) -> Vec<KEYBDINPUT> {
    let Some(ch) = char::from_u32(code).filter(|c| !c.is_control()) else {
        return Vec::new();
    };
    let mut units = [0u16; 2];
    let mut out = Vec::with_capacity(4);
    for &unit in ch.encode_utf16(&mut units).iter() {
        for flags in [KEYEVENTF_UNICODE, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP] {
            out.push(KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: unit,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            });
        }
    }
    out
}

fn mouse(mi: MOUSEINPUT) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 { mi },
    }
}

fn key(ki: KEYBDINPUT) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 { ki },
    }
}

/// US-positional VK → set-1 make scancode for the layout-**variant** typing area (letters, the
/// digit row, OEM punctuation, the ISO 102nd key) and keypad Enter. The exact mirror of the
/// Linux host's `crate::vk_to_evdev` — for these keys the evdev code IS the set-1 scancode —
/// and of every first-party client's capture table, so the positional round trip is
/// identity-by-construction. Layout-invariant keys are deliberately absent (the
/// `MapVirtualKeyExW` fallback resolves them identically under any layout, with its proven
/// extended-key handling).
fn positional_vk_to_scan(vk: u16) -> Option<u16> {
    Some(match vk {
        // Keypad Enter, which clients send as VK_SEPARATOR and no layout maps: E0 1C.
        0x6C => 0x1C,                    // VK_SEPARATOR
        0x30 => 0x0B,                    // VK_0
        0x31..=0x39 => vk - 0x31 + 0x02, // VK_1..VK_9 → 0x02..0x0A
        0x41 => 0x1E,                    // A
        0x42 => 0x30,                    // B
        0x43 => 0x2E,                    // C
        0x44 => 0x20,                    // D
        0x45 => 0x12,                    // E
        0x46 => 0x21,                    // F
        0x47 => 0x22,                    // G
        0x48 => 0x23,                    // H
        0x49 => 0x17,                    // I
        0x4A => 0x24,                    // J
        0x4B => 0x25,                    // K
        0x4C => 0x26,                    // L
        0x4D => 0x32,                    // M
        0x4E => 0x31,                    // N
        0x4F => 0x18,                    // O
        0x50 => 0x19,                    // P
        0x51 => 0x10,                    // Q
        0x52 => 0x13,                    // R
        0x53 => 0x1F,                    // S
        0x54 => 0x14,                    // T
        0x55 => 0x16,                    // U
        0x56 => 0x2F,                    // V
        0x57 => 0x11,                    // W
        0x58 => 0x2D,                    // X
        0x59 => 0x15,                    // Y (US position — a QWERTZ host renders it as Z)
        0x5A => 0x2C,                    // Z (US position)
        0xBA => 0x27,                    // VK_OEM_1      ;:  (DE: ö)
        0xBB => 0x0D,                    // VK_OEM_PLUS   =+
        0xBC => 0x33,                    // VK_OEM_COMMA  ,<
        0xBD => 0x0C,                    // VK_OEM_MINUS  -_  (DE: ß)
        0xBE => 0x34,                    // VK_OEM_PERIOD .>
        0xBF => 0x35,                    // VK_OEM_2      /?
        0xC0 => 0x29,                    // VK_OEM_3      `~  (DE: ^)
        0xDB => 0x1A,                    // VK_OEM_4      [{  (DE: ü)
        0xDC => 0x2B,                    // VK_OEM_5      \|
        0xDD => 0x1B,                    // VK_OEM_6      ]}
        0xDE => 0x28,                    // VK_OEM_7      '"  (DE: ä)
        0xE2 => 0x56,                    // VK_OEM_102    <>| (ISO key next to left shift)
        _ => return None,
    })
}

/// The keyboard layout of the thread owning the foreground window — the layout the app receiving
/// our injected scancodes will decode them under (Sunshine's model for semantic Moonlight VKs).
/// `None` when there is no foreground window (secure desktop, transient) — the caller then falls
/// back to the current thread's layout, today's behavior.
fn foreground_hkl() -> Option<HKL> {
    // SAFETY: three read-only queries. `GetForegroundWindow` takes nothing and returns a possibly
    // null `HWND` (checked). `GetWindowThreadProcessId` reads the window's owning thread id (the
    // process-id out-param is `None`, allowed). `GetKeyboardLayout` maps a thread id to its input
    // locale by value. No pointer we own is dereferenced; a stale/foreign `tid` yields a null HKL,
    // which is filtered.
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_invalid() {
            return None;
        }
        let tid = GetWindowThreadProcessId(hwnd, None);
        let hkl = GetKeyboardLayout(tid);
        (!hkl.is_invalid()).then_some(hkl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The positional table must mirror the Linux host's `vk_to_evdev` exactly — for the typing
    /// area the evdev code IS the set-1 scancode, so any divergence would make the same wire VK
    /// land on different physical keys on the two hosts. Keypad Enter is the one exception: its
    /// evdev code (KEY_KPENTER=96) differs from its scancode (0x1C) even though the physical key
    /// is the same.
    #[test]
    fn positional_table_mirrors_linux_vk_to_evdev() {
        const EXCEPTIONS: &[(u16, u16, u16)] = &[(0x6C, 0x1C, 96)]; // (vk, scancode, evdev)
        let mut checked = 0;
        for vk in 0x01..=0xFEu16 {
            if let Some(scan) = positional_vk_to_scan(vk) {
                let evdev = EXCEPTIONS
                    .iter()
                    .find(|(k, _, _)| *k == vk)
                    .map(|&(_, s, e)| {
                        assert_eq!(scan, s, "vk 0x{vk:02X}: keypad-Enter scancode");
                        e
                    })
                    .unwrap_or(scan);
                assert_eq!(
                    Some(evdev),
                    crate::vk_to_evdev(vk as u8),
                    "vk 0x{vk:02X}: sendinput scancode diverges from vk_to_evdev"
                );
                checked += 1;
            }
        }
        // 48 typing-area keys + keypad Enter (0x6C).
        assert_eq!(checked, 49, "typing-area coverage changed unexpectedly");
    }

    /// The German-scramble regression pins: the US-position VKs the first-party clients send for
    /// the physical Y/Z/ö/ü keys must resolve to those physical positions, not through a layout.
    #[test]
    fn positional_pins_for_the_qwertz_scramble() {
        assert_eq!(positional_vk_to_scan(0x59), Some(0x15)); // VK_Y → US-Y position (QWERTZ: Z key)
        assert_eq!(positional_vk_to_scan(0x5A), Some(0x2C)); // VK_Z → US-Z position (QWERTZ: Y key)
        assert_eq!(positional_vk_to_scan(0xBA), Some(0x27)); // VK_OEM_1 → ;: position (QWERTZ: ö)
        assert_eq!(positional_vk_to_scan(0xDB), Some(0x1A)); // VK_OEM_4 → [{ position (QWERTZ: ü)
                                                             // Layout-invariant keys stay out of the table (resolved via MapVirtualKeyExW).
        assert_eq!(positional_vk_to_scan(0x70), None); // VK_F1
        assert_eq!(positional_vk_to_scan(0x0D), None); // VK_RETURN
        assert_eq!(positional_vk_to_scan(0xA0), None); // VK_LSHIFT
    }

    /// Keypad Enter is E0 1C even though `MapVirtualKeyExW` knows no VK_SEPARATOR.
    #[test]
    fn keypad_enter_is_extended_return() {
        let ki = key_input(0x6C, false, true, |_| 0).expect("keypad Enter maps");
        assert_eq!(ki.wScan, 0x1C);
        assert!(ki.dwFlags.contains(KEYEVENTF_EXTENDEDKEY));
    }

    #[test]
    fn wire_buttons_one_to_five_map_and_nothing_else_does() {
        assert_eq!(button_flags(5, true).unwrap().1, XBUTTON2);
        assert_eq!(button_flags(3, false).unwrap().0, MOUSEEVENTF_RIGHTUP);
        assert!(button_flags(0, true).is_none());
        assert!(button_flags(6, true).is_none());
    }

    /// A positional VK never asks the layout; a semantic one does, and keeps its E0 bit. Pause
    /// rides `wVk`: its scancode is NumLock's.
    #[test]
    fn key_input_takes_the_table_for_positional_and_the_layout_for_semantic() {
        let ki = key_input(0x59, false, true, |_| panic!("positional must not map")).unwrap();
        assert_eq!((ki.wScan, ki.dwFlags), (0x15, KEYEVENTF_SCANCODE));
        let ki = key_input(0x59, true, false, |_| 0xe02c).unwrap();
        assert_eq!(ki.wScan, 0x2c);
        assert_eq!(
            ki.dwFlags,
            KEYEVENTF_SCANCODE | KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP
        );
        assert!(key_input(0x0D, false, true, |_| 0).is_none(), "unmappable drops");
        let pause = key_input(crate::keymap::VK_PAUSE, false, true, |_| panic!()).unwrap();
        assert_eq!(
            (pause.wVk, pause.wScan),
            (VIRTUAL_KEY(crate::keymap::VK_PAUSE), 0)
        );
    }

    #[test]
    fn text_is_utf16_units_down_then_up() {
        assert_eq!(text_units('a' as u32).len(), 2);
        let pair = text_units(0x1F600);
        assert_eq!(pair.len(), 4);
        assert_eq!((pair[0].wScan, pair[2].wScan), (0xD83D, 0xDE00));
        assert_eq!(pair[1].dwFlags, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP);
        assert!(text_units(0x0A).is_empty(), "control characters ride the VK path");
        assert!(text_units(0xD800).is_empty(), "a lone surrogate drops");
    }

    /// The HID path reuses the scancode resolution, then the keyboard-page table. Wire button 2
    /// is the middle one, which HID numbers third.
    #[test]
    fn keys_and_buttons_reach_their_hid_usages() {
        let usage = |vk, sc_ex| {
            key_scan(vk, false, |_| sc_ex)
                .and_then(|(scan, ext)| crate::keymap::scan_to_hid_usage(scan, ext))
        };
        assert_eq!(usage(0x41, 0), Some(0x04)); // A, positional table
        assert_eq!(usage(0x26, 0xE048), Some(0x52)); // Up, E0 48
        assert_eq!(usage(0xA3, 0x1D), Some(0xE4)); // right Ctrl, forced E0
        assert_eq!(usage(0x6C, 0), Some(0x58)); // keypad Enter
        assert_eq!(crate::keymap::HID_USAGE_PAUSE, 0x48);
        let bits: Vec<_> = (1..=6).map(hid_button_bit).collect();
        assert_eq!(bits, [Some(0), Some(2), Some(1), Some(3), Some(4), None]);
    }
}
