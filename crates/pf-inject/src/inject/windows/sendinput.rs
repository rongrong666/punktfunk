//! Windows input injection via `SendInput` (Win32 KeyboardAndMouse) — the Windows analogue of
//! [`super::wlr`]: absolute mouse mapped over the streamed output's rect
//! ([`crate::stream_target`]), relative mouse for games, scancode keyboard, scroll, buttons. Survives UAC/lock desktop switches with Sunshine's
//! retry-on-failure model: the thread stays bound to its desktop and only reattaches
//! (`OpenInputDesktop`/`SetThreadDesktop`) when `SendInput` reports a short write (the input
//! desktop switched) — no per-event reattach overhead.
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
    /// Session keyboard route (driver-level virtual keyboard vs `SendInput`) — see [`KeyRoute`].
    kb_route: KeyRoute,
    /// Currently-held keys in press order — the stuck-key guard's bookkeeping.
    kb_pressed: Vec<PressedKey>,
    /// Session mouse route (driver-level virtual mouse vs `SendInput`) — same stuck-button
    /// discipline as the keyboard route (win32k keeps PER-DEVICE button state).
    ms_route: KeyRoute,
    /// Currently-held mouse buttons (bit0=left … bit4=X2) — bookkeeping updates BEFORE dispatch.
    ms_buttons: u8,
    /// Sub-detent wheel remainders for the driver route (HID wheel reports are whole detents;
    /// SendInput accepts fractional 120-units natively). Cleared on every route switch.
    wheel_acc: DetentAccumulator,
    pan_acc: DetentAccumulator,
}

/// Whole-detent accumulator for the driver's i8 wheel field: the wire protocol sends 120-scaled
/// deltas (one detent = 120) and high-resolution wheels send FRACTIONS — truncating per event
/// would silently eat slow scrolls, so the remainder carries forward. Pure (unit-tested).
#[derive(Default)]
struct DetentAccumulator {
    rem: f32,
}

impl DetentAccumulator {
    /// Feed one 120-scaled delta; returns the whole detents to emit now (clamped to the HID
    /// logical range — an oversize single event loses its overshoot, same as any i8 wheel).
    fn push(&mut self, delta120: i32) -> i8 {
        let detents = delta120 as f32 / 120.0 + self.rem;
        let whole = detents.trunc();
        self.rem = detents - whole;
        (whole as i32).clamp(-127, 127) as i8
    }
}

/// Which route session keyboard events currently take. The transition is where stuck keys are
/// born: win32k keeps PER-DEVICE key state, so a key that went DOWN on one route and UP on the
/// other would stay logically held forever. [`SendInputInjector::inject_key`] therefore flushes
/// the old route on every switch (and re-presses held keys on the new one).
#[derive(Clone, Copy, PartialEq)]
enum KeyRoute {
    SendInput,
    Driver,
}

/// One held key, resolved for BOTH routes (the flush needs to reproduce it on either).
#[derive(Clone, Copy)]
struct PressedKey {
    scan: u16,
    extended: bool,
    usage: u8,
}

// SAFETY: `SendInputInjector` holds only an `Option<HDESK>` (a desktop handle). The host creates
// and drives it from a single dedicated injector thread; the handle is opened, rebound, and closed
// on whichever thread owns the value, and the type is not `Sync`, so there is never concurrent
// access. A desktop `HDESK` is not thread-affine for ownership (`CloseDesktop` works from any
// thread; `SetThreadDesktop` rebinds the current thread), so transferring ownership via `Send` is
// sound.
unsafe impl Send for SendInputInjector {}

impl SendInputInjector {
    pub fn open() -> Result<Self> {
        let mut me = Self {
            desktop: None,
            touch: None,
            touch_failed: false,
            kb_route: KeyRoute::SendInput,
            kb_pressed: Vec::new(),
            ms_route: KeyRoute::SendInput,
            ms_buttons: 0,
            wheel_acc: DetentAccumulator::default(),
            pan_acc: DetentAccumulator::default(),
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
    /// switched out from under us, e.g. into UAC/lock) do we reattach to the now-current input desktop
    /// and retry once. This serves both the normal and secure desktops with no steady-state overhead.
    fn send(&mut self, inputs: &[INPUT]) -> Result<()> {
        // SAFETY: `inputs` is a live `&[INPUT]` slice that outlives this synchronous `SendInput`
        // call; `size_of::<INPUT>()` is the exact per-element stride Win32 requires as `cbSize`. The
        // call only reads the array (one event per element) and returns the count injected.
        let n = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
        if n as usize == inputs.len() {
            return Ok(());
        }
        // Short write → the input desktop likely changed. Reattach + retry once.
        self.reattach_input_desktop();
        // SAFETY: same as the first `SendInput` — `inputs` is the identical live slice outliving the
        // call and `cbSize == size_of::<INPUT>()`; only re-issued after reattaching the input desktop.
        let n = unsafe { SendInput(inputs, size_of::<INPUT>() as i32) };
        if n as usize != inputs.len() {
            anyhow::bail!(
                "SendInput injected {n}/{} events (blocked desktop?)",
                inputs.len()
            );
        }
        Ok(())
    }

    /// Route one RESOLVED key event: the driver-level virtual keyboard when it is usable,
    /// `SendInput` otherwise — with the route-switch flush that makes stuck keys impossible.
    ///
    /// The flush contract (win32k keeps PER-DEVICE key state, so a down on route A + an up on
    /// route B = a key held forever):
    ///   * leaving the driver: `release_all_driver()` publishes the all-up report FIRST (the
    ///     driver's whole state vanishes in one report — keyboards are state devices), then held
    ///     keys are re-pressed via `SendInput`;
    ///   * leaving `SendInput`: every held key is released via `SendInput`, then re-pressed on
    ///     the driver (its state machine starts empty and rebuilds from the re-presses);
    ///   * bookkeeping updates BEFORE dispatch, so a dispatch error never desyncs the held set
    ///     from what the OS believes.
    /// Key repeat needs no special case: a repeat KeyDown re-presses an already-held key — the
    /// driver state machine dedupes it, and kbdclass generates OS-level repeat from the held key
    /// exactly like a physical keyboard.
    fn inject_key(&mut self, scan: u16, extended: bool, down: bool) -> Result<()> {
        let Some(usage) = super::keyboard_windows::scan_ex_to_hid_usage(scan, extended) else {
            return Ok(()); // unmappable → drop, same as the pre-driver SendInput path
        };
        let want = if super::keyboard_windows::keyboard_ready() {
            KeyRoute::Driver
        } else {
            KeyRoute::SendInput
        };
        if want != self.kb_route {
            let held = self.kb_pressed.clone();
            match self.kb_route {
                KeyRoute::Driver => super::keyboard_windows::release_all_driver(),
                KeyRoute::SendInput => {
                    for k in &held {
                        self.send(&[key(keybd(k.scan, k.extended, false))])?;
                    }
                }
            }
            self.kb_route = want;
            for k in held.iter().copied() {
                self.dispatch_key(&k, true)?;
            }
        }
        let k = PressedKey {
            scan,
            extended,
            usage,
        };
        if down {
            self.kb_pressed.retain(|p| p.usage != usage);
            self.kb_pressed.push(k);
        } else {
            self.kb_pressed.retain(|p| p.usage != usage);
        }
        self.dispatch_key(&k, down)
    }

    /// Send one event down the CURRENT route, falling back to `SendInput` (with a re-press of
    /// the held set) if the driver path dies mid-flight.
    fn dispatch_key(&mut self, k: &PressedKey, down: bool) -> Result<()> {
        match self.kb_route {
            KeyRoute::SendInput => self.send(&[key(keybd(k.scan, k.extended, down))]),
            KeyRoute::Driver => {
                if super::keyboard_windows::inject_key(k.usage, down) {
                    Ok(())
                } else {
                    // Readiness flipped between the check and the enqueue (keeper gone → devnode
                    // gone → Windows already released the driver's keys itself). Switch back and
                    // rebuild the held set on SendInput, then serve this event there.
                    self.kb_route = KeyRoute::SendInput;
                    let held = self.kb_pressed.clone();
                    for h in &held {
                        self.send(&[key(keybd(h.scan, h.extended, true))])?;
                    }
                    self.send(&[key(keybd(k.scan, k.extended, down))])
                }
            }
        }
    }

    /// Evaluate the mouse route for THIS event: `true` = the driver mouse serves it, `false` =
    /// serve it via `SendInput`. Performs the route-switch flush on any change — the
    /// stuck-button guard, same contract as the keyboard's `inject_key`:
    ///   * leaving the driver: `release_all_buttons_driver()` first (one zero-delta report with
    ///     an empty mask), then held buttons are re-pressed via `SendInput`;
    ///   * leaving `SendInput`: every held button is released via `SendInput`, then re-pressed on
    ///     the driver (its mask rebuilds from the re-press).
    /// Sub-detent wheel remainders are dropped on a switch (they exist only for the driver's
    /// whole-detent quantization; a fraction of one detent is below any perceptible threshold).
    fn mouse_route(&mut self) -> Result<bool> {
        let want = if super::mouse_windows::mouse_inject_ready() {
            KeyRoute::Driver
        } else {
            KeyRoute::SendInput
        };
        if want == self.ms_route {
            return Ok(matches!(want, KeyRoute::Driver));
        }
        match self.ms_route {
            KeyRoute::Driver => super::mouse_windows::release_all_buttons_driver(),
            KeyRoute::SendInput => {
                for code in 1u8..=5 {
                    if self.ms_buttons & (1 << (code - 1)) != 0 {
                        let Some((flag, data)) = button_flags(code as u16, false) else {
                            continue;
                        };
                        self.send(&[mouse(MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: data,
                            dwFlags: flag,
                            time: 0,
                            dwExtraInfo: 0,
                        })])?;
                    }
                }
            }
        }
        self.ms_route = want;
        self.wheel_acc = DetentAccumulator::default();
        self.pan_acc = DetentAccumulator::default();
        // Re-press held buttons on the NEW route so a physically-held button never reads
        // released across the switch.
        if self.ms_buttons != 0 {
            match self.ms_route {
                KeyRoute::Driver => {
                    let _ = super::mouse_windows::inject_buttons(self.ms_buttons);
                }
                KeyRoute::SendInput => self.repress_buttons_sendinput()?,
            }
        }
        Ok(matches!(self.ms_route, KeyRoute::Driver))
    }

    /// SendInput-down every currently-held button (the re-press half of a mouse route switch
    /// INTO SendInput, or the mid-flight fallback).
    fn repress_buttons_sendinput(&mut self) -> Result<()> {
        for code in 1u8..=5 {
            if self.ms_buttons & (1 << (code - 1)) != 0 {
                let Some((flag, data)) = button_flags(code as u16, true) else {
                    continue;
                };
                self.send(&[mouse(MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: data,
                    dwFlags: flag,
                    time: 0,
                    dwExtraInfo: 0,
                })])?;
            }
        }
        Ok(())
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
        match event.kind {
            InputKind::MouseMove => {
                // Capture mode (FPS): relative deltas go 1:1 onto the driver mouse's relative
                // report — the game's raw input sees this device's HID stream. Larger-than-i16
                // deltas split into multiple reports.
                if !self.mouse_route()? {
                    let mi = MOUSEINPUT {
                        dx: event.x,
                        dy: event.y,
                        mouseData: 0,
                        dwFlags: MOUSEEVENTF_MOVE,
                        time: 0,
                        dwExtraInfo: 0,
                    };
                    return self.send(&[mouse(mi)]);
                }
                let mut xs = Vec::with_capacity(2);
                let mut ys = Vec::with_capacity(2);
                split_i16(event.x, &mut xs);
                split_i16(event.y, &mut ys);
                for i in 0..xs.len().max(ys.len()) {
                    let dx = xs.get(i).copied().unwrap_or(0);
                    let dy = ys.get(i).copied().unwrap_or(0);
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    if !super::mouse_windows::inject_relative(dx, dy) {
                        // Driver died mid-split: serve THIS chunk via SendInput and stay there
                        // (the next event re-evaluates readiness).
                        self.ms_route = KeyRoute::SendInput;
                        let mi = MOUSEINPUT {
                            dx: dx as i32,
                            dy: dy as i32,
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_MOVE,
                            time: 0,
                            dwExtraInfo: 0,
                        };
                        return self.send(&[mouse(mi)]);
                    }
                }
                Ok(())
            }
            InputKind::MouseMoveAbs => {
                let w = (event.flags >> 16) & 0xffff;
                let h = event.flags & 0xffff;
                if w == 0 || h == 0 {
                    return Ok(()); // contract: drop zero extent
                }
                // Client (0..w,0..h) → the STREAMED output's desktop rect
                // ([`crate::stream_target`]; the whole virtual desktop only as fallback) →
                // 0..65535 over the virtual desktop for MOUSEEVENTF_VIRTUALDESK. Mapping over
                // the desktop alone is the Extend-topology offset bug the pen plane exposed
                // (design/pen-tablet-input.md): correct only when the streamed display IS the
                // whole desktop. The mapping runs BEFORE the route choice so both routes aim at
                // the same pixel; the driver route then scales 0..65535 → the HID absolute
                // range (0..32767), which mouclass maps over the same virtual desktop —
                // positioning is EXACT either way (absolute-position devices are never
                // pointer-accelerated, unlike relative reports on the desktop).
                let cx = (event.x.clamp(0, w as i32)) as f64 / w as f64;
                let cy = (event.y.clamp(0, h as i32)) as f64 / h as f64;
                let px = crate::stream_target::map_normalized(cx, cy);
                let (ax, ay) = crate::stream_target::desktop_px_to_virtualdesk(px);
                if !self.mouse_route()? {
                    let mi = MOUSEINPUT {
                        dx: ax,
                        dy: ay,
                        mouseData: 0,
                        dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                        time: 0,
                        dwExtraInfo: 0,
                    };
                    return self.send(&[mouse(mi)]);
                }
                let (x15, y15) = (vdesk_to_abs15(ax), vdesk_to_abs15(ay));
                if !super::mouse_windows::inject_absolute(x15, y15) {
                    self.ms_route = KeyRoute::SendInput;
                    let mi = MOUSEINPUT {
                        dx: ax,
                        dy: ay,
                        mouseData: 0,
                        dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                        time: 0,
                        dwExtraInfo: 0,
                    };
                    return self.send(&[mouse(mi)]);
                }
                Ok(())
            }
            InputKind::MouseButtonDown | InputKind::MouseButtonUp => {
                let down = event.kind == InputKind::MouseButtonDown;
                let Some((flag, data)) = button_flags(event.code as u16, down) else {
                    return Ok(());
                };
                // Bookkeeping FIRST (the stuck-button guard: a held button is released through
                // the SAME route that pressed it — win32k keeps PER-DEVICE button state).
                let bit = 1u8 << (event.code as u8 - 1);
                if down {
                    self.ms_buttons |= bit;
                } else {
                    self.ms_buttons &= !bit;
                }
                if !self.mouse_route()? {
                    return self.send(&[mouse(MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: data,
                        dwFlags: flag,
                        time: 0,
                        dwExtraInfo: 0,
                    })]);
                }
                if !super::mouse_windows::inject_buttons(self.ms_buttons) {
                    // Driver died mid-flight: switch back, re-press what's held via SendInput,
                    // then serve this event there.
                    self.ms_route = KeyRoute::SendInput;
                    self.repress_buttons_sendinput()?;
                    return self.send(&[mouse(MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: data,
                        dwFlags: flag,
                        time: 0,
                        dwExtraInfo: 0,
                    })]);
                }
                Ok(())
            }
            InputKind::MouseScroll => {
                // GameStream WHEEL_DELTA(120) units. Windows WHEEL positive=up (matches GameStream —
                // no flip, unlike Wayland); HWHEEL positive=right (matches). x is 120-scaled already.
                // The driver's HID wheel is whole DETENTS (i8): the accumulator carries the
                // fractional remainder forward so high-resolution scrolls don't vanish.
                let horizontal = event.code == 1;
                if !self.mouse_route()? {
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
                    return self.send(&[mouse(mi)]);
                }
                let detents = if horizontal {
                    self.pan_acc.push(event.x)
                } else {
                    self.wheel_acc.push(event.x)
                };
                if detents == 0 {
                    return Ok(()); // sub-detent fraction — carried forward
                }
                let (wheel, pan) = if horizontal {
                    (0i8, detents)
                } else {
                    (detents, 0i8)
                };
                if !super::mouse_windows::inject_wheel(wheel, pan) {
                    self.ms_route = KeyRoute::SendInput;
                    let mi = MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: event.x as u32,
                        dwFlags: if horizontal {
                            MOUSEEVENTF_HWHEEL
                        } else {
                            MOUSEEVENTF_WHEEL
                        },
                        time: 0,
                        dwExtraInfo: 0,
                    };
                    return self.send(&[mouse(mi)]);
                }
                Ok(())
            }
            InputKind::KeyDown | InputKind::KeyUp => {
                let down = event.kind == InputKind::KeyDown;
                let vk = (event.code & 0xff) as u16;
                let semantic = (event.flags & crate::KEY_FLAG_SEMANTIC_VK) != 0;
                // Positional wire VKs (first-party clients) resolve through the fixed US table —
                // never through a layout (module docs). The table covers only the layout-VARIANT
                // typing area; everything else (F-row, nav, numpad, modifiers) is layout-invariant
                // and falls through to `MapVirtualKeyExW` (same result under any layout, and it
                // keeps the proven extended-bit handling). Semantic VKs (Moonlight) skip the table
                // and resolve under the FOREGROUND app's layout — the layout the receiving app
                // will decode our scancode with (Sunshine's model; the service thread's own layout
                // is not the user's). The driver keyboard shares this exact resolution: both
                // scancodes and HID usages name physical positions, so its usage table
                // (`keyboard_windows::scan_ex_to_hid_usage`) hangs off the same (scan, extended)
                // pair — layout semantics are settled HERE for both routes.
                let table = if semantic {
                    None
                } else {
                    positional_vk_to_scan(vk)
                };
                let (scan, extended) = match table {
                    Some(scan) => (scan, forced_extended(vk)), // typing area: never E0-extended
                    None => {
                        let hkl = if semantic { foreground_hkl() } else { None };
                        // SAFETY: `MapVirtualKeyExW` is a pure value translation (VK → scancode);
                        // all three args are by-value (`u32`, the `MAPVK_VK_TO_VSC_EX` map-type
                        // constant, an optional `HKL` handle used only as a lookup key). It
                        // dereferences no pointer and returns a `u32` — FFI-`unsafe` only.
                        let sc_ex = unsafe { MapVirtualKeyExW(vk as u32, MAPVK_VK_TO_VSC_EX, hkl) };
                        if sc_ex == 0 {
                            return Ok(()); // unmappable -> drop
                        }
                        (
                            (sc_ex & 0xff) as u16,
                            (sc_ex & 0xe000) == 0xe000 || forced_extended(vk),
                        )
                    }
                };
                self.inject_key(scan, extended, down)
            }
            InputKind::TextInput => {
                // Committed IME text: one Unicode scalar per event, injected as
                // `KEYEVENTF_UNICODE` packets (wScan = UTF-16 unit, no scancode/layout involved
                // — the receiving app gets the character verbatim via WM_CHAR). An astral-plane
                // scalar (emoji) is its surrogate pair, each unit down+up in order — exactly how
                // Windows expects supplementary characters from unicode injection.
                let Some(ch) = char::from_u32(event.code) else {
                    return Ok(()); // lone surrogate / out of range — drop
                };
                if ch.is_control() {
                    return Ok(()); // control chars ride the VK path (Enter/Backspace/Tab)
                }
                let mut units = [0u16; 2];
                let mut inputs: Vec<INPUT> = Vec::with_capacity(4);
                for &unit in ch.encode_utf16(&mut units).iter() {
                    for flags in [KEYEVENTF_UNICODE, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP] {
                        inputs.push(key(KEYBDINPUT {
                            wVk: VIRTUAL_KEY(0),
                            wScan: unit,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        }));
                    }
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
                            // Success is logged too: SendSAS returns void, so without this line
                            // the log cannot tell "event arrived, Winlogon refused" from "event
                            // never arrived" (an old host silently drops the unknown tag).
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

/// Build a scancode keyboard event (the form both the plain SendInput path and the route-switch
/// flush share).
fn keybd(scan: u16, extended: bool, down: bool) -> KEYBDINPUT {
    let mut flags = KEYEVENTF_SCANCODE;
    if extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if !down {
        flags |= KEYEVENTF_KEYUP;
    }
    KEYBDINPUT {
        wVk: VIRTUAL_KEY(0),
        wScan: scan,
        dwFlags: flags,
        time: 0,
        dwExtraInfo: 0,
    }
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

/// Split a wire relative delta (i32) into i16 report-sized chunks (sign-preserving). Pure.
fn split_i16(delta: i32, out: &mut Vec<i16>) {
    let mut rest = delta;
    while rest != 0 {
        let step = rest.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        out.push(step);
        rest -= step as i32;
    }
}

/// Scale a 0..=65535 virtual-desktop coordinate onto the HID absolute range 0..=32767 (mouclass
/// maps the device over the same virtual desktop). Pure.
fn vdesk_to_abs15(v: i32) -> u16 {
    (v.clamp(0, 65535) as u32 * 32767 / 65535) as u16
}

// VKs Windows wants flagged extended even when the scancode high bits aren't set: the editing
// cluster (Ins/Del/Home/End/PgUp/PgDn = 0x21..0x28, 0x2D, 0x2E), the Win keys (0x5B/0x5C/0x5D),
// RCtrl (0xA3), RAlt (0xA5), Pause (0x90). MAPVK_VK_TO_VSC_EX already encodes E0 for most; this is a
// thin safety net.
fn forced_extended(vk: u16) -> bool {
    matches!(
        vk,
        0x21..=0x28 | 0x2D | 0x2E | 0x5B | 0x5C | 0x5D | 0xA3 | 0xA5 | 0x90
    )
}

/// US-positional VK → set-1 make scancode for the layout-**variant** typing area (letters, the
/// digit row, OEM punctuation, the ISO 102nd key). The exact mirror of the Linux host's
/// `crate::vk_to_evdev` — for these keys the evdev code IS the set-1 scancode — and of
/// every first-party client's capture table, so the positional round trip is
/// identity-by-construction. Layout-invariant keys are deliberately absent (the
/// `MapVirtualKeyExW` fallback resolves them identically under any layout, with its proven
/// extended-key handling). All listed keys are plain make codes — never E0-extended.
fn positional_vk_to_scan(vk: u16) -> Option<u16> {
    Some(match vk {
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

    #[test]
    fn relative_deltas_split_into_i16_chunks() {
        let mut v = Vec::new();
        split_i16(0, &mut v);
        assert!(v.is_empty());
        split_i16(70000, &mut v);
        assert_eq!(v, [32767, 32767, 4466]);
        let mut v = Vec::new();
        split_i16(-70000, &mut v);
        assert_eq!(v, [-32768, -32768, -4464]);
        let mut v = Vec::new();
        split_i16(3, &mut v);
        assert_eq!(v, [3]);
        let mut v = Vec::new();
        split_i16(i32::MIN, &mut v);
        assert_eq!(v.iter().map(|s| *s as i32).sum::<i32>(), i32::MIN);
    }

    #[test]
    fn virtualdesk_scales_onto_the_hid_absolute_range() {
        assert_eq!(vdesk_to_abs15(0), 0);
        assert_eq!(vdesk_to_abs15(65535), 32767);
        assert_eq!(vdesk_to_abs15(32768), 16383); // (32768 * 32767) / 65535, truncated
        // Out-of-range wire values clamp, never wrap.
        assert_eq!(vdesk_to_abs15(-5), 0);
        assert_eq!(vdesk_to_abs15(70000), 32767);
    }

    #[test]
    fn detent_accumulator_carries_fractional_scrolls() {
        let mut a = DetentAccumulator::default();
        // A 120-unit notch is exactly one detent.
        assert_eq!(a.push(120), 1);
        // Three 40-unit hi-res ticks emit one detent on the third.
        assert_eq!(a.push(40), 0);
        assert_eq!(a.push(40), 0);
        assert_eq!(a.push(40), 1);
        // Negative fractions accumulate the same way.
        assert_eq!(a.push(-60), 0);
        assert_eq!(a.push(-60), -1);
        // Oversize single events clamp to the HID logical range.
        assert_eq!(a.push(120 * 500), 127);
        assert_eq!(a.push(-120 * 500), -127);
    }

    /// The positional table must mirror the Linux host's `vk_to_evdev` exactly — for the typing
    /// area the evdev code IS the set-1 scancode, so any divergence would make the same wire VK
    /// land on different physical keys on the two hosts.
    #[test]
    fn positional_table_mirrors_linux_vk_to_evdev() {
        let mut checked = 0;
        for vk in 0x01..=0xFEu16 {
            if let Some(scan) = positional_vk_to_scan(vk) {
                assert_eq!(
                    Some(scan),
                    crate::vk_to_evdev(vk as u8),
                    "vk 0x{vk:02X}: sendinput scancode diverges from vk_to_evdev"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 48, "typing-area coverage changed unexpectedly");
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
}
