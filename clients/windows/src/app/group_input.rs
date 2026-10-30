//! Group control ("群控"): while the enlarged wall tile is open, the operator's keyboard and
//! mouse are mirrored into every selected tile's session — one gesture lands on N hosts.
//!
//! Two capture lanes, because the two halves of input arrive differently in this shell:
//!
//! * **Pointer position and buttons** come from the overlay's reactor pointer handlers
//!   (element-relative logical coordinates — exactly what the letterbox mapping wants) and
//!   enter through [`pointer_move`] / [`pointer_button`].
//! * **Wheel and keys** have no reactor event, so a dedicated thread holds a
//!   `WH_MOUSE_LL` / `WH_KEYBOARD_LL` pair for the process's lifetime, gated cheaply on
//!   "the overlay is open AND our window is foreground". Nothing is swallowed — the hooks
//!   observe and mirror only (Ctrl+Alt+Del-level input can never be hooked anyway, and a
//!   swallowed Alt+Tab would be worse than a local echo).
//!
//! Broadcast targets ([`targets`]): with 群控 on, every selected host's live tile (all live
//! tiles when nothing is selected); with it off, just the enlarged tile. Every target gets
//! the same NORMALIZED pointer position — hosts at different resolutions each map it onto
//! their own screen, which is exactly what "do the same thing on all of them" means.

use super::{Shared, live};
use yunhuan_core::input::{InputEvent, InputKind};
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// The group-control state, held in [`Shared::group`] (UI thread and hook thread both touch
/// it — hence the Mutex). Selection keys are `KnownHost` record ids (see
/// [`super::wall::host_key`]), stable across a first connect's fingerprint learn.
#[derive(Default)]
pub(crate) struct GroupState {
    /// The ticked hosts (record ids) — the wall pulls up only these when non-empty, and they
    /// are the 群控 broadcast set.
    pub(crate) selected: std::collections::HashSet<String>,
    /// 群控开关: input on the enlarged view broadcasts to every selected live tile. Off =
    /// only the enlarged tile receives it (plain single-machine remote control).
    pub(crate) broadcast: bool,
    /// The enlarged tile's host id; `Some` = the overlay is open (one of the hooks' gates).
    /// (The in-app overlay was retired in favour of a real session window; this stays as the
    /// hooks' master switch should a future overlay return.)
    pub(crate) enlarged: Option<String>,
    /// The control-eligible grid tile the pointer is currently over (host id; set by the
    /// card face's enter/exit handlers). With 群控 on this makes the grid itself a control
    /// surface: keys/wheel broadcast while the pointer rides any selected tile.
    pub(crate) pointer_tile: Option<String>,
    /// The open 主控 control window's host id. The window itself is identified by the
    /// presenter's "YunhuanSession" window property (its visible title carries no stable
    /// marker anymore). With 群控 on, input aimed at that window is mirrored onto every
    /// OTHER ticked host — the 连连控 "放大主视图同步" behaviour: the control host gets
    /// input natively from its own session, the mirrors reach the rest.
    pub(crate) control_window: Option<String>,
}

/// The live broadcast set: 群控 on → the selected hosts' live tiles (or every live tile when
/// nothing is selected); off → only the enlarged tile. Dead tiles drop out silently — a tile
/// whose session ended simply stops receiving (its status text says why on its card).
fn targets(shared: &Shared) -> Vec<Arc<live::LiveTile>> {
    let group = shared.group.lock().unwrap();
    let wall = shared.wall.lock().unwrap();
    let Some(w) = wall.as_ref() else {
        return Vec::new();
    };
    if group.broadcast {
        w.tiles
            .iter()
            .filter(|t| {
                !t.dead.load(Ordering::SeqCst)
                    && (group.selected.is_empty() || group.selected.contains(&t.host_id))
            })
            .cloned()
            .collect()
    } else {
        group
            .enlarged
            .as_ref()
            .and_then(|id| w.tiles.iter().find(|t| &t.host_id == id))
            .filter(|t| !t.dead.load(Ordering::SeqCst))
            .cloned()
            .into_iter()
            .collect()
    }
}

/// True while any control surface is live: the (retired) overlay is open, or 群控 on with
/// the pointer over a control-eligible grid tile, or 群控 on with the control window open.
/// The cheap gate every hook runs before doing any work.
fn active(shared: &Shared) -> bool {
    let g = shared.group.lock().unwrap();
    g.enlarged.is_some()
        || (g.broadcast && (g.pointer_tile.is_some() || g.control_window.is_some()))
}

fn send_all(shared: &Shared, kind: InputKind, code: u32, x: i32, y: i32, flags: u32) {
    let ev = InputEvent {
        kind,
        _pad: [0; 3],
        code,
        x,
        y,
        flags,
    };
    for t in targets(shared) {
        live::send_input(&t, &ev);
    }
}

/// Send one event to an explicit tile set (the control-window mirror set).
fn send_to(targets: &[Arc<live::LiveTile>], kind: InputKind, code: u32, x: i32, y: i32, flags: u32) {
    let ev = InputEvent {
        kind,
        _pad: [0; 3],
        code,
        x,
        y,
        flags,
    };
    for t in targets {
        live::send_input(t, &ev);
    }
}

/// A control surface's pointer move: `view_x/view_y` are element-relative logical
/// coordinates on the SOURCE surface (the overlay's video, or a grid tile's face — identified
/// by `source`); that tile's `fit` map (rewritten by its canvas on every draw) turns them
/// into the host frame's pixel coordinates, which go on the wire as `MouseMoveAbs` with the
/// frame extent in `flags`. The host normalizes x/w, y/h, so every broadcast target maps the
/// same RELATIVE point onto its own screen — different resolutions just work.
pub(crate) fn pointer_move(shared: &Shared, source: &str, view_x: f64, view_y: f64) {
    let fit = {
        let wall = shared.wall.lock().unwrap();
        wall.as_ref()
            .and_then(|w| w.tiles.iter().find(|t| t.host_id == source))
            .and_then(|t| *t.fit.lock().unwrap())
    };
    let Some((ox, oy, scale, fw, fh)) = fit else {
        return; // no frame drawn yet — nowhere to point at
    };
    let fx = ((view_x - ox) / scale).round().clamp(0.0, fw as f64) as i32;
    let fy = ((view_y - oy) / scale).round().clamp(0.0, fh as f64) as i32;
    send_all(
        shared,
        InputKind::MouseMoveAbs,
        0,
        fx,
        fy,
        ((fw & 0xffff) << 16) | (fh & 0xffff),
    );
}

/// A mouse-button transition on the overlay video element. `code` is the wire's GameStream
/// button id (1 left, 2 middle, 3 right — the same vocabulary `pf-presenter` sends).
pub(crate) fn pointer_button(shared: &Shared, code: u32, down: bool) {
    send_all(
        shared,
        if down {
            InputKind::MouseButtonDown
        } else {
            InputKind::MouseButtonUp
        },
        code,
        0,
        0,
        0,
    );
}

/// The reactor's pointer events report the CURRENT button trio, not which one changed
/// (`PointerEventInfo` has no per-button transition), so the transition is recovered by
/// diffing against the last reported state. Called from the overlay's pressed AND released
/// handlers (UI thread only — the thread_local is safe).
pub(crate) fn pointer_buttons(shared: &Shared, left: bool, middle: bool, right: bool) {
    use std::cell::Cell;
    std::thread_local! {
        static LAST: Cell<(bool, bool, bool)> = const { Cell::new((false, false, false)) };
    }
    let last = LAST.with(|l| l.replace((left, middle, right)));
    for (was, now, code) in [(last.0, left, 1u32), (last.1, middle, 2), (last.2, right, 3)] {
        if was != now {
            pointer_button(shared, code, now);
        }
    }
}


/// A control-eligible grid tile's pointer enter/exit (the other half of the wheel/keys
/// gate): `Some(host_id)` while the pointer rides that tile, `None` on exit.
pub(crate) fn set_pointer_tile(shared: &Shared, tile: Option<String>) {
    shared.group.lock().unwrap().pointer_tile = tile;
}

// ── Batch ops (群控任务栏, the 连连控 checklist: 发送剪贴板 / 快捷操作 / …) ─────────────

/// The batch-op target set: every SELECTED live tile — or every live tile when nothing is
/// selected (the same rule the broadcast arm uses). Dead tiles drop out.
pub(crate) fn batch_targets(shared: &Shared) -> Vec<Arc<live::LiveTile>> {
    let g = shared.group.lock().unwrap();
    let wall = shared.wall.lock().unwrap();
    let Some(w) = wall.as_ref() else {
        return Vec::new();
    };
    w.tiles
        .iter()
        .filter(|t| {
            !t.dead.load(Ordering::SeqCst)
                && (g.selected.is_empty() || g.selected.contains(&t.host_id))
        })
        .cloned()
        .collect()
}

/// Broadcast a key combo to every selected host: downs in order, ups in reverse. VK codes —
/// the same vocabulary the presenter sends (host injector takes VK verbatim).
pub(crate) fn send_combo(shared: &Shared, vks: &[u32]) {
    for t in batch_targets(shared) {
        for &vk in vks {
            live::send_input(
                &t,
                &InputEvent {
                    kind: InputKind::KeyDown,
                    _pad: [0; 3],
                    code: vk,
                    x: 0,
                    y: 0,
                    flags: 0,
                },
            );
        }
        for &vk in vks.iter().rev() {
            live::send_input(
                &t,
                &InputEvent {
                    kind: InputKind::KeyUp,
                    _pad: [0; 3],
                    code: vk,
                    x: 0,
                    y: 0,
                    flags: 0,
                },
            );
        }
    }
}

/// Push clipboard text to every selected host as COMMITTED text — one TextInput event per
/// Unicode scalar (the host injects KEYEVENTF_UNICODE: layout-independent, CJK included,
/// lands in password fields too). '\n' goes as a Return press (the injector drops control
/// scalars by contract). Returns the number of hosts it went to (0 = nothing selected/live).
pub(crate) fn send_text(shared: &Shared, text: &str) -> usize {
    let targets = batch_targets(shared);
    let n = targets.len();
    for t in targets {
        for ch in text.chars() {
            if ch == '\n' || ch == '\r' {
                // Return, not a control scalar (the injector drops those by contract).
                send_combo_one(&t, 0x0D);
            } else if !ch.is_control() {
                live::send_input(
                    &t,
                    &InputEvent {
                        kind: InputKind::TextInput,
                        _pad: [0; 3],
                        code: ch as u32,
                        x: 0,
                        y: 0,
                        flags: 0,
                    },
                );
            }
        }
    }
    n
}

fn send_combo_one(t: &live::LiveTile, vk: u32) {
    for kind in [InputKind::KeyDown, InputKind::KeyUp] {
        live::send_input(
            t,
            &InputEvent {
                kind,
                _pad: [0; 3],
                code: vk,
                x: 0,
                y: 0,
                flags: 0,
            },
        );
    }
}

// ── Control-window mirroring (群控主视图同步) ─────────────────────────────────────────

/// The mirror set while the control window is foreground: every selected live tile EXCEPT
/// the control host's own (it receives the session's native input — mirroring it too would
/// double every event).
pub(crate) fn mirror_targets(shared: &Shared) -> Vec<Arc<live::LiveTile>> {
    let excluded = shared.group.lock().unwrap().control_window.clone();
    batch_targets(shared)
        .into_iter()
        .filter(|t| Some(&t.host_id) != excluded.as_ref())
        .collect()
}

/// Which of our windows is foreground.
#[cfg(windows)]
#[derive(PartialEq)]
enum Foreground {
    /// The shell (title "电鳗云电脑") — grid tiles control via their own reactor handlers.
    Shell,
    /// The 主控 control session window (identified by its "YunhuanSession" window property).
    Control,
    Other,
}

#[cfg(windows)]
fn foreground_title() -> String {
    use windows::Win32::winuser::{GetForegroundWindow, GetWindowTextW};
    // SAFETY: GetForegroundWindow returns a borrowed handle valid for the call;
    // GetWindowTextW writes into our fixed buffer and returns its length.
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return String::new();
        }
        let mut buf = [0u16; 256];
        let n = GetWindowTextW(hwnd, &mut buf);
        String::from_utf16_lossy(&buf[..n as usize])
    }
}

#[cfg(windows)]
fn foreground() -> Foreground {
    use windows::Win32::winuser::{GetForegroundWindow, GetPropW};
    use windows::core::w;
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.0.is_null() {
        return Foreground::Other;
    }
    let title = foreground_title();
    if title == "电鳗云电脑" {
        return Foreground::Shell;
    }
    // Session windows are tagged with the "YunhuanSession" window property (stamped by the
    // presenter at creation) — the visible title is now just "主机名 · 分辨率", with no
    // stable prefix to match on.
    // SAFETY: `hwnd` is the live foreground window; the property name is a static wide literal.
    if !unsafe { GetPropW(hwnd, w!("YunhuanSession")) }.0.is_null() {
        return Foreground::Control;
    }
    Foreground::Other
}

/// The control window's CLIENT area in screen coordinates (the session window is all video)
/// — the pointer mapping reference for mirroring. The window is found by the presenter's
/// "YunhuanSession" window property (EnumWindows), not its title. `None` when no control
/// window exists.
#[cfg(windows)]
fn control_client_rect() -> Option<(i32, i32, u32, u32)> {
    use windows::Win32::minwindef::LPARAM;
    use windows::Win32::windef::{HWND, POINT, RECT};
    use windows::Win32::winuser::{ClientToScreen, EnumWindows, GetClientRect, GetPropW};
    use windows::core::{w, BOOL};

    std::thread_local! {
        static FOUND: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    unsafe extern "system" fn walker(hwnd: HWND, _lp: LPARAM) -> BOOL {
        // SAFETY: `hwnd` is a live window handed to the callback by EnumWindows; the property
        // name is a static wide literal.
        if !unsafe { GetPropW(hwnd, w!("YunhuanSession")) }.0.is_null() {
            FOUND.with(|f| f.set(hwnd.0 as usize));
            return BOOL(0); // found — stop enumerating
        }
        BOOL(1)
    }
    FOUND.with(|f| f.set(0));
    // SAFETY: EnumWindows with our live callback; LPARAM unused.
    unsafe {
        let _ = EnumWindows(Some(walker), LPARAM(0));
    }
    let raw = FOUND.with(|f| f.get());
    if raw == 0 {
        return None;
    }
    // SAFETY: the handle names a window EnumWindows just returned; both calls write our
    // stack values against it.
    unsafe {
        let hwnd = HWND(raw as *mut core::ffi::c_void);
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);
        let mut pt = POINT { x: 0, y: 0 };
        let _ = ClientToScreen(hwnd, &mut pt);
        let (w, h) = (
            (rc.right - rc.left).max(1) as u32,
            (rc.bottom - rc.top).max(1) as u32,
        );
        Some((pt.x, pt.y, w, h))
    }
}

/// Install the process-lifetime low-level hooks on their own message-loop thread. Idempotent
/// — the hosts page calls this once at startup; later calls are no-ops.
pub(crate) fn install(shared: &Arc<Shared>) {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("pf-group-input".into())
            .spawn(move || unsafe { hook_loop(shared) })
            .ok();
    });
}


#[cfg(windows)]
unsafe fn hook_loop(shared: Arc<Shared>) {
    use windows::Win32::minwindef::{LPARAM, LRESULT, WPARAM};
    use windows::Win32::winuser::*;

    unsafe extern "system" fn keyboard(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
        // SAFETY: `l` points at a live KBDLLHOOKSTRUCT for HC_ACTION (the LL-hook contract),
        // and `ptr` is the Arc leaked for the process lifetime at hook install.
        unsafe {
            let ptr = HOOK_SHARED.with(|s| s.get());
            if code == HC_ACTION && !ptr.is_null() {
                let shared = &*ptr;
                let broadcast = shared.group.lock().unwrap().broadcast;
                if broadcast {
                    // Shell: mirror only while the pointer rides a control-eligible tile.
                    // Control window: mirror everything to the OTHER ticked hosts (its own
                    // host gets the session's native input).
                    let mirror = match foreground() {
                        Foreground::Shell => {
                            shared.group.lock().unwrap().pointer_tile.is_some()
                                .then(|| batch_targets(shared))
                        }
                        Foreground::Control => Some(mirror_targets(shared)),
                        Foreground::Other => None,
                    };
                    if let Some(ts) = mirror {
                        let kb = &*(l.0 as *const KBDLLHOOKSTRUCT);
                        let (down, up) = (
                            matches!(w.0 as i32, WM_KEYDOWN | WM_SYSKEYDOWN),
                            matches!(w.0 as i32, WM_KEYUP | WM_SYSKEYUP),
                        );
                        if down || up {
                            send_to(
                                &ts,
                                if down { InputKind::KeyDown } else { InputKind::KeyUp },
                                kb.vkCode,
                                0,
                                0,
                                0,
                            );
                        }
                    }
                }
            }
            CallNextHookEx(None, code, w, l)
        }
    }

    unsafe extern "system" fn mouse(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
        // SAFETY: same hook contract as `keyboard` — `l` is a live MSLLHOOKSTRUCT here.
        unsafe {
            let ptr = HOOK_SHARED.with(|s| s.get());
            if code == HC_ACTION && !ptr.is_null() {
                let shared = &*ptr;
                if active(shared) {
                    let msg = w.0 as i32;
                    let ms = &*(l.0 as *const MSLLHOOKSTRUCT);
                    match foreground() {
                        // Shell: the grid's own reactor handlers do moves/buttons; the hook
                        // only carries the wheel (no reactor event exists for it).
                        Foreground::Shell => {
                            let wheel =
                                matches!(msg, WM_MOUSEWHEEL | WM_MOUSEHWHEEL);
                            if wheel {
                                let inside = {
                                    let g = shared.group.lock().unwrap();
                                    g.enlarged.is_some()
                                        || (g.broadcast && g.pointer_tile.is_some())
                                };
                                if inside {
                                    let delta =
                                        ((ms.mouseData >> 16) & 0xffff) as i16 as i32;
                                    if delta != 0 {
                                        // WHEEL_DELTA(120) units, positive = up / right;
                                        // code 0 = vertical, 1 = horizontal.
                                        let axis = if msg == WM_MOUSEWHEEL { 0 } else { 1 };
                                        send_all(
                                            shared,
                                            InputKind::MouseScroll,
                                            axis,
                                            delta,
                                            0,
                                            0,
                                        );
                                    }
                                }
                            }
                        }
                        // The control window is another PROCESS (punktfunk-session); nothing
                        // reactor-side sees its input, so the hook mirrors everything:
                        // pointer moves mapped through its client rect, buttons, wheel — onto
                        // the other ticked hosts (its own host is fed by the session itself).
                        Foreground::Control
                            if shared.group.lock().unwrap().broadcast =>
                        {
                            let ts = mirror_targets(shared);
                            if !ts.is_empty() {
                                match msg {
                                    WM_MOUSEMOVE => {
                                        if let Some((x0, y0, cw, ch)) =
                                            control_client_rect()
                                        {
                                            let (rx, ry) =
                                                (ms.pt.x - x0, ms.pt.y - y0);
                                            if rx >= 0 && ry >= 0
                                                && rx < cw as i32
                                                && ry < ch as i32
                                            {
                                                send_to(
                                                    &ts,
                                                    InputKind::MouseMoveAbs,
                                                    0,
                                                    rx,
                                                    ry,
                                                    ((cw & 0xffff) << 16)
                                                        | (ch & 0xffff),
                                                );
                                            }
                                        }
                                    }
                                    WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN
                                    | WM_RBUTTONUP | WM_MBUTTONDOWN | WM_MBUTTONUP => {
                                        if let Some((x0, y0, cw, ch)) =
                                            control_client_rect()
                                        {
                                            let (rx, ry) =
                                                (ms.pt.x - x0, ms.pt.y - y0);
                                            if rx >= 0 && ry >= 0
                                                && rx < cw as i32
                                                && ry < ch as i32
                                            {
                                                let btn = match msg {
                                                    WM_LBUTTONDOWN | WM_LBUTTONUP => 1,
                                                    WM_MBUTTONDOWN | WM_MBUTTONUP => 2,
                                                    _ => 3,
                                                };
                                                let down = matches!(
                                                    msg,
                                                    WM_LBUTTONDOWN
                                                        | WM_RBUTTONDOWN
                                                        | WM_MBUTTONDOWN
                                                );
                                                send_to(
                                                    &ts,
                                                    if down {
                                                        InputKind::MouseButtonDown
                                                    } else {
                                                        InputKind::MouseButtonUp
                                                    },
                                                    btn,
                                                    0,
                                                    0,
                                                    0,
                                                );
                                            }
                                        }
                                    }
                                    WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
                                        let delta =
                                            ((ms.mouseData >> 16) & 0xffff) as i16 as i32;
                                        if delta != 0 {
                                            let axis =
                                                if msg == WM_MOUSEWHEEL { 0 } else { 1 };
                                            send_to(
                                                &ts,
                                                InputKind::MouseScroll,
                                                axis,
                                                delta,
                                                0,
                                                0,
                                            );
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            CallNextHookEx(None, code, w, l)
        }
    }

    // The shared pointer both hooks read. A thread_local holding the Arc's raw pointer; the
    // Arc itself is leaked for the process lifetime (the hooks live that long anyway).
    std::thread_local! {
        static HOOK_SHARED: std::cell::Cell<*const Shared> = const { std::cell::Cell::new(std::ptr::null()) };
    }
    HOOK_SHARED.with(|s| s.set(Arc::into_raw(shared)));

    // SAFETY: hook install + the message pump are plain Win32 calls with valid args; the
    // procs above uphold the LL-hook contract.
    unsafe {
        let kb = SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard), None, 0);
        let ms = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse), None, 0);
        if kb.0.is_null() || ms.0.is_null() {
            tracing::error!(
                "group-control hooks failed to install — wheel/keys will not broadcast"
            );
            return;
        }
        let mut msg = MSG::default();
        // LL hooks are delivered through this thread's message loop; it never exits (the hooks
        // are process-lifetime by design, gated cheaply on the overlay being open).
        loop {
            let r = GetMessageW(&mut msg, None, 0, 0);
            if r.0 <= 0 {
                return;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// Non-Windows builds carry no hooks (the whole module is only reached from the Windows
/// shell); keep the API surface compiling there.
#[cfg(not(windows))]
unsafe fn hook_loop(_shared: Arc<Shared>) {}
