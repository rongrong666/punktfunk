//! `--wall-frames <prefix>` — the wall's EMBEDDED mode: no SDL window. Each tile's decoded
//! frames go into a named shared-memory mapping, and operator input arrives as JSON lines
//! on stdin. Built for the k3 integration, which renders the wall inside its own desktop
//! application (Windows only — `wall::run` rejects the flag elsewhere).
//!
//! Frame contract, per tile N (host order in the wall spec):
//! - mapping `Local\<prefix>-tile<N>`: a 256-byte little-endian header (magic "YUNH",
//!   version, seqlock seq, width, height, format=1 IYUV420p, rest reserved/zero) followed
//!   by the payload: Y plane w*h bytes, then U and V at ceil(w/2)*ceil(h/2) each.
//! - auto-reset event `Local\<prefix>-tile<N>-event`, SetEvent after every written frame.
//!
//! The header is a single-writer seqlock: seq goes odd while a write is in flight and even
//! when the picture is stable — a consumer that sees seq change across its read retries.
//! Like the render loop, only the NEWEST frame is written (channels drain to their tail).
//!
//! Stdin contract (one JSON object per line, see [`proto::parse_stdin_line`]): `move` /
//! `button` / `wheel` / `key` at `tile` N, or `tile:-1` broadcasting to every live tile;
//! `exec` runs a client command at tile N or broadcasts with tile:-1, returning
//! `command_result`/`command_error` JSON on stdout. The control verbs `close` / `open` use a
//! CONCRETE tile N for k3's master-session takeover — `close` stops the tile's session AND
//! its WG relay (both joined, so the
//! host-side session slot and the loopback port pair are verifiably free when the
//! `{"tile":N,"ended":"closed by operator"}` line lands), `open` respawns the tile from
//! its spec entry into the SAME mapping/event names. A closed tile takes no input and is
//! excluded from broadcasts. A malformed line is a stdout `{"warn": …}` and never fatal.
//! stdin EOF means the parent went away — the wall exits with the session binary's usual
//! codes (0 once any tile connected, else 2).

#![cfg(any(target_os = "linux", windows))]

use crate::session_main::EXIT_CONNECT_FAILED;
#[cfg(windows)]
use crate::wall::Tile;

/// The platform-neutral core: frame layout, seqlock writer, stdin parsing and dispatch
/// mapping. Compiled wherever the real mode runs (Windows) and wherever tests run — on a
/// Linux build nothing else links it, which is exactly why it is a cfg'd submodule rather
/// than loose items that would trip the workspace's `-D warnings` dead-code gate.
#[cfg(any(windows, test))]
pub(crate) mod proto {
    use crate::wall::move_flags;
    use yunhuan_core::input::{InputEvent, InputKind};

    /// Frame header magic, "YUNH" little-endian.
    pub(crate) const SHM_MAGIC: u32 = 0x5955_4E48;
    /// Header version. Bumped only on a breaking layout change.
    pub(crate) const SHM_VERSION: u32 = 1;
    /// `format` value: IYUV / planar YUV 4:2:0, tightly packed planes, Y then U then V.
    pub(crate) const SHM_FORMAT_IYUV420P: u32 = 1;
    /// Header size in bytes; the payload starts exactly here. Generous on purpose —
    /// reserved fields cost nothing and a future field must not shift the payload offset.
    pub(crate) const SHM_HEADER_LEN: usize = 256;

    pub(crate) const OFF_MAGIC: usize = 0;
    pub(crate) const OFF_VERSION: usize = 4;
    pub(crate) const OFF_SEQ: usize = 8;
    pub(crate) const OFF_WIDTH: usize = 12;
    pub(crate) const OFF_HEIGHT: usize = 16;
    pub(crate) const OFF_FORMAT: usize = 20;

    /// IYUV420p payload size: luma w*h, chroma planes rounding UP (an odd luma edge still
    /// has a chroma sample covering it — same rule as `CpuPlanarFrame::chroma_dims`).
    pub(crate) fn iyuv_len(w: u32, h: u32) -> usize {
        let (cw, ch) = (w.div_ceil(2) as usize, h.div_ceil(2) as usize);
        w as usize * h as usize + 2 * cw * ch
    }

    /// Mapping capacity for a tile requesting `req_w`×`req_h`: header + 1.5× the requested
    /// payload. Join-mode admission can hand back a LARGER mode than asked; the headroom
    /// covers that, and a frame still too big is dropped + warned (recreating the mapping
    /// would invalidate the consumer's open handle — dropping one picture is the reliable
    /// choice).
    pub(crate) fn shm_capacity(req_w: u32, req_h: u32) -> usize {
        SHM_HEADER_LEN + iyuv_len(req_w, req_h) * 3 / 2
    }

    /// Why a frame write failed. Both variants mean "drop this frame"; the mapping and its
    /// seq stay untouched, so the previous (stable) picture remains readable.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum WriteError {
        /// Header + payload exceed the mapping's capacity.
        TooBig,
        /// A plane's byte length disagrees with the frame's own geometry.
        BadPlanes,
    }

    /// Initialize a fresh mapping's header: magic + version. Everything else is already
    /// zero — CreateFileMapping hands back zero-filled pages — and seq 0 (even) reads as
    /// "stable, no frame yet".
    pub(crate) fn init_header(buf: &mut [u8]) {
        buf[OFF_MAGIC..OFF_MAGIC + 4].copy_from_slice(&SHM_MAGIC.to_le_bytes());
        buf[OFF_VERSION..OFF_VERSION + 4].copy_from_slice(&SHM_VERSION.to_le_bytes());
    }

    /// Seqlock-write one IYUV420p frame into the mapped buffer: odd seq, header fields,
    /// planes back-to-back, even seq. Returns the new (even) seq. Single-writer — the wall
    /// loop owns the mapping; the reader lives in ANOTHER process, so the seq stores are
    /// volatile and fenced to keep payload copies from drifting out from between them.
    // `allow` (crate-wide deny in main.rs): the volatile seq stores are the seqlock —
    // raw-pointer writes into the caller's buffer are the whole point of this function.
    #[allow(unsafe_code)]
    pub(crate) fn write_planes(
        buf: &mut [u8],
        seq: u32,
        w: u32,
        h: u32,
        planes: [&[u8]; 3],
    ) -> Result<u32, WriteError> {
        let (cw, ch) = (w.div_ceil(2) as usize, h.div_ceil(2) as usize);
        let want = [w as usize * h as usize, cw * ch, cw * ch];
        if planes.iter().zip(want).any(|(p, n)| p.len() != n) {
            return Err(WriteError::BadPlanes);
        }
        if buf.len() < SHM_HEADER_LEN + iyuv_len(w, h) {
            return Err(WriteError::TooBig);
        }
        // SAFETY: the pointer comes from `buf` and every access stays below
        // SHM_HEADER_LEN + iyuv_len(w, h) <= buf.len(). Single writer; no alias outlives
        // this call.
        unsafe {
            let seqp = buf.as_mut_ptr().add(OFF_SEQ).cast::<u32>();
            seqp.write_volatile(seq.wrapping_add(1)); // odd: write in flight
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        }
        buf[OFF_MAGIC..OFF_MAGIC + 4].copy_from_slice(&SHM_MAGIC.to_le_bytes());
        buf[OFF_VERSION..OFF_VERSION + 4].copy_from_slice(&SHM_VERSION.to_le_bytes());
        buf[OFF_WIDTH..OFF_WIDTH + 4].copy_from_slice(&w.to_le_bytes());
        buf[OFF_HEIGHT..OFF_HEIGHT + 4].copy_from_slice(&h.to_le_bytes());
        buf[OFF_FORMAT..OFF_FORMAT + 4].copy_from_slice(&SHM_FORMAT_IYUV420P.to_le_bytes());
        let mut off = SHM_HEADER_LEN;
        for p in planes {
            buf[off..off + p.len()].copy_from_slice(p);
            off += p.len();
        }
        // SAFETY: same buffer and bounds as above.
        unsafe {
            let seqp = buf.as_mut_ptr().add(OFF_SEQ).cast::<u32>();
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            seqp.write_volatile(seq.wrapping_add(2)); // even: stable
        }
        Ok(seq.wrapping_add(2))
    }

    /// One parsed stdin line. `tile` is the target index or -1 for the broadcast group.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum StdinCmd {
        /// Frame-pixel coordinates. `basis` is the sender's reference frame size (fw, fh):
        /// when present, each tile rescales x/y into its OWN frame; without it x/y pass
        /// through unchanged.
        Move {
            tile: i32,
            x: i32,
            y: i32,
            basis: Option<(u32, u32)>,
        },
        /// code = the wall's mouse-button vocabulary (1 left, 2 middle, 3 right).
        Button { tile: i32, code: u32, down: bool },
        /// WHEEL_DELTA units (120 = one notch), positive = up / right.
        Wheel {
            tile: i32,
            delta: i32,
            horizontal: bool,
        },
        /// Windows VK code, sent as-is (k3 is on Windows and has VKs natively) — no
        /// scancode translation, flags stay 0 like the wall's keymap path.
        Key { tile: i32, vk: u32, down: bool },
        /// Operator close (k3's master-session takeover): stop the tile's session + relay.
        /// Control, not input — [`resolve`] maps it to nothing; the loop acts on it.
        Close { tile: i32 },
        /// Operator reopen: respawn the tile from its spec entry. Same control-only
        /// treatment as [`StdinCmd::Close`].
        Open { tile: i32 },
        Exec {
            tile: i32,
            request: yunhuan_core::quic::commandstream::CommandRequest,
        },
    }

    impl StdinCmd {
        fn tile(&self) -> i32 {
            match self {
                Self::Move { tile, .. }
                | Self::Button { tile, .. }
                | Self::Wheel { tile, .. }
                | Self::Key { tile, .. }
                | Self::Close { tile }
                | Self::Open { tile }
                | Self::Exec { tile, .. } => *tile,
            }
        }
    }

    /// Parse one stdin line into a command. Strict on the fields a verb needs (a half-typed
    /// gesture must not reach a host), lenient on extras (unknown fields are ignored, so
    /// the contract can grow without breaking older peers).
    pub(crate) fn parse_stdin_line(line: &str) -> Result<StdinCmd, String> {
        let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("json: {e}"))?;
        let tile = v
            .get("tile")
            .and_then(|t| t.as_i64())
            .ok_or("missing integer \"tile\"")?;
        if !(-1..=i32::MAX as i64).contains(&tile) {
            return Err(format!("tile {tile} out of range (-1 = broadcast)"));
        }
        let tile = tile as i32;
        let i32_field = |name: &str| -> Result<i32, String> {
            let n = v
                .get(name)
                .and_then(|x| x.as_i64())
                .ok_or_else(|| format!("missing integer \"{name}\""))?;
            i32::try_from(n).map_err(|_| format!("\"{name}\" {n} out of range"))
        };
        let down_field = || -> Result<bool, String> {
            v.get("down")
                .and_then(|d| d.as_bool())
                .ok_or_else(|| "missing boolean \"down\"".to_string())
        };
        match v.get("type").and_then(|t| t.as_str()) {
            Some("move") => {
                let basis = match (v.get("fw"), v.get("fh")) {
                    (None, None) => None,
                    (Some(f), Some(h)) => match (f.as_u64(), h.as_u64()) {
                        (Some(f), Some(h))
                            if (1..=0xffff).contains(&f) && (1..=0xffff).contains(&h) =>
                        {
                            Some((f as u32, h as u32))
                        }
                        _ => return Err("\"fw\"/\"fh\" must be in 1..=65535".to_string()),
                    },
                    _ => return Err("\"fw\" and \"fh\" must come together".to_string()),
                };
                Ok(StdinCmd::Move {
                    tile,
                    x: i32_field("x")?,
                    y: i32_field("y")?,
                    basis,
                })
            }
            Some("button") => {
                let code = v
                    .get("button")
                    .and_then(|b| b.as_u64())
                    .ok_or("missing integer \"button\"")?;
                if !(1..=3).contains(&code) {
                    return Err(format!(
                        "button {code} out of range (1 left, 2 middle, 3 right)"
                    ));
                }
                Ok(StdinCmd::Button {
                    tile,
                    code: code as u32,
                    down: down_field()?,
                })
            }
            Some("wheel") => Ok(StdinCmd::Wheel {
                tile,
                delta: i32_field("delta")?,
                horizontal: v
                    .get("horizontal")
                    .and_then(|h| h.as_bool())
                    .unwrap_or(false),
            }),
            Some("key") => {
                let vk = v
                    .get("vk")
                    .and_then(|k| k.as_u64())
                    .ok_or("missing integer \"vk\"")?;
                if vk > 0xff {
                    return Err(format!("vk {vk} out of range (Windows VK codes are 8-bit)"));
                }
                Ok(StdinCmd::Key {
                    tile,
                    vk: vk as u32,
                    down: down_field()?,
                })
            }
            Some("exec") => {
                let request = serde_json::from_value(v).map_err(|e| format!("exec: {e}"))?;
                Ok(StdinCmd::Exec { tile, request })
            }
            Some("close") => {
                // Close/open steer ONE tile's lifecycle; broadcasting them makes no sense.
                if tile == -1 {
                    return Err(
                        "close needs a concrete tile (-1 broadcast not allowed)".to_string()
                    );
                }
                Ok(StdinCmd::Close { tile })
            }
            Some("open") => {
                if tile == -1 {
                    return Err("open needs a concrete tile (-1 broadcast not allowed)".to_string());
                }
                Ok(StdinCmd::Open { tile })
            }
            Some(other) => Err(format!("unknown type {other:?}")),
            None => Err("missing string \"type\"".to_string()),
        }
    }

    /// Per-tile dispatch context for [`resolve`]: `alive` = session not dead AND not
    /// operator-closed; `frame` = the tile's current frame size, which absolute moves need
    /// as their coordinate space.
    pub(crate) struct Sink {
        pub(crate) alive: bool,
        pub(crate) frame: Option<(u32, u32)>,
    }

    /// A tile slot's lifecycle state, as the close/open verbs see it. Pure decision data —
    /// the loop maps its `Option<Tile>` onto this before consulting [`close_acts`] /
    /// [`open_respawns`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum SlotState {
        /// Session running or connecting.
        Live,
        /// Session ended/failed on its own — nothing to stop, but reopenable.
        Dead,
        /// Closed by the operator (or never spawned successfully) — reopenable.
        Closed,
    }

    /// `close` is idempotent: only a LIVE tile owns a session/relay to stop; dead and
    /// already-closed tiles are silent no-ops (the ended/error line already went out).
    pub(crate) fn close_acts(state: SlotState) -> bool {
        state == SlotState::Live
    }

    /// `open` respawns anything not live — a naturally-ended tile recovers the same way an
    /// operator-closed one does. A live tile is a no-op (the loop warns).
    pub(crate) fn open_respawns(state: SlotState) -> bool {
        state != SlotState::Live
    }

    /// Map one stdin command onto concrete wire events as `(tile index, InputEvent)` pairs.
    /// Broadcast (`tile` -1) fans out to every ALIVE tile; a move rescales x/y from the
    /// sender's basis into each tile's own frame (mixed-resolution hosts each map their
    /// own), or passes the coordinates through unchanged when no basis came along. A tile
    /// without a frame yet drops moves — it has no coordinate space — but still takes
    /// buttons/keys/wheel. Dead, operator-closed or out-of-range targets resolve to
    /// nothing; the caller's `send_ev` additionally skips tiles whose connector hasn't
    /// landed. Close/open are control verbs and resolve to no events by construction.
    pub(crate) fn resolve(cmd: &StdinCmd, sinks: &[Sink]) -> Vec<(usize, InputEvent)> {
        let targets: Vec<usize> = if cmd.tile() == -1 {
            (0..sinks.len()).filter(|&i| sinks[i].alive).collect()
        } else {
            let i = cmd.tile() as usize;
            if i < sinks.len() && sinks[i].alive {
                vec![i]
            } else {
                Vec::new()
            }
        };
        let ev = |kind: InputKind, code: u32, x: i32, y: i32, flags: u32| InputEvent {
            kind,
            _pad: [0; 3],
            code,
            x,
            y,
            flags,
        };
        let mut out = Vec::with_capacity(targets.len());
        for i in targets {
            let event = match cmd {
                StdinCmd::Move { x, y, basis, .. } => {
                    let Some((fw, fh)) = sinks[i].frame else {
                        continue;
                    };
                    let (mx, my) = match basis {
                        Some((bw, bh)) => (
                            (*x as f64 * fw as f64 / *bw as f64).round() as i32,
                            (*y as f64 * fh as f64 / *bh as f64).round() as i32,
                        ),
                        None => (*x, *y),
                    };
                    ev(InputKind::MouseMoveAbs, 0, mx, my, move_flags(fw, fh))
                }
                StdinCmd::Button { code, down, .. } => ev(
                    if *down {
                        InputKind::MouseButtonDown
                    } else {
                        InputKind::MouseButtonUp
                    },
                    *code,
                    0,
                    0,
                    0,
                ),
                StdinCmd::Wheel {
                    delta, horizontal, ..
                } => ev(InputKind::MouseScroll, u32::from(*horizontal), *delta, 0, 0),
                StdinCmd::Key { vk, down, .. } => ev(
                    if *down {
                        InputKind::KeyDown
                    } else {
                        InputKind::KeyUp
                    },
                    *vk,
                    0,
                    0,
                    0,
                ),
                // Control verbs carry no input event — the loop acts on them directly.
                StdinCmd::Close { .. } | StdinCmd::Open { .. } | StdinCmd::Exec { .. } => continue,
            };
            out.push((i, event));
        }
        out
    }
}

// The Win32 side: mapping + event objects. `deny(unsafe_code)` is crate-wide (main.rs);
// the raw FFI calls here carry per-call SAFETY comments like the rest of the workspace.
#[cfg(windows)]
#[allow(unsafe_code)]
mod shm {
    use super::proto::{self, WriteError};
    use pf_client_core::video::CpuPlanarFrame;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_ALL_ACCESS,
        MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};

    /// One tile's frame sink: the file mapping (256-byte header + IYUV payload) and the
    /// auto-reset event the consumer waits on.
    pub(crate) struct Shm {
        mapping: HANDLE,
        event: HANDLE,
        view: MEMORY_MAPPED_VIEW_ADDRESS,
        capacity: usize,
        seq: u32,
        pub(crate) name: String,
        pub(crate) event_name: String,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    impl Shm {
        pub(crate) fn create(prefix: &str, tile: usize, capacity: usize) -> Result<Shm, String> {
            let name = format!("Local\\{prefix}-tile{tile}");
            let event_name = format!("{name}-event");
            let name_w = wide(&name);
            let event_w = wide(&event_name);
            // SAFETY: INVALID_HANDLE_VALUE as the backing file asks for a pagefile mapping;
            // null security attributes = defaults; the wide name is NUL-terminated and
            // outlives the call.
            let mapping = unsafe {
                CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    (capacity as u64 >> 32) as u32,
                    capacity as u32,
                    name_w.as_ptr(),
                )
            };
            if mapping.is_null() {
                // SAFETY: no parameters; reads the thread's last error.
                let err = unsafe { GetLastError() };
                return Err(format!("CreateFileMappingW {name}: error {err}"));
            }
            // SAFETY: `mapping` is a live mapping object `capacity` bytes long; the view
            // covers it fully.
            let view = unsafe { MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, capacity) };
            if view.Value.is_null() {
                // SAFETY: as above; `mapping` is ours to close on the way out.
                unsafe {
                    let err = GetLastError();
                    CloseHandle(mapping);
                    return Err(format!("MapViewOfFile {name}: error {err}"));
                }
            }
            // SAFETY: null security attributes = defaults; manual-reset FALSE makes the
            // event auto-reset (one waiter wakes per frame); the name is NUL-terminated.
            let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, event_w.as_ptr()) };
            if event.is_null() {
                // SAFETY: as above; the view and mapping are ours to release.
                unsafe {
                    let err = GetLastError();
                    UnmapViewOfFile(view);
                    CloseHandle(mapping);
                    return Err(format!("CreateEventW {event_name}: error {err}"));
                }
            }
            // SAFETY: the view is mapped read-write for `capacity` bytes.
            proto::init_header(unsafe {
                std::slice::from_raw_parts_mut(view.Value.cast::<u8>(), capacity)
            });
            Ok(Shm {
                mapping,
                event,
                view,
                capacity,
                seq: 0,
                name,
                event_name,
            })
        }

        pub(crate) fn capacity(&self) -> usize {
            self.capacity
        }

        /// Write one frame through the seqlock and pulse the event. Oversize/malformed
        /// frames come back as Err for the caller to drop + warn.
        pub(crate) fn write(&mut self, frame: &CpuPlanarFrame) -> Result<(), WriteError> {
            // SAFETY: the view is mapped read-write for `capacity` bytes and the wall loop
            // is the only writer.
            let buf = unsafe {
                std::slice::from_raw_parts_mut(self.view.Value.cast::<u8>(), self.capacity)
            };
            self.seq = proto::write_planes(
                buf,
                self.seq,
                frame.width,
                frame.height,
                [frame.plane(0), frame.plane(1), frame.plane(2)],
            )?;
            // SAFETY: `event` is a live event object we own.
            if unsafe { SetEvent(self.event) } == 0 {
                // SAFETY: no parameters; reads the thread's last error.
                tracing::warn!("SetEvent {}: error {}", self.event_name, unsafe {
                    GetLastError()
                });
            }
            Ok(())
        }
    }

    impl Drop for Shm {
        fn drop(&mut self) {
            // SAFETY: the view and both handles are live and owned by self.
            unsafe {
                UnmapViewOfFile(self.view);
                CloseHandle(self.mapping);
                CloseHandle(self.event);
            }
        }
    }
}

/// The embedded wall loop (Windows): no SDL — pump tile events and stdin, write newest
/// frames to shared memory. Same stdout contract and exit-code rule as the windowed wall,
/// plus the stdin close/open verbs for k3's master-session takeover. Owns the spec +
/// identity so `open` can respawn a tile exactly as startup did.
///
/// Slots are indexed by SPEC-HOST order — the tile number in every stdout line, shm name
/// and stdin verb. `None` = closed (operator `close`, or a spawn that never succeeded);
/// reopenable via `open`. The wall stays up while stdin is open AND at least one tile is
/// live or operator-parked; every tile dying on its own still exits the process.
#[cfg(windows)]
pub(crate) fn run(spec: crate::wall::WallSpec, identity: (String, String), prefix: &str) -> u8 {
    use crate::wall::{json_string, on_tile_event, send_ev, spawn_tile, WallSpec};
    use pf_client_core::video::DecodedImage;
    use proto::{
        close_acts, open_respawns, parse_stdin_line, resolve, shm_capacity, Sink, SlotState,
        StdinCmd,
    };
    use std::io::BufRead;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    /// Stop a tile's session + relay and JOIN both threads: when `close` (or the respawn
    /// half of `open`) returns, the host-side session slot is verifiably released and the
    /// tile's loopback pair is free to rebind — the determinism the takeover orchestration
    /// exists for. Cheap on an already-dead tile (both threads have exited).
    fn stop_tile(tile: &mut Tile) {
        tile.handle.stop.store(true, Ordering::SeqCst);
        if let Some(stop) = &tile.relay_stop {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(thread) = tile.handle.thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = tile.relay_thread.take() {
            let _ = thread.join();
        }
    }

    fn slot_state(slot: &Option<Tile>) -> SlotState {
        match slot {
            Some(t) if !t.dead => SlotState::Live,
            Some(_) => SlotState::Dead,
            None => SlotState::Closed,
        }
    }

    /// Route one input command (move/button/wheel/key) to its tile(s). Closed slots hold no
    /// tile and dead tiles are filtered by `resolve`; `send_ev` quietly skips the rest
    /// (still connecting, wedged host).
    fn dispatch(cmd: &StdinCmd, slots: &[Option<Tile>], frame_size: &[Option<(u32, u32)>]) {
        let sinks: Vec<Sink> = slots
            .iter()
            .zip(frame_size)
            .map(|(s, f)| Sink {
                alive: matches!(s, Some(t) if !t.dead),
                frame: *f,
            })
            .collect();
        for (i, ev) in resolve(cmd, &sinks) {
            if let Some(Some(tile)) = slots.get(i) {
                send_ev(tile, ev.kind, ev.code, ev.x, ev.y, ev.flags);
            }
        }
    }

    fn exec_command(
        tile: i32,
        request: &yunhuan_core::quic::commandstream::CommandRequest,
        slots: &[Option<Tile>],
    ) {
        let targets: Vec<usize> = if tile == -1 {
            (0..slots.len()).collect()
        } else if tile >= 0 {
            vec![tile as usize]
        } else {
            Vec::new()
        };
        for i in targets {
            let conn = slots
                .get(i)
                .and_then(Option::as_ref)
                .filter(|tile| !tile.dead)
                .and_then(|tile| tile.connector.as_ref())
                .map(|connector| connector.connection());
            if let Some(conn) = conn {
                pf_presenter::command::execute_wall(i, conn, request.clone());
            } else {
                println!(
                    "{}",
                    serde_json::json!({
                        "type": "command_error",
                        "tile": i,
                        "id": request.id,
                        "error": "no active host connection",
                    })
                );
            }
        }
    }

    /// One stdin command: the control verbs mutate the slot set, input verbs dispatch.
    fn handle_stdin(
        cmd: &StdinCmd,
        slots: &mut [Option<Tile>],
        spec: &WallSpec,
        identity: &(String, String),
        shms: &[Option<shm::Shm>],
        frame_size: &mut [Option<(u32, u32)>],
        parked: &mut usize,
    ) {
        match cmd {
            StdinCmd::Exec { tile, request } => exec_command(*tile, request, slots),
            StdinCmd::Close { tile } => {
                let i = *tile as usize;
                let Some(slot) = slots.get_mut(i) else {
                    println!(
                        "{{\"warn\":{}}}",
                        json_string(&format!("close: tile {i} out of range"))
                    );
                    return;
                };
                if !close_acts(slot_state(slot)) {
                    return; // idempotent: dead/closed tiles are silent no-ops
                }
                let mut tile = slot.take().expect("a live slot holds a tile");
                stop_tile(&mut tile);
                drop(tile);
                *parked += 1;
                println!("{{\"tile\":{i},\"ended\":\"closed by operator\"}}");
            }
            StdinCmd::Open { tile } => {
                let i = *tile as usize;
                let Some(slot) = slots.get_mut(i) else {
                    println!(
                        "{{\"warn\":{}}}",
                        json_string(&format!("open: tile {i} out of range"))
                    );
                    return;
                };
                if !open_respawns(slot_state(slot)) {
                    println!(
                        "{{\"warn\":{}}}",
                        json_string(&format!("open: tile {i} is already live"))
                    );
                    return;
                }
                // A naturally-ended tile still holds its relay ports + session handle —
                // stop + join both before the respawn rebinds the same loopback pair.
                if let Some(mut old) = slot.take() {
                    stop_tile(&mut old);
                }
                match spawn_tile(&spec.hosts[i], spec.bitrate_kbps, crate::wall::validated_fps(spec.fps), identity, spec.low_power) {
                    Ok(new_tile) => {
                        *slot = Some(new_tile);
                        *parked = parked.saturating_sub(1);
                        // The first frame of the new session re-announces frame_size.
                        frame_size[i] = None;
                        // Same mapping/event names as startup (k3 never re-opens them); the
                        // line repeats so the state transition reads like a fresh startup.
                        if let Some(s) = &shms[i] {
                            println!(
                                "{{\"tile\":{i},\"shm\":{},\"event\":{}}}",
                                json_string(&s.name),
                                json_string(&s.event_name)
                            );
                        }
                    }
                    Err(e) => println!("{{\"tile\":{i},\"error\":{}}}", json_string(&e)),
                }
            }
            input => dispatch(input, slots, frame_size),
        }
    }

    let n = spec.hosts.len();

    // One mapping + event per spec host UP FRONT — even a tile that fails to spawn gets
    // its mapping, so a later `open` writes into the name k3 already knows. A mapping
    // failure is reported like a spawn failure; the tile may still stream later, it just
    // has no sink until then.
    let mut shms: Vec<Option<shm::Shm>> = Vec::with_capacity(n);
    for (i, host) in spec.hosts.iter().enumerate() {
        let (w, h) = (host.width.max(2) & !1, host.height.max(2) & !1);
        match shm::Shm::create(prefix, i, shm_capacity(w, h)) {
            Ok(s) => {
                println!(
                    "{{\"tile\":{i},\"shm\":{},\"event\":{}}}",
                    json_string(&s.name),
                    json_string(&s.event_name)
                );
                shms.push(Some(s));
            }
            Err(e) => {
                println!("{{\"tile\":{i},\"error\":{}}}", json_string(&e));
                shms.push(None);
            }
        }
    }

    // Spawn every tile into its spec-indexed slot.
    let mut slots: Vec<Option<Tile>> = Vec::with_capacity(n);
    for (i, host) in spec.hosts.iter().enumerate() {
        match spawn_tile(host, spec.bitrate_kbps, crate::wall::validated_fps(spec.fps), &identity, spec.low_power) {
            Ok(tile) => slots.push(Some(tile)),
            Err(e) => {
                println!("{{\"tile\":{i},\"error\":{}}}", json_string(&e));
                slots.push(None);
            }
        }
    }
    if slots.iter().all(Option::is_none) {
        crate::session_main::json_line("error", "no wall tile could be started", None);
        return EXIT_CONNECT_FAILED;
    }

    // stdin reader thread: one JSON object per line. Parse failures are stdout warnings,
    // never fatal; EOF (parent gone / pipe closed) drops the sender, which the loop reads
    // as its shutdown signal.
    let (tx, rx) = std::sync::mpsc::channel::<StdinCmd>();
    let stdin_thread = std::thread::Builder::new()
        .name("wall-frames-stdin".into())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut lock = stdin.lock();
            loop {
                let mut line = String::new();
                match lock.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                match parse_stdin_line(line) {
                    Ok(cmd) => {
                        if tx.send(cmd).is_err() {
                            break;
                        }
                    }
                    Err(e) => println!("{{\"warn\":{}}}", json_string(&format!("stdin: {e}"))),
                }
            }
        });
    if let Err(e) = stdin_thread {
        crate::session_main::json_line("error", &format!("stdin thread: {e}"), None);
        return EXIT_CONNECT_FAILED;
    }

    let mut ever_connected = false;
    let mut announced_ready = false;
    // Each tile's current frame size — the move events' coordinate space and the
    // `frame_size` stdout line's change detection.
    let mut frame_size: Vec<Option<(u32, u32)>> = vec![None; n];
    // Tiles parked by the operator's `close` verb (reopenable via `open`). Natural tile
    // deaths don't count: a wall whose tiles all died on their own still exits, but a
    // wall with a parked tile stays up for the takeover handoff.
    let mut parked = 0usize;

    'running: loop {
        // stdin first (input latency matters more than the next frame tick), then drain
        // anything queued behind it. Disconnected = EOF = parent gone → clean exit.
        match rx.recv_timeout(Duration::from_millis(8)) {
            Ok(cmd) => handle_stdin(
                &cmd,
                &mut slots,
                &spec,
                &identity,
                &shms,
                &mut frame_size,
                &mut parked,
            ),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break 'running,
        }
        while let Ok(cmd) = rx.try_recv() {
            handle_stdin(
                &cmd,
                &mut slots,
                &spec,
                &identity,
                &shms,
                &mut frame_size,
                &mut parked,
            );
        }

        // Tile events → the same stdout contract lines as the windowed wall.
        let mut live = 0;
        for (i, slot) in slots.iter_mut().enumerate() {
            let Some(tile) = slot.as_mut() else {
                continue;
            };
            while let Ok(ev) = tile.handle.events.try_recv() {
                on_tile_event(tile, i, ev, &mut ever_connected, &mut announced_ready);
            }
            if !tile.dead {
                live += 1;
            }
        }
        if live == 0 && parked == 0 {
            break 'running;
        }

        // Frames: drain each channel to its NEWEST picture and write it through the
        // seqlock — the embedder renders at its own pace and stale pictures are worthless.
        for (i, slot) in slots.iter_mut().enumerate() {
            let Some(tile) = slot.as_mut() else {
                continue;
            };
            let mut newest = None;
            while let Ok(frame) = tile.handle.frames.try_recv() {
                newest = Some(frame);
            }
            let Some(frame) = newest else { continue };
            let DecodedImage::Cpu(planar) = frame.image else {
                continue;
            };
            let Some(shm) = shms[i].as_mut() else {
                continue;
            };
            match shm.write(&planar) {
                Ok(()) => {
                    if frame_size[i] != Some((planar.width, planar.height)) {
                        frame_size[i] = Some((planar.width, planar.height));
                        println!(
                            "{{\"tile\":{i},\"frame_size\":[{},{}]}}",
                            planar.width, planar.height
                        );
                    }
                }
                Err(e) => tracing::warn!(
                    "tile {i}: dropping {}x{} frame ({e:?}); mapping capacity {} bytes",
                    planar.width,
                    planar.height,
                    shm.capacity()
                ),
            }
        }
    }

    for tile in slots.iter().flatten() {
        tile.handle.stop.store(true, Ordering::SeqCst);
        if let Some(stop) = &tile.relay_stop {
            stop.store(true, Ordering::SeqCst);
        }
    }
    crate::session_main::json_line("ended", "屏幕墙已结束", None);
    if ever_connected {
        0
    } else {
        EXIT_CONNECT_FAILED
    }
}

/// Non-Windows stub — unreachable (`wall::run` rejects `--wall-frames` before spawning
/// tiles), but kept loud so a bypassed guard fails the process instead of silently
/// opening nothing.
#[cfg(not(windows))]
pub(crate) fn run(_spec: crate::wall::WallSpec, _identity: (String, String), _prefix: &str) -> u8 {
    crate::session_main::json_line("error", "wall-frames unsupported on this platform", None);
    EXIT_CONNECT_FAILED
}

#[cfg(test)]
mod tests {
    use super::proto::{
        init_header, iyuv_len, parse_stdin_line, resolve, shm_capacity, write_planes, Sink,
        StdinCmd, WriteError, SHM_FORMAT_IYUV420P, SHM_HEADER_LEN, SHM_MAGIC, SHM_VERSION,
    };
    use yunhuan_core::input::{InputEvent, InputKind};

    fn ev(kind: InputKind, code: u32, x: i32, y: i32, flags: u32) -> InputEvent {
        InputEvent {
            kind,
            _pad: [0; 3],
            code,
            x,
            y,
            flags,
        }
    }

    fn u32_at(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
    }

    fn sinks(spec: &[(bool, Option<(u32, u32)>)]) -> Vec<Sink> {
        spec.iter()
            .map(|&(alive, frame)| Sink { alive, frame })
            .collect()
    }

    #[test]
    fn iyuv_len_rounds_chroma_up() {
        assert_eq!(iyuv_len(1920, 1080), 1920 * 1080 * 3 / 2);
        assert_eq!(iyuv_len(2, 2), 6);
        // Odd luma edges keep their covering chroma sample.
        assert_eq!(iyuv_len(3, 3), 9 + 2 * 2 * 2);
        assert_eq!(iyuv_len(641, 361), 641 * 361 + 2 * 321 * 181);
    }

    #[test]
    fn shm_capacity_is_header_plus_one_and_a_half_frames() {
        assert_eq!(
            shm_capacity(1920, 1080),
            SHM_HEADER_LEN + 1920 * 1080 * 3 / 2 * 3 / 2
        );
    }

    #[test]
    fn init_header_writes_magic_and_version_only() {
        let mut buf = vec![0xABu8; SHM_HEADER_LEN];
        init_header(&mut buf);
        assert_eq!(u32_at(&buf, 0), SHM_MAGIC);
        assert_eq!(u32_at(&buf, 4), SHM_VERSION);
        // init touches nothing else — a fresh mapping's pages are already zero, and seq 0
        // (even) reads as "stable, no frame yet".
        assert!(buf[8..SHM_HEADER_LEN].iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn write_planes_lays_out_header_and_planes() {
        let y = [1u8; 8];
        let u = [2u8; 2];
        let v = [3u8; 2];
        let mut buf = vec![0u8; shm_capacity(4, 2)];
        let seq = write_planes(&mut buf, 0, 4, 2, [&y, &u, &v]).unwrap();
        assert_eq!(seq, 2);
        assert_eq!(u32_at(&buf, 0), SHM_MAGIC);
        assert_eq!(u32_at(&buf, 4), SHM_VERSION);
        assert_eq!(u32_at(&buf, 8), 2); // seq, even = stable
        assert_eq!(u32_at(&buf, 12), 4); // width
        assert_eq!(u32_at(&buf, 16), 2); // height
        assert_eq!(u32_at(&buf, 20), SHM_FORMAT_IYUV420P);
        // Reserved header bytes stay zero.
        assert!(buf[24..SHM_HEADER_LEN].iter().all(|&b| b == 0));
        // Payload: Y, then U, then V, back to back.
        assert_eq!(&buf[SHM_HEADER_LEN..SHM_HEADER_LEN + 8], &[1u8; 8]);
        assert_eq!(&buf[SHM_HEADER_LEN + 8..SHM_HEADER_LEN + 10], &[2u8; 2]);
        assert_eq!(&buf[SHM_HEADER_LEN + 10..SHM_HEADER_LEN + 12], &[3u8; 2]);
        // A second write flips the seqlock 2 → 3 → 4.
        let seq = write_planes(&mut buf, seq, 4, 2, [&y, &u, &v]).unwrap();
        assert_eq!(seq, 4);
        assert_eq!(u32_at(&buf, 8), 4);
    }

    #[test]
    fn write_planes_rejects_oversize_and_bad_planes_without_touching_seq() {
        let y = [1u8; 8];
        let u = [2u8; 2];
        let v = [3u8; 2];
        // Too small for even one frame.
        let mut tiny = vec![0u8; SHM_HEADER_LEN + 4];
        assert_eq!(
            write_planes(&mut tiny, 0, 4, 2, [&y, &u, &v]),
            Err(WriteError::TooBig)
        );
        assert_eq!(u32_at(&tiny, 8), 0); // seq untouched — the previous picture stays valid
                                         // Plane lengths must match the geometry.
        let mut buf = vec![0u8; shm_capacity(4, 2)];
        let short = [9u8; 1];
        assert_eq!(
            write_planes(&mut buf, 0, 4, 2, [&y, &short, &v]),
            Err(WriteError::BadPlanes)
        );
        assert_eq!(u32_at(&buf, 8), 0);
    }

    #[test]
    fn stdin_parses_the_four_verbs() {
        assert_eq!(
            parse_stdin_line(r#"{"tile":2,"type":"move","x":123,"y":45}"#),
            Ok(StdinCmd::Move {
                tile: 2,
                x: 123,
                y: 45,
                basis: None
            })
        );
        assert_eq!(
            parse_stdin_line(r#"{"tile":-1,"type":"move","x":10,"y":20,"fw":1920,"fh":1080}"#),
            Ok(StdinCmd::Move {
                tile: -1,
                x: 10,
                y: 20,
                basis: Some((1920, 1080))
            })
        );
        assert_eq!(
            parse_stdin_line(r#"{"tile":0,"type":"button","button":3,"down":true}"#),
            Ok(StdinCmd::Button {
                tile: 0,
                code: 3,
                down: true
            })
        );
        assert_eq!(
            parse_stdin_line(r#"{"tile":1,"type":"wheel","delta":-120}"#),
            Ok(StdinCmd::Wheel {
                tile: 1,
                delta: -120,
                horizontal: false
            })
        );
        assert_eq!(
            parse_stdin_line(r#"{"tile":1,"type":"wheel","delta":120,"horizontal":true}"#),
            Ok(StdinCmd::Wheel {
                tile: 1,
                delta: 120,
                horizontal: true
            })
        );
        assert_eq!(
            parse_stdin_line(r#"{"tile":0,"type":"key","vk":13,"down":false}"#),
            Ok(StdinCmd::Key {
                tile: 0,
                vk: 13,
                down: false
            })
        );
        // Unknown extra fields are tolerated (forward compatibility).
        assert_eq!(
            parse_stdin_line(r#"{"tile":0,"type":"key","vk":13,"down":true,"trace":"abc"}"#),
            Ok(StdinCmd::Key {
                tile: 0,
                vk: 13,
                down: true
            })
        );
    }

    #[test]
    fn stdin_rejects_garbage_and_half_typed_gestures() {
        assert!(parse_stdin_line("not json").is_err());
        assert!(parse_stdin_line(r#"{"type":"move","x":1,"y":2}"#).is_err()); // no tile
        assert!(parse_stdin_line(r#"{"tile":0}"#).is_err()); // no type
        assert!(parse_stdin_line(r#"{"tile":-2,"type":"key","vk":1,"down":true}"#).is_err());
        assert!(parse_stdin_line(r#"{"tile":0,"type":"move","x":1,"y":2,"fw":1920}"#).is_err());
        assert!(parse_stdin_line(r#"{"tile":0,"type":"move","x":1,"y":2,"fw":0,"fh":0}"#).is_err());
        assert!(parse_stdin_line(r#"{"tile":0,"type":"button","button":4,"down":true}"#).is_err());
        assert!(parse_stdin_line(r#"{"tile":0,"type":"button","button":1}"#).is_err()); // no down
        assert!(parse_stdin_line(r#"{"tile":0,"type":"key","vk":300,"down":true}"#).is_err());
        assert!(parse_stdin_line(r#"{"tile":0,"type":"teleport","x":1}"#).is_err());
    }

    #[test]
    fn resolve_move_uses_the_tiles_own_frame_as_flags() {
        let s = sinks(&[(true, Some((1920, 1080))), (true, Some((640, 360)))]);
        // No basis: coordinates pass through, flags pack the tile's frame extent.
        let cmd = StdinCmd::Move {
            tile: 1,
            x: 100,
            y: 50,
            basis: None,
        };
        assert_eq!(
            resolve(&cmd, &s),
            vec![(
                1,
                ev(InputKind::MouseMoveAbs, 0, 100, 50, (640 << 16) | 360)
            )]
        );
        // With a basis, x/y rescale into the tile's frame (a single target too, not just
        // broadcast): 960,540 of 1920x1080 → 320,180 of 640x360.
        let cmd = StdinCmd::Move {
            tile: 1,
            x: 960,
            y: 540,
            basis: Some((1920, 1080)),
        };
        assert_eq!(
            resolve(&cmd, &s),
            vec![(
                1,
                ev(InputKind::MouseMoveAbs, 0, 320, 180, (640 << 16) | 360)
            )]
        );
    }

    #[test]
    fn resolve_broadcast_move_scales_per_tile_and_skips_frameless() {
        let s = sinks(&[
            (true, Some((1920, 1080))),
            (true, None), // connecting: no coordinate space yet
            (true, Some((640, 360))),
            (false, Some((100, 100))), // dead
        ]);
        let cmd = StdinCmd::Move {
            tile: -1,
            x: 960,
            y: 540,
            basis: Some((1920, 1080)),
        };
        assert_eq!(
            resolve(&cmd, &s),
            vec![
                (
                    0,
                    ev(InputKind::MouseMoveAbs, 0, 960, 540, (1920 << 16) | 1080)
                ),
                (
                    2,
                    ev(InputKind::MouseMoveAbs, 0, 320, 180, (640 << 16) | 360)
                ),
            ]
        );
    }

    #[test]
    fn resolve_buttons_keys_wheel_reach_frameless_but_not_dead_tiles() {
        let s = sinks(&[(true, None), (false, Some((640, 360)))]);
        let cmd = StdinCmd::Button {
            tile: -1,
            code: 1,
            down: true,
        };
        assert_eq!(
            resolve(&cmd, &s),
            vec![(0, ev(InputKind::MouseButtonDown, 1, 0, 0, 0))]
        );
        let cmd = StdinCmd::Key {
            tile: 0,
            vk: 13,
            down: false,
        };
        assert_eq!(
            resolve(&cmd, &s),
            vec![(0, ev(InputKind::KeyUp, 13, 0, 0, 0))]
        );
        let cmd = StdinCmd::Wheel {
            tile: 0,
            delta: 120,
            horizontal: true,
        };
        assert_eq!(
            resolve(&cmd, &s),
            vec![(0, ev(InputKind::MouseScroll, 1, 120, 0, 0))]
        );
        // Out-of-range target resolves to nothing.
        let cmd = StdinCmd::Button {
            tile: 9,
            code: 1,
            down: true,
        };
        assert!(resolve(&cmd, &s).is_empty());
    }

    #[test]
    fn stdin_parses_exec_for_one_tile_or_broadcast() {
        let parsed = parse_stdin_line(
            r#"{"tile":-1,"type":"exec","id":"cmd-1","command":"hostname","shell":"cmd"}"#,
        )
        .unwrap();
        let StdinCmd::Exec { tile, request } = parsed else {
            panic!("exec request");
        };
        assert_eq!(tile, -1);
        assert_eq!(request.id, "cmd-1");
        assert_eq!(request.command, "hostname");
        assert_eq!(request.timeout_sec, 30);
    }

    #[test]
    fn stdin_parses_close_and_open() {
        assert_eq!(
            parse_stdin_line(r#"{"tile":2,"type":"close"}"#),
            Ok(StdinCmd::Close { tile: 2 })
        );
        assert_eq!(
            parse_stdin_line(r#"{"tile":0,"type":"open"}"#),
            Ok(StdinCmd::Open { tile: 0 })
        );
        // Control verbs steer ONE tile — broadcasting them is rejected, not ignored.
        assert!(parse_stdin_line(r#"{"tile":-1,"type":"close"}"#).is_err());
        assert!(parse_stdin_line(r#"{"tile":-1,"type":"open"}"#).is_err());
        assert!(parse_stdin_line(r#"{"type":"close"}"#).is_err()); // no tile
    }

    #[test]
    fn close_open_state_machine() {
        use super::proto::{close_acts, open_respawns, SlotState};
        // close: only a live tile has anything to stop; dead/closed are idempotent no-ops.
        assert!(close_acts(SlotState::Live));
        assert!(!close_acts(SlotState::Dead));
        assert!(!close_acts(SlotState::Closed));
        // open: respawns dead AND closed tiles (a crashed tile recovers the same way an
        // operator-closed one does); a live tile is a no-op.
        assert!(!open_respawns(SlotState::Live));
        assert!(open_respawns(SlotState::Dead));
        assert!(open_respawns(SlotState::Closed));
    }

    #[test]
    fn resolve_maps_control_verbs_to_no_input() {
        let s = sinks(&[(true, Some((640, 360)))]);
        assert!(resolve(&StdinCmd::Close { tile: 0 }, &s).is_empty());
        assert!(resolve(&StdinCmd::Open { tile: 0 }, &s).is_empty());
    }

    #[test]
    fn closed_tiles_leave_the_broadcast_group() {
        // alive=false is what the loop reports for an operator-closed slot: it drops out of
        // every broadcast and takes no direct input, whatever its last frame size was.
        let s = sinks(&[(true, Some((1920, 1080))), (false, Some((640, 360)))]);
        let cmd = StdinCmd::Move {
            tile: -1,
            x: 10,
            y: 20,
            basis: None,
        };
        assert_eq!(
            resolve(&cmd, &s),
            vec![(
                0,
                ev(InputKind::MouseMoveAbs, 0, 10, 20, (1920 << 16) | 1080)
            )]
        );
        let cmd = StdinCmd::Key {
            tile: 1,
            vk: 13,
            down: true,
        };
        assert!(resolve(&cmd, &s).is_empty());
    }
}
