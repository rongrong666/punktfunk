//! The screen wall ("屏幕墙"): one tap streams EVERY connectable saved host into a single
//! window, tiled — one spawned `punktfunk-session --wall-spec` child owns the wall window
//! and its N streams; this shell keeps the control surface (per-tile status + stop-all).
//! The wall never touches `Shared::session` (the single-stream slot), so a plain connect
//! alongside a running wall behaves exactly as before.
//!
//! The shell resolves everything up front into the spec JSON (pins/WG credentials,
//! per-tile relay pairs, per-tile request resolutions from its grid over the work area),
//! so the child reads no stores — the `--resolved-spec` discipline applied to a batch.
//! WG relay pairs are allocated here (`alloc_relay_pair` with the batch's own used list),
//! never probed per spawn.

use super::style::*;
use super::{AppCtx, Screen};
use crate::spawn::{SessionChild, SpawnEvent, TileEvent};
use crate::trust::KnownHosts;
use pf_client_core::orchestrate::alloc_relay_pair;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use windows_reactor::*;

/// One tile's display state, updated by the wall child's reader thread; the wall page
/// re-renders off the root `wall_rev` bump every update performs.
pub(crate) struct WallTile {
    pub(crate) name: String,
    pub(crate) addr: String,
    /// "连接中…" → "已连接" → an error/ended reason — plain text, rendered as-is.
    pub(crate) status: Mutex<String>,
    pub(crate) dead: AtomicBool,
}

/// The running wall: the single child's kill handle plus one status entry per tile.
pub(crate) struct WallState {
    pub(crate) child: SessionChild,
    pub(crate) tiles: Vec<Arc<WallTile>>,
}

/// Bump counter backing the root `wall_rev` async state: the reader thread can't
/// read-modify-write the async value, so it fetch_adds here and publishes the number.
fn bump(rev: &AtomicU64, set: &AsyncSetState<u64>) {
    set.call(rev.fetch_add(1, Ordering::SeqCst) + 1);
}

/// The primary monitor's work area (desktop minus the taskbar) — the rectangle the wall's
/// grid is computed over. Falls back to the full primary screen if the query fails.
fn work_area() -> (i32, i32, i32, i32) {
    use windows::Win32::windef::RECT;
    use windows::Win32::winuser::{
        GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN, SPI_GETWORKAREA, SystemParametersInfoW,
    };
    // SAFETY: `r` is a live local the call fills; the trailing 0 is the no-broadcast/
    // no-write flags value, and no pointer it takes escapes the call.
    let mut r = RECT::default();
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA as u32,
            0,
            &mut r as *mut _ as *mut std::ffi::c_void,
            0,
        )
    };
    if ok.as_bool() {
        return (r.left, r.top, r.right - r.left, r.bottom - r.top);
    }
    // SAFETY: plain metrics queries, no pointers.
    let (w, h) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    (0, 0, w, h)
}

/// Nearly-square grid for N tiles: 2 → 2×1, 3–4 → 2×2, 5–6 → 3×2, …
fn grid_dims(n: usize) -> (usize, usize) {
    let cols = (n as f64).sqrt().ceil() as usize;
    (cols.max(1), n.div_ceil(cols.max(1)))
}

/// The hosts a wall can bring up unattended: a WireGuard host authenticates via the tunnel
/// handshake (no pin needed), anything else must carry a real pinned fingerprint (a pending
/// placeholder is not one).
fn connectable(hosts: &[crate::trust::KnownHost]) -> Vec<crate::trust::KnownHost> {
    hosts
        .iter()
        .filter(|h| h.wg.is_some() || crate::trust::parse_hex32(&h.fp_hex).is_some())
        .cloned()
        .collect()
}

/// Start the wall: write the batch spec, spawn the one wall child, switch to the wall
/// page. With nothing connectable the user stays on the host list with an explanatory
/// banner. A live wall routes to its page instead (the hosts-page button handles that);
/// this always builds a FRESH wall.
pub(crate) fn start_wall(
    ctx: &Arc<AppCtx>,
    set_screen: &AsyncSetState<Screen>,
    set_status: &AsyncSetState<String>,
    set_wall_rev: &AsyncSetState<u64>,
) {
    let known = KnownHosts::load();
    let hosts = connectable(&known.hosts);
    if hosts.is_empty() {
        set_status.call("没有可直接连接的主机——先添加主机并完成首次连接。".to_string());
        return;
    }

    let (_, _, ww, wh) = work_area();
    let (cols, rows) = grid_dims(hosts.len());
    // Per-tile request resolution: the grid cell, capped at 720p (a lone tile would
    // otherwise ask for a full-screen software decode) and evened for 4:2:0.
    let cell_w = (ww / cols as i32).max(320) as u32;
    let cell_h = (wh / rows as i32).max(200) as u32;
    let tile_w = cell_w.min(1280) & !1;
    let tile_h = cell_h.min(720) & !1;
    // Per-tile bitrate: the user's setting, clamped — N tiles share the link.
    let bitrate = (ctx.settings.lock().unwrap().bitrate_kbps).clamp(1_000, 6_000);

    // One relay pair per WG host, allocated for the whole batch BEFORE the spawn so two
    // tiles can never probe-pick the same free pair (the race `alloc_relay_pair` documents).
    // A host that can't get a pair is skipped entirely, keeping spec indexes aligned with
    // the tiles below.
    let mut used_pairs: Vec<(u16, u16)> = Vec::new();
    let mut spec_hosts: Vec<serde_json::Value> = Vec::new();
    let mut tiles: Vec<Arc<WallTile>> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for host in &hosts {
        let wg = match &host.wg {
            Some(w) => match alloc_relay_pair(&used_pairs) {
                Some(pair) => {
                    used_pairs.push(pair);
                    Some(serde_json::json!({
                        "server_pub": w.server_pub,
                        "client_key": w.client_priv,
                        "relay": [pair.0, pair.1],
                    }))
                }
                None => {
                    failures.push(format!("{}：WG 端口对耗尽（最多 5 路隧道）", host.name));
                    continue;
                }
            },
            None => None,
        };
        spec_hosts.push(serde_json::json!({
            "name": host.name,
            "addr": host.addr,
            "port": host.port,
            // WG hosts authenticate via the tunnel; a pending placeholder is not a pin.
            "fp_hex": if crate::trust::parse_hex32(&host.fp_hex).is_some() {
                host.fp_hex.clone()
            } else {
                String::new()
            },
            "wg": wg,
            "width": tile_w,
            "height": tile_h,
        }));
        tiles.push(Arc::new(WallTile {
            name: host.name.clone(),
            addr: format!("{}:{}", host.addr, host.port),
            status: Mutex::new("连接中…".to_string()),
            dead: AtomicBool::new(false),
        }));
    }
    if spec_hosts.is_empty() {
        set_status.call(format!("屏幕墙未能启动：{}", failures.join("；")));
        return;
    }

    let spec = serde_json::json!({ "bitrate_kbps": bitrate, "hosts": spec_hosts });
    let spec_path = std::env::temp_dir().join(format!(
        "punktfunk-wall-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let spec_path = match std::fs::write(&spec_path, spec.to_string()) {
        Ok(()) => spec_path,
        Err(e) => {
            tracing::warn!(error = %e, "couldn't write the wall spec; wall not started");
            set_status.call(format!("无法写入屏幕墙配置：{e}"));
            return;
        }
    };

    let mut cmd = std::process::Command::new(crate::spawn::session_binary());
    cmd.arg("--wall-spec").arg(&spec_path);
    if let Some((x, y)) = crate::shell_window::position() {
        cmd.arg("--window-pos").arg(format!("{x},{y}"));
    }

    let child = SessionChild::default();
    let shared = ctx.shared.clone();
    let tiles_for_events = tiles.clone();
    let set_rev = set_wall_rev.clone();
    let spawned = crate::spawn::spawn_with(
        cmd,
        "screen-wall",
        Some(spec_path),
        child.clone(),
        move |event| {
            match event {
                SpawnEvent::Tile(ev) => {
                    let (i, status, dead) = match ev {
                        TileEvent::Ready(i) => (i, "已连接".to_string(), false),
                        TileEvent::Error(i, msg) | TileEvent::Ended(i, msg) => (i, msg, true),
                    };
                    if let Some(tile) = tiles_for_events.get(i) {
                        *tile.status.lock().unwrap() = status;
                        tile.dead.store(dead, Ordering::SeqCst);
                    }
                }
                SpawnEvent::Exited { error, ended, code } => {
                    // The wall window closed (or died): every tile that never reported an
                    // outcome gets the process-level one.
                    let reason = error
                        .map(|(msg, _)| msg)
                        .or(ended)
                        .or_else(|| crate::spawn::silent_exit_banner(code))
                        .unwrap_or_else(|| "已断开".to_string());
                    for tile in &tiles_for_events {
                        if !tile.dead.swap(true, Ordering::SeqCst) {
                            *tile.status.lock().unwrap() = reason.clone();
                        }
                    }
                }
                _ => {}
            }
            bump(&shared.wall_rev, &set_rev);
        },
    );
    if let Err(e) = spawned {
        set_status.call(e);
        return;
    }
    *ctx.shared.wall.lock().unwrap() = Some(WallState { child, tiles });
    bump(&ctx.shared.wall_rev, set_wall_rev);
    if failures.is_empty() {
        set_status.call(String::new());
    } else {
        set_status.call(format!("部分主机未加入屏幕墙：{}", failures.join("；")));
    }
    set_screen.call(Screen::Wall);
}

/// Stop the wall (kill the child; its tiles' reader marks them dead) and return to the
/// host list.
pub(crate) fn stop_wall(
    ctx: &Arc<AppCtx>,
    set_screen: &AsyncSetState<Screen>,
    set_wall_rev: &AsyncSetState<u64>,
) {
    if let Some(state) = ctx.shared.wall.lock().unwrap().take() {
        state.child.kill();
    }
    bump(&ctx.shared.wall_rev, set_wall_rev);
    set_screen.call(Screen::Hosts);
}

/// The wall page: one status row per tile plus stop-all. No hooks (it reads
/// `Shared::wall` directly; reader-thread updates reach it via the root `wall_rev`
/// re-render), so it is called inline like the other status pages.
pub(crate) fn wall_page(
    ctx: &Arc<AppCtx>,
    _wall_rev: u64,
    set_screen: &AsyncSetState<Screen>,
    set_wall_rev: &AsyncSetState<u64>,
) -> Element {
    let (tiles, has_child) = {
        let guard = ctx.shared.wall.lock().unwrap();
        match guard.as_ref() {
            Some(s) => (s.tiles.clone(), true),
            None => (Vec::new(), false),
        }
    };
    let live = tiles.iter().filter(|t| !t.dead.load(Ordering::SeqCst)).count();

    let mut body: Vec<Element> = vec![grid((
        vstack((
            text_block("屏幕墙").font_size(30.0).bold(),
            text_block(if tiles.is_empty() {
                "没有运行中的屏幕墙。".to_string()
            } else {
                format!(
                    "{} 台主机 · 所有画面在屏幕墙窗口中平铺显示，本窗口可最小化。",
                    tiles.len()
                )
            })
            .wrap()
            .foreground(ThemeRef::SecondaryText),
        ))
        .spacing(2.0)
        .grid_column(0)
        .vertical_alignment(VerticalAlignment::Center),
        hstack({
            let mut actions: Vec<Element> = Vec::new();
            if has_child {
                actions.push(
                    button(format!("全部断开（{live}）"))
                        .icon(Symbol::Cancel)
                        .on_click({
                            let (c, ss, swr) =
                                (ctx.clone(), set_screen.clone(), set_wall_rev.clone());
                            move || stop_wall(&c, &ss, &swr)
                        })
                        .into(),
                );
            }
            actions.push(
                button("返回主机列表").accent().icon(Symbol::Back).on_click({
                    let ss = set_screen.clone();
                    move || ss.call(Screen::Hosts)
                })
                .into(),
            );
            actions
        })
        .spacing(8.0)
        .grid_column(1)
        .vertical_alignment(VerticalAlignment::Center),
    ))
    .columns([GridLength::Star(1.0), GridLength::Auto])
    .margin(edges(0.0, 0.0, 0.0, 10.0))
    .into()];

    for tile in tiles {
        let (name, addr) = (tile.name.clone(), tile.addr.clone());
        let status = tile.status.lock().unwrap().clone();
        let dead = tile.dead.load(Ordering::SeqCst);
        body.push(
            card(
                grid((
                    vstack((
                        text_block(name).font_size(15.0).semibold(),
                        text_block(addr)
                            .font_size(12.0)
                            .foreground(ThemeRef::SecondaryText),
                    ))
                    .spacing(2.0)
                    .grid_column(0)
                    .vertical_alignment(VerticalAlignment::Center),
                    text_block(status)
                        .font_size(12.0)
                        .foreground(if dead {
                            ThemeRef::SecondaryText
                        } else {
                            ThemeRef::Accent
                        })
                        .grid_column(1)
                        .vertical_alignment(VerticalAlignment::Center),
                ))
                .columns([GridLength::Star(1.0), GridLength::Auto]),
            )
            .margin(edges(0.0, 0.0, 0.0, 8.0))
            .into(),
        );
    }
    page(body)
}

#[cfg(test)]
mod tests {
    use super::grid_dims;

    #[test]
    fn the_grid_stays_nearly_square() {
        assert_eq!(grid_dims(1), (1, 1));
        assert_eq!(grid_dims(2), (2, 1));
        assert_eq!(grid_dims(3), (2, 2));
        assert_eq!(grid_dims(4), (2, 2));
        assert_eq!(grid_dims(5), (3, 2));
        assert_eq!(grid_dims(6), (3, 2));
    }
}
