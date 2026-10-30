//! The screen wall ("屏幕墙"), EMBEDDED edition: one tap streams every connectable saved
//! host INTO the hosts grid itself — each card's face becomes that host's live picture, in
//! this process (no spawned `punktfunk-session`, no second window, no separate control page).
//! The hosts page reads [`Shared::wall`](crate::app::Shared) directly and flips its tiles to
//! video; this module owns starting and stopping the batch.
//!
//! WG relay pairs are allocated here for the whole batch (`alloc_relay_pair` with the batch's
//! own used list), never probed per tile. Everything tears down in-process via
//! [`live::stop_tile`] — session, pumps and relay all watch the tile's stop flag.

use super::{AppCtx, live};
use crate::trust::KnownHosts;
use pf_client_core::orchestrate::alloc_relay_pair;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use windows_reactor::*;

/// The running wall: one live tile per started host.
pub(crate) struct WallState {
    pub(crate) tiles: Vec<Arc<live::LiveTile>>,
}

/// Bump counter backing the root `wall_rev` async state: tile event pumps can't
/// read-modify-write the async value, so they fetch_add here and publish the number.
fn bump(rev: &std::sync::atomic::AtomicU64, set: &AsyncSetState<u64>) {
    set.call(rev.fetch_add(1, Ordering::SeqCst) + 1);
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

/// The stable selection key for a saved host: its record id when minted (always, for stores
/// written by this build), else addr:port — both survive the pending→real fingerprint learn
/// a first connect performs, which `fp_hex` does not.
pub(crate) fn host_key(h: &crate::trust::KnownHost) -> String {
    h.id.clone()
        .unwrap_or_else(|| format!("{}:{}", h.addr, h.port))
}

/// Start the wall: spin up in-process preview sessions and install the batch — the hosts
/// grid re-renders (off the bump) with live tiles. With a non-empty group selection only the
/// SELECTED hosts are pulled up; an empty selection keeps the old every-connectable-host
/// behaviour. With nothing connectable the user stays on a plain grid with an explanatory
/// banner. A live wall is REPLACED by a fresh one (the hosts-page button toggles start/stop
/// instead of calling this twice).
pub(crate) fn start_wall(
    ctx: &Arc<AppCtx>,
    set_status: &AsyncSetState<String>,
    set_wall_rev: &AsyncSetState<u64>,
) {
    // A live wall is stopped first — never two batches' relays/sessions alive together.
    if let Some(old) = ctx.shared.wall.lock().unwrap().take() {
        for tile in &old.tiles {
            live::stop_tile(tile);
        }
    }

    let known = KnownHosts::load();
    let hosts = {
        let all = connectable(&known.hosts);
        let selected = &ctx.shared.group.lock().unwrap().selected;
        if selected.is_empty() {
            all
        } else {
            all.into_iter()
                .filter(|h| selected.contains(&host_key(h)))
                .collect()
        }
    };
    if hosts.is_empty() {
        set_status.call("没有可直接连接的主机——先添加主机并完成首次连接（勾选了主机时，只有勾选的会拉起）。".to_string());
        return;
    }

    // Per-tile bitrate: the user's setting, clamped — N tiles share the link. Frame rate:
    // the operator's 5/10/15 wall pick (the hosts-page selector), validated.
    let (bitrate, fps, low_power) = {
        let s = ctx.settings.lock().unwrap();
        (
            s.bitrate_kbps.clamp(800, 3_000),
            live::validated_wall_fps(&s),
            s.wall_low_power,
        )
    };

    // One relay pair per WG host, allocated for the whole batch BEFORE any tile starts, so
    // two tiles can never probe-pick the same free pair (the race `alloc_relay_pair`
    // documents). A host that can't get a pair is skipped with a reason collected below.
    let mut used_pairs: Vec<(u16, u16)> = Vec::new();
    let mut tiles: Vec<Arc<live::LiveTile>> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for host in &hosts {
        let relay = match &host.wg {
            Some(_) => match alloc_relay_pair(&used_pairs) {
                Some(pair) => {
                    used_pairs.push(pair);
                    Some(pair)
                }
                None => {
                    failures.push(format!("{}：WG 端口对耗尽（最多 5 路隧道）", host.name));
                    continue;
                }
            },
            None => None,
        };
        let notify: Arc<dyn Fn() + Send + Sync> = {
            let (shared, set) = (ctx.shared.clone(), set_wall_rev.clone());
            Arc::new(move || bump(&shared.wall_rev, &set))
        };
        match live::start_tile(host, relay, bitrate, live::PREVIEW_WIDTH, fps, ctx.identity.clone(), notify, low_power) {
            Ok(tile) => tiles.push(tile),
            Err(e) => failures.push(format!("{}：{e}", host.name)),
        }
    }
    if tiles.is_empty() {
        set_status.call(format!("屏幕墙未能启动：{}", failures.join("；")));
        return;
    }

    let tile_count = tiles.len();
    *ctx.shared.wall.lock().unwrap() = Some(WallState { tiles });
    bump(&ctx.shared.wall_rev, set_wall_rev);
    if failures.is_empty() {
        // 多路预览的资源提示：低端机上 AV1 多路软解最容易顶满 CPU/内存，指路省流模式。
        if tile_count >= 4 && !low_power {
            set_status.call(format!("已启用 {tile_count} 路预览；低性能电脑建议开「省流模式」（H.264 + 限线程），帧率选 5。"));
        } else {
            set_status.call(String::new());
        }
    } else {
        set_status.call(format!("部分主机未加入屏幕墙：{}", failures.join("；")));
    }
}

/// Stop the wall: every tile's session, pumps and relay unwind off their stop flags; the
/// grid falls back to placeholder cards on the re-render the bump triggers. The group-control
/// overlay goes with it — its input targets just stopped existing.
pub(crate) fn stop_wall(ctx: &Arc<AppCtx>, set_wall_rev: &AsyncSetState<u64>) {
    if let Some(state) = ctx.shared.wall.lock().unwrap().take() {
        for tile in &state.tiles {
            live::stop_tile(tile);
        }
    }
    ctx.shared.group.lock().unwrap().enlarged = None;
    bump(&ctx.shared.wall_rev, set_wall_rev);
}

/// Restart ONE tile at the grid share (used after a主控 session window closes — the host
/// preempted the tile when the session connected). Stops the old tile if still present,
/// gives its WG relay pair a beat to release, and starts a fresh preview session in its
/// place. Runs the slow part off the UI thread.
pub(crate) fn restart_tile(ctx: &Arc<AppCtx>, host_id: &str, set_wall_rev: &AsyncSetState<u64>) {
    let Some(host) = KnownHosts::load()
        .hosts
        .into_iter()
        .find(|h| host_key(h) == host_id)
    else {
        return;
    };
    let old = {
        let mut guard = ctx.shared.wall.lock().unwrap();
        guard.as_mut().and_then(|w| {
            let idx = w.tiles.iter().position(|t| t.host_id == host_id)?;
            Some(w.tiles.remove(idx))
        })
    };
    if let Some(old) = old {
        live::stop_tile(&old);
    }

    let (ctx, set_wall_rev) = (ctx.clone(), set_wall_rev.clone());
    let host_id = host_id.to_string();
    std::thread::Builder::new()
        .name(format!("tile-restart-{host_id}"))
        .spawn(move || {
            // The old tile's WG relay releases its loopback pair when its 250 ms read
            // timeout notices the stop flag; wait it out before allocating a fresh pair
            // (the allocator bind-probes, so the OTHER tiles' live pairs skip themselves).
            std::thread::sleep(std::time::Duration::from_millis(400));
            let relay = match &host.wg {
                Some(_) => alloc_relay_pair(&[]),
                None => None,
            };
            let notify: Arc<dyn Fn() + Send + Sync> = {
                let (shared, set) = (ctx.shared.clone(), set_wall_rev.clone());
                Arc::new(move || bump(&shared.wall_rev, &set))
            };
            let (bitrate, fps, low_power) = {
                let s = ctx.settings.lock().unwrap();
                (
                    s.bitrate_kbps.clamp(800, 3_000),
                    live::validated_wall_fps(&s),
                    s.wall_low_power,
                )
            };
            match live::start_tile(
                &host,
                relay,
                bitrate,
                live::PREVIEW_WIDTH,
                fps,
                ctx.identity.clone(),
                notify,
                low_power,
            ) {
                Ok(tile) => {
                    if let Some(w) = ctx.shared.wall.lock().unwrap().as_mut() {
                        w.tiles.push(tile);
                    }
                }
                Err(e) => {
                    tracing::warn!("restart tile {host_id}: {e}");
                }
            }
            bump(&ctx.shared.wall_rev, &set_wall_rev);
        })
        .ok();
}
