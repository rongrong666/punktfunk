//! The hosts page: saved hosts as tap-to-connect tiles in a responsive grid, with a
//! per-host "…" menu (connect / edit / forget) and a manual connect entry.
//! WireGuard is the ONLY connect path in this build: no mDNS discovery, no LAN direct
//! connect, no PIN pairing, no game library, no Wake-on-LAN.

use super::connect::initiate;
use super::group_input;
use super::live;
use super::speed::SpeedState;
use super::style::*;
use super::{AppCtx, Screen, Shared, Svc, Target};
use crate::trust::{mint_pending_fp, KnownHost, KnownHosts, WgPeer};
use std::sync::Arc;
use windows_reactor::*;

/// Overflow-menu item labels — `on_item_clicked` reports the clicked item by its text.
const MENU_CONNECT: &str = "连接";
const MENU_SPEED: &str = "测试网络速度\u{2026}";
/// One entry for every per-host property (name, address, MAC, clipboard sharing) — the
/// Apple client's add/edit sheet. A menu item per field read as clutter and buried the ones
/// that matter.
const MENU_EDIT: &str = "编辑\u{2026}";
/// The per-profile families nest in submenus. Submenu LEAVES are what the shared click
/// callback reports (the backend wires clicks recursively and hands back the leaf text):
/// "Connect with"'s leaves are the bare profile names + [`SUB_WITH_DEFAULT`]; "Pin tiles"'s
/// leaves keep a verb prefix, which is what tells the two families apart in the callback.
/// (A profile literally named like a fixed entry, e.g. "Connect", is shadowed by it — the
/// same last-wins rule the scope dropdown documents.)
const SUB_WITH: &str = "使用配置连接";
const SUB_WITH_DEFAULT: &str = "默认设置";
const SUB_PIN: &str = "固定磁贴";
const MENU_COPY_LINK: &str = "复制链接";
const MENU_SHORTCUT: &str = "创建快捷方式\u{2026}";
const MENU_PIN: &str = "固定磁贴: ";
const MENU_UNPIN: &str = "取消固定: ";
const MENU_FORGET: &str = "忘记\u{2026}";

/// The 群控 batch-ops flyout's item labels (clicked items are reported by their text).
const BATCH_SEND_CLIP: &str = "发送剪贴板文本";
const BATCH_SHOW_DESKTOP: &str = "显示桌面 (Win+D)";
const BATCH_TASKMGR: &str = "任务管理器 (Ctrl+Shift+Esc)";
const BATCH_ALT_TAB: &str = "切换窗口 (Alt+Tab)";
const BATCH_COPY: &str = "复制 (Ctrl+C)";
const BATCH_PASTE: &str = "粘贴 (Ctrl+V)";

/// Tile-grid metrics: minimum tile width before dropping a column, and the gap between tiles.
const TILE_MIN_WIDTH: f64 = 320.0;
const TILE_GAP: f64 = 12.0;

/// The index of the record a per-host action (edit / forget / pin / delivery) targets,
/// located by the tile's stable key ([`super::wall::host_key`]: the record's `id`, else
/// `addr:port` for a record that predates ids) — NEVER by `fp_hex`. WireGuard clone images
/// share one certificate fingerprint, and hosts added but never connected all carry an EMPTY
/// one, so an fp match landed the edit on whichever twin came first in the file (the field
/// report: "配置和机器不配对" — editing host A's address moved host B's).
fn position_by_key(hosts: &[KnownHost], key: &str) -> Option<usize> {
    hosts
        .iter()
        .position(|h| h.id.as_deref() == Some(key))
        // The key captured at menu-click time for a record that had no id yet IS its
        // addr:port (`wall::host_key`'s fallback) — the open-time snapshot — so that form
        // still resolves here even if the record's addr is what the sheet is editing.
        .or_else(|| hosts.iter().position(|h| super::wall::host_key(h) == key))
}

fn find_host_by_key<'a>(hosts: &'a [KnownHost], key: &str) -> Option<&'a KnownHost> {
    position_by_key(hosts, key).map(|i| &hosts[i])
}

fn find_host_by_key_mut<'a>(
    hosts: &'a mut [KnownHost],
    key: &str,
) -> Option<&'a mut KnownHost> {
    let i = position_by_key(hosts, key)?;
    hosts.get_mut(i)
}


/// Props for the hosts page: the services plus the changing status data that must
/// drive its re-render (compared by value, so a new probe sweep or error refreshes the page).
///
/// `forget` and `rename` are the per-host action state, and they live in ROOT (not this page's
/// own `use_state`) on purpose: the "…" overflow is a WinUI `MenuFlyout`, whose item clicks are
/// wired directly in the reactor backend (`add_Click`) and so bypass the normal event-dispatch
/// flush — a *sync* child `SetState` from that handler marks state dirty but never pumps the
/// reconciler, so nothing re-renders. Root `AsyncSetState` re-renders the whole tree; because
/// these values are props, the changed value propagates back into this page (a child's own async
/// state would be memoised away when its props are unchanged). The first field of each is the
/// target record's stable key (`wall::host_key`: its `id`, else `addr:port`) — NOT `fp_hex`,
/// which is not unique (see `position_by_key`); `rename`'s second field is the initial name.
#[derive(Clone)]
pub(crate) struct HostsProps {
    pub(crate) svc: Svc,
    pub(crate) status: String,
    pub(crate) forget: Option<(String, String)>,
    pub(crate) rename: Option<(String, String)>,
    /// Whether the "Add host" modal is open. Root state (like `forget`/`rename`), not the page's
    /// own `use_state`: a child component's sync `SetState` marks its slot dirty but does not
    /// re-render when its props are otherwise unchanged, so the toggle wouldn't take.
    pub(crate) show_add: bool,
    /// The modal's entrance-tween progress (0 → 1, root-driven): opacity + slide-up offset.
    pub(crate) add_anim: f64,
    /// The hovered tile's stable key (`wall::host_key`: the record's `id`, else `addr:port`;
    /// discovered rows use `addr:port`) — root state because
    /// the pointer enter/exit handlers bypass the reconciler flush, like the flyout clicks above.
    pub(crate) hover: Option<String>,
    /// Bumped when a menu action changes what the page should SHOW without changing any
    /// state it already reads — pinning/unpinning a profile tile, which rewrites the
    /// known-hosts store behind the tiles (the hosts-page mirror of `settings_rev`).
    pub(crate) hosts_rev: u64,
    /// The screen wall's re-render counter: a tile's event pump bumps it when a preview
    /// connects / fails / ends, and the value is what re-renders this page (the tiles
    /// themselves live in `Shared::wall`, read directly at render).
    pub(crate) wall_rev: u64,
    /// Publish-only: bumped by the housekeeping poll when a session child exits after
    /// learning the host's real name/mode into the store mid-session. The page reads nothing
    /// from it — the change is what forces this memoised page to reload `KnownHosts`.
    pub(crate) session_rev: u64,
    pub(crate) set_forget: AsyncSetState<Option<(String, String)>>,
    pub(crate) set_rename: AsyncSetState<Option<(String, String)>>,
    pub(crate) set_show_add: AsyncSetState<bool>,
    pub(crate) set_hover: AsyncSetState<Option<String>>,
    pub(crate) set_hosts_rev: AsyncSetState<u64>,
    /// Root re-render trigger for the screen wall's tile status — the wall button hands it
    /// to `wall::start_wall`, whose reader threads bump it.
    pub(crate) set_wall_rev: AsyncSetState<u64>,
}

impl PartialEq for HostsProps {
    fn eq(&self, other: &Self) -> bool {
        // Setters are identity-stable; only the value fields drive re-render.
        self.svc == other.svc
            && self.status == other.status
            && self.forget == other.forget
            && self.rename == other.rename
            && self.show_add == other.show_add
            && self.add_anim == other.add_anim
            && self.hover == other.hover
            && self.hosts_rev == other.hosts_rev
            && self.wall_rev == other.wall_rev
            && self.session_rev == other.session_rev
    }
}

/// A host tile. The card face is the 16:9 video area — the host's LIVE picture while the
/// screen wall owns a tile for it (drawn by `live::live_face`), else a dark placeholder —
/// with only the host name overlaid at the bottom-left (on a translucent strip, with the
/// tile's status while it says something) and the "…" menu at the top-right. Tap connects.
///
/// The tap target, the name strip and the "…" menu button are SIBLINGS overlaid in one grid
/// cell, never nested: WinUI bubbles `Tapped` out of buttons (reactor doesn't mark it
/// handled), so a tap target wrapping the menu would fire both its own click and the tile's
/// connect (the old forget-also-connects bug).
///
/// Hover renders the WinUI card pointer-over look — the card background lifts to the control
/// hover fill while the pointer is inside the tile (tracked via `hover`, see `HostsProps`).
fn host_tile(
    id: &str,
    hover: &Hover,
    name: &str,
    status_line: Option<String>,
    live: Option<Arc<live::LiveTile>>,
    video_h: f64,
    menu: Option<Button>,
    on_tap: Option<Box<dyn Fn()>>,
    // (checked, enabled, on_toggle) — the group-control tick chip. Disabled while the wall
    // runs (its tiles were started from the selection; changing it mid-wall would lie).
    select: Option<(bool, bool, Box<dyn Fn()>)>,
    // The ⛶ button (top-right, left of "…") — the ONLY way into the enlarged overlay,
    // per the operator's ask (a plain card tap no longer pops it).
    enlarge: Option<Box<dyn Fn()>>,
    // (shared, tile) — with 群控 on and this host ticked, the card's own face is a direct
    // control surface: pointer over it maps through the tile's letterbox fit and broadcasts.
    ctl: Option<(Arc<Shared>, Arc<live::LiveTile>)>,
) -> Element {
    let face: Element = match &live {
        Some(t) => live::live_face(t, video_h),
        None => live::placeholder_face(video_h),
    };
    let mut face = border(face);
    if let Some(f) = on_tap {
        face = face.on_tapped(f);
    }
    if let Some((sh, t)) = ctl {
        // 群控 direct control on the grid face: position/buttons map through the tile's
        // letterbox fit and broadcast to every ticked host; enter/exit feeds the hooks'
        // wheel/keys gate. The host normalizes the coordinates, so every target lands on
        // the same relative point of ITS screen.
        let key = t.host_id.clone();
        let (s1, s2, s3, s4, s5) = (sh.clone(), sh.clone(), sh.clone(), sh.clone(), sh);
        let (k1, k2) = (key.clone(), key);
        face = face
            .on_pointer_entered(move |_: PointerEventInfo| {
                group_input::set_pointer_tile(&s1, Some(k1.clone()))
            })
            .on_pointer_exited(move || group_input::set_pointer_tile(&s2, None))
            .on_pointer_moved(move |p: PointerEventInfo| {
                group_input::pointer_move(&s3, &k2, p.x, p.y)
            })
            .on_pointer_pressed(move |p: PointerEventInfo| {
                group_input::pointer_buttons(
                    &s4,
                    p.is_left_button_pressed,
                    p.is_middle_button_pressed,
                    p.is_right_button_pressed,
                )
            })
            .on_pointer_released(move |p: PointerEventInfo| {
                group_input::pointer_buttons(
                    &s5,
                    p.is_left_button_pressed,
                    p.is_middle_button_pressed,
                    p.is_right_button_pressed,
                )
            });
    }

    // The name strip: translucent dark so it reads over any picture. The text is FORCED
    // near-white — the strip sits on the always-dark video/placeholder face, so theme text
    // colours (dark in light theme) would be invisible here. The status line rides under
    // the name only while it carries information (connecting / a failure); "已连接" and
    // silence render nothing.
    let mut strip_lines: Vec<Element> = vec![text_block(name.to_string())
        .font_size(13.0)
        .semibold()
        .foreground(Color {
            a: 255,
            r: 255,
            g: 255,
            b: 255,
        })
        .wrap()
        .into()];
    if let Some(s) = status_line.filter(|s| !s.is_empty() && s != "已连接") {
        strip_lines.push(
            text_block(s)
                .font_size(11.0)
                .foreground(Color {
                    a: 190,
                    r: 255,
                    g: 255,
                    b: 255,
                })
                .wrap()
                .into(),
        );
    }
    let strip = border(vstack(strip_lines).spacing(1.0))
        .background(Color {
            a: 170,
            r: 10,
            g: 10,
            b: 14,
        })
        .padding(edges(10.0, 5.0, 10.0, 5.0))
        .vertical_alignment(VerticalAlignment::Bottom);

    let mut children: Vec<Element> = vec![face.into(), strip.into()];
    if let Some((checked, enabled, on_toggle)) = select {
        // The group-control tick, top-left: white-translucent in both states (checked just
        // fills brighter + ✓), readable over any video in either theme. A sibling of the tap
        // face, never nested — WinUI bubbles Tapped (see the "…" menu's note above). While
        // the wall runs the selection is locked (its tiles were started FROM it), so the
        // chip dims and ignores taps.
        let mut chip = border(
            text_block(if checked { "✓" } else { "" })
                .font_size(12.0)
                .bold()
                .foreground(Color {
                    a: 255,
                    r: 255,
                    g: 255,
                    b: 255,
                })
                .horizontal_alignment(HorizontalAlignment::Center)
                .vertical_alignment(VerticalAlignment::Center),
        )
        .width(22.0)
        .height(22.0)
        .background(Color {
            a: if checked { 76 } else { 26 },
            r: 255,
            g: 255,
            b: 255,
        })
        .border_brush(Color {
            a: 150,
            r: 255,
            g: 255,
            b: 255,
        })
        .border_thickness(uniform(1.0))
        .corner_radius(4.0)
        .horizontal_alignment(HorizontalAlignment::Left)
        .vertical_alignment(VerticalAlignment::Top)
        .margin(edges(8.0, 8.0, 0.0, 0.0));
        if enabled {
            chip = chip.on_tapped(on_toggle);
        } else {
            chip = chip.opacity(0.35);
        }
        children.push(chip.into());
    }
    if let Some(on_enlarge) = enlarge {
        // The ⛶ button — same translucent-dark chip idiom as "⋯", sitting just left of it.
        // Clicking it is the only route into the enlarged overlay (a plain card tap is inert
        // while the tile is live).
        children.push(
            border(
                button("")
                    .icon(Symbol::FullScreen)
                    .subtle()
                    .tooltip("放大")
                    .automation_name("放大")
                    .on_click(move || on_enlarge())
                    .foreground(Color {
                        a: 255,
                        r: 255,
                        g: 255,
                        b: 255,
                    }),
            )
            .background(Color {
                a: 120,
                r: 10,
                g: 10,
                b: 14,
            })
            .corner_radius(10.0)
            .padding(edges(2.0, 0.0, 2.0, 0.0))
            .horizontal_alignment(HorizontalAlignment::Right)
            .vertical_alignment(VerticalAlignment::Top)
            .margin(edges(0.0, 8.0, 34.0, 0.0))
            .into(),
        );
    }
    if let Some(m) = menu {
        // The "⋯" rides a small translucent-dark chip: over live video a theme-coloured
        // button glyph (dark in light theme) vanishes, so its foreground is forced white
        // and the chip guarantees contrast against any picture. The chip's radius/padding
        // track the button at half size (16px).
        children.push(
            border(m.foreground(Color {
                a: 255,
                r: 255,
                g: 255,
                b: 255,
            }))
            .background(Color {
                a: 120,
                r: 10,
                g: 10,
                b: 14,
            })
            .corner_radius(5.0)
            .padding(edges(1.0, 0.0, 1.0, 0.0))
            .horizontal_alignment(HorizontalAlignment::Right)
            .vertical_alignment(VerticalAlignment::Top)
            .margin(edges(0.0, 8.0, 8.0, 0.0))
            .into(),
        );
    }
    let mut tile = card_flush(grid(children));
    if hover.current.as_deref() == Some(id) {
        tile = tile.background(ThemeRef::ControlFillSecondary);
    }
    let enter = {
        let (set, id) = (hover.set.clone(), id.to_string());
        move |_: PointerEventInfo| set.call(Some(id.clone()))
    };
    let exit = {
        let set = hover.set.clone();
        move || set.call(None)
    };
    tile.on_pointer_entered(enter)
        .on_pointer_exited(exit)
        .into()
}

/// This machine's stable WireGuard identity (load-or-created as `client-wg.key` in the
/// client config dir): ONE keypair per device, presented to every WG host, so a host
/// admin never has to re-add a changed public key. `None` only when the config dir is
/// unusable.
pub(crate) fn wg_machine_keypair() -> Option<(String, String)> {
    crate::trust::load_or_create_identity().ok()
}

/// The ⛶ control window: spawn a REAL `punktfunk-session` for this host — windowed (never
/// fullscreen), at the host's stored resolution, 60 Hz, 10 Mbps (the `群控主控` profile).
/// That is the proven presenter path (hardware decode, GPU present, real input capture);
/// the earlier in-app canvas overlay carried both the choppiness and a UI-freeze surface,
/// so it was retired. The shell stays put (no hide, no screen change) — the grid keeps
/// showing every other host behind the control window.
///
/// The host preempts this client's wall tile when the session connects (same identity), so
/// the tile is stopped cleanly first and restarted on the session's exit.
fn open_control_window(
    ctx: &Arc<AppCtx>,
    host: &KnownHost,
    set_status: &AsyncSetState<String>,
    set_wall_rev: &AsyncSetState<u64>,
) {
    let key = super::wall::host_key(host);

    // 1. Stop the tile cleanly now (flag-driven; the session's connect would preempt it
    //    anyway — better a clean stop than a zombie).
    let dead = {
        let mut guard = ctx.shared.wall.lock().unwrap();
        guard.as_mut().and_then(|w| {
            let idx = w.tiles.iter().position(|t| t.host_id == key)?;
            Some(w.tiles.remove(idx))
        })
    };
    if let Some(t) = dead {
        live::stop_tile(&t);
    }

    // 2. The `群控主控` profile: 10 Mbps + 60 Hz + the host's stored resolution (no stored
    //    mode → the session's own defaults). Re-synced on every open so a host whose
    //    resolution changed streams at the new one.
    let mut profs = pf_client_core::profiles::ProfilesFile::load();
    let pid = "zhwg-control";
    if profs.find_by_id(pid).is_none() {
        let mut p = pf_client_core::profiles::StreamProfile::new("群控主控");
        p.id = pid.to_string();
        profs.profiles.push(p);
    }
    if let Some(p) = profs.profiles.iter_mut().find(|p| p.id == pid) {
        p.overrides.bitrate_kbps = Some(10_000);
        p.overrides.refresh_hz = Some(60);
        // The control window is a WINDOW — never the user's "fullscreen on stream"
        // preference (that setting is for the couch/primary session, not a panel that
        // must share the screen with the wall).
        p.overrides.fullscreen_on_stream = Some(false);
        // Desktop (absolute, uncaptured) mouse model: the pointer moves freely over the
        // control window, which is what lets the client mirror its position onto the other
        // ticked hosts in 群控 (capture mode pins the pointer and nothing can be mirrored).
        p.overrides.mouse_mode = Some("desktop".to_string());
        // No stats HUD in the control window — it's an operations console, not a
        // diagnostics view (operator ask 2026-09-07).
        p.overrides.stats_verbosity = Some(pf_client_core::trust::StatsVerbosity::Off);
        let (w, h) = host
            .last_mode
            .map(|(w, h, _)| (Some(w), Some(h)))
            .unwrap_or((None, None));
        p.overrides.width = w;
        p.overrides.height = h;
        let _ = profs.save();
    }

    // 3. Spawn the session (WG hosts dial with an empty pin — the plan pulls the tunnel
    //    config from the stored record itself).
    let fp_arg = if host.wg.is_some() {
        String::new()
    } else {
        host.fp_hex.clone()
    };
    let child = crate::spawn::SessionChild::default();
    *ctx.shared.session.lock().unwrap() = child.clone();
    // The mirror hooks identify the control window by the presenter's "YunhuanSession"
    // window property — no title bookkeeping needed.
    ctx.shared.group.lock().unwrap().control_window = Some(key.clone());
    let (c, swr) = (ctx.clone(), set_wall_rev.clone());
    let key2 = key.clone();
    // Spawn off the UI thread, after a beat: the tile stopped above still holds its WG relay
    // loopback pair for ~250–400 ms, and the plan's relay probe must not see it as taken
    // (it was — every spawn raced it and died on bind, os error 10048, the "闪退").
    let (addr, port, st) = (host.addr.clone(), host.port, set_status.clone());
    std::thread::Builder::new()
        .name(format!("control-spawn-{key}"))
        .spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let r = crate::spawn::spawn_session_at(&addr, port, &fp_arg, 15, None, Some(pid), false, child, move |event| {
                if matches!(event, crate::spawn::SpawnEvent::Exited { .. }) {
                    crate::shell_window::restore();
                    c.shared.group.lock().unwrap().control_window = None;
                    // The wall is still up → put this host's preview tile back.
                    if c.shared.wall.lock().unwrap().is_some() {
                        super::wall::restart_tile(&c, &key2, &swr);
                    }
                }
            });
            if let Err(e) = r {
                st.call(format!("拉起主控窗口失败：{e}"));
            }
        })
        .ok();
}

/// The hover-tracking pair `host_tile` needs: the currently hovered tile id + its root setter.
pub(crate) struct Hover {    pub(crate) current: Option<String>,
    pub(crate) set: AsyncSetState<Option<String>>,
}

/// The status row at the bottom of a tile: the host's OS mark, presence dot + Online/Offline,
/// plus a trust chip only where it says something (see [`status_row_with`]).
///
/// Retired from the tile face (the wall-era card shows only the picture, name and "…" menu);
/// kept for the profile-carrying variant's docs and a possible compact-mode return.
#[allow(dead_code)]
fn status_row(os: &str, online: Option<bool>, badge: Option<(&str, Pill)>) -> Element {
    status_row_with(os, online, badge, None)
}

/// [`status_row`] plus the profile: what a plain click on THIS tile will use — its own
/// profile on a pinned tile, the host's binding on the primary one. A binding whose profile
/// was deleted shows nothing and resolves as the defaults, which is what will happen on
/// connect (design §6).
///
/// The row is METADATA, not a badge shelf — three chips side by side read as noise. Paired
/// is the normal resting state of a saved host, so it earns NO chip at all; a chip appears
/// only where it carries a decision ("Trusted" = TOFU without pairing, "PIN"/"Open" on a
/// discovered host). The profile is a small dot in the profile's own colour plus its name
/// in plain caption text — recognisable at a glance without competing with the host name.
///
/// Currently unused: the wall-era tile face dropped the status row (see `status_row`).
#[allow(dead_code)]
fn status_row_with(
    os: &str,
    online: Option<bool>,
    badge: Option<(&str, Pill)>,
    profile: Option<(&str, Option<String>)>,
) -> Element {
    let mut items: Vec<Element> = Vec::new();
    // The OS mark leads the row; nothing at all for an older host that doesn't advertise
    // one, so those tiles render exactly as they always did. Raster at 16px from the
    // materialized cache (reactor has no vector element); the raw chain is the tooltip.
    if let Some(uri) = super::os_icons::uri(os) {
        items.push(
            Image::new_with_uri(uri)
                .width(16.0)
                .height(16.0)
                .tooltip(os)
                .vertical_alignment(VerticalAlignment::Center)
                .into(),
        );
    }
    if let Some(online) = online {
        items.push(
            presence_dot(online)
                .vertical_alignment(VerticalAlignment::Center)
                .into(),
        );
        items.push(
            text_block(if online { "在线" } else { "离线" })
                .font_size(11.0)
                .foreground(ThemeRef::SecondaryText)
                .vertical_alignment(VerticalAlignment::Center)
                .into(),
        );
    }
    if let Some((badge, kind)) = badge {
        items.push(
            pill(badge, kind)
                .vertical_alignment(VerticalAlignment::Center)
                .into(),
        );
    }
    if let Some((name, accent)) = profile {
        // The profile's own colour where it has one, a neutral disc where it doesn't — the
        // palette stays opt-in, and an unparsable value falls back rather than being trusted.
        let colour = accent
            .as_deref()
            .and_then(super::settings::hex_color)
            .unwrap_or(Color {
                a: 120,
                r: 128,
                g: 128,
                b: 128,
            });
        items.push(
            border(vstack(Vec::<Element>::new()).width(8.0).height(8.0))
                .background(colour)
                .corner_radius(4.0)
                .margin(edges(
                    if items.is_empty() { 0.0 } else { 4.0 },
                    0.0,
                    0.0,
                    0.0,
                ))
                .vertical_alignment(VerticalAlignment::Center)
                .into(),
        );
        items.push(
            text_block(name)
                .font_size(11.0)
                .foreground(ThemeRef::SecondaryText)
                .vertical_alignment(VerticalAlignment::Center)
                .into(),
        );
    }
    hstack(items)
        .spacing(6.0)
        .margin(edges(0.0, 12.0, 0.0, 0.0))
        .into()
}

/// The in-tile host editor (a ContentDialog can't hold text fields): every per-host
/// property in one place, mirroring the Apple client's add/edit sheet — name, address,
/// port, Wake-on-LAN MAC, and whether this machine shares its clipboard with the host.
/// Replaced a menu-item-per-property, which buried the useful entries in noise.
///
/// Drafts live in refs owned by the page and are read at Save time; the root `edit` state
/// carries only the target's fingerprint + initial name, so typing doesn't round-trip
/// through a re-render.
#[allow(clippy::too_many_arguments)]
fn edit_editor(
    key: &str,
    initial_name: &str,
    name_draft: HookRef<String>,
    addr_draft: HookRef<String>,
    port_draft: HookRef<String>,
    mac_draft: HookRef<String>,
    clip_draft: HookRef<bool>,
    set_edit: AsyncSetState<Option<(String, String)>>,
) -> Element {
    let commit = {
        let (key, se) = (key.to_string(), set_edit.clone());
        let (name_draft, addr_draft, port_draft, mac_draft, clip_draft) = (
            name_draft.clone(),
            addr_draft.clone(),
            port_draft.clone(),
            mac_draft.clone(),
            clip_draft.clone(),
        );
        move || {
            // Merge-on-save (`KnownHosts::update`): the spawned session writes what each
            // connect learned (fp, name, mode, mgmt port, last-used) to the same file from
            // its own process; saving the snapshot loaded at click time would silently
            // revert those — the race that used to undo this very sheet's clipboard toggle.
            let _ = KnownHosts::update(|known| {
                let Some(h) = find_host_by_key_mut(&mut known.hosts, &key) else {
                    return false;
                };
                // Each field falls back to what was stored: a cleared box means "leave it",
                // never "erase it" — except the MAC, which is legitimately clearable.
                let name = name_draft.borrow().trim().to_string();
                if !name.is_empty() {
                    h.name = name;
                }
                let addr = addr_draft.borrow().trim().to_string();
                if !addr.is_empty() {
                    h.addr = addr;
                }
                if let Ok(p) = port_draft.borrow().trim().parse::<u16>()
                    && p != 0
                {
                    h.port = p;
                }
                let mac = mac_draft.borrow().trim().to_string();
                h.mac = if mac.is_empty() {
                    Vec::new()
                } else {
                    mac.split(&[',', ' '][..])
                        .filter(|m| !m.trim().is_empty())
                        .map(|m| m.trim().to_string())
                        .collect()
                };
                h.clipboard_sync = *clip_draft.borrow();
                true
            });
            se.call(None);
        }
    };
    // The profile binding: what a plain click on this tile will use. It commits on change
    // rather than at Save — it is a picker with no draft ref, and the rest of the sheet's
    // fields are text boxes that genuinely need one.
    let profile_picker = {
        let catalog = pf_client_core::profiles::ProfilesFile::load();
        let stored = find_host_by_key(&KnownHosts::load().hosts, key)
            .and_then(|h| h.profile_id.clone());
        let mut names = vec!["默认设置".to_string()];
        let mut ids: Vec<String> = vec![String::new()];
        for p in &catalog.profiles {
            names.push(p.name.clone());
            ids.push(p.id.clone());
        }
        // A binding whose profile is gone reads as Default settings — the same "dangling
        // resolves as none" rule the connect path follows — and is cleaned up on the next pick.
        let current = stored
            .as_ref()
            .and_then(|id| ids.iter().position(|i| i == id))
            .unwrap_or(0);
        let key = key.to_string();
        ComboBox::new(names)
            .header("配置方案")
            .selected_index(current as i32)
            .on_selection_changed(move |i: i32| {
                let Some(id) = ids.get(i.max(0) as usize) else {
                    return;
                };
                // Merge-on-save, same reason as Save above.
                let _ = KnownHosts::update(|known| {
                    let Some(h) = find_host_by_key_mut(&mut known.hosts, &key) else {
                        return false;
                    };
                    let binding = (!id.is_empty()).then(|| id.clone());
                    if h.profile_id == binding {
                        return false;
                    }
                    h.profile_id = binding;
                    true
                });
            })
    };
    // The delivery profile (paced delivery, v0.43.0): per host, committed on change like
    // the profile binding — the next session asks the host for it (`Start` tag 5).
    let delivery_picker = {
        let stored =
            find_host_by_key(&KnownHosts::load().hosts, key).and_then(|h| h.delivery);
        let current = match stored {
            Some(1) => 1,
            Some(2) => 2,
            _ => 0,
        };
        let key = key.to_string();
        ComboBox::new(vec![
            "默认（突发）".to_string(),
            "限流（Capped）".to_string(),
            "平滑（Smooth）".to_string(),
        ])
        .header("发送整形")
        .selected_index(current)
        .on_selection_changed(move |i: i32| {
            let profile = match i {
                1 => Some(1),
                2 => Some(2),
                _ => None,
            };
            // Same keying and merge-on-save discipline as Save above (unknown values
            // store as `None`, same as the old fp-keyed `set_delivery`).
            let _ = KnownHosts::update(|known| {
                let Some(h) = find_host_by_key_mut(&mut known.hosts, &key) else {
                    return false;
                };
                let profile = profile.filter(|p| *p <= 2);
                if h.delivery == profile {
                    return false;
                }
                h.delivery = profile;
                true
            });
        })
    };
    let field = |label: &str, value: String, placeholder: &str, draft: HookRef<String>| {
        vstack((
            text_block(label)
                .font_size(12.0)
                .foreground(ThemeRef::SecondaryText)
                .horizontal_alignment(HorizontalAlignment::Left),
            text_box(&value)
                .placeholder_text(placeholder)
                .on_text_changed(move |t: String| draft.set(t)),
        ))
        .spacing(2.0)
    };
    let (name0, addr0, port0, mac0, clip0) = (
        name_draft.borrow().clone(),
        addr_draft.borrow().clone(),
        port_draft.borrow().clone(),
        mac_draft.borrow().clone(),
        *clip_draft.borrow(),
    );
    // A centred SHEET (scrim + card), not an in-grid tile: as a tile the editor inherited a
    // grid cell in the middle of the page, and on an ordinary window its lower half sat
    // below the fold with nothing hinting at it (live-diagnosed 2026-07-29: a control's
    // visible rect was a 9-px sliver). A sheet centres at its own height — and its content
    // sits in a scroll_view, so a short window scrolls the card instead of clipping it.
    // A tap on the scrim, or Escape, cancels (a tap INSIDE the card bubbles to the scrim —
    // the flag makes the scrim swallow exactly that one).
    let inside_tap = std::rc::Rc::new(std::cell::Cell::new(false));
    let cancel = {
        let se = set_edit.clone();
        move || se.call(None)
    };
    let modal = dialog_surface(scroll_view(
        vstack((
            text_block(format!("编辑 \u{201c}{initial_name}\u{201d}"))
                .font_size(20.0)
                .bold(),
            field("名称", name0, "例如：客厅", name_draft),
            field("地址", addr0, "IP 或主机名", addr_draft),
            field("端口", port0, "9777", port_draft),
            field(
                "MAC（网络唤醒）",
                mac0,
                "已知时自动填写",
                mac_draft,
            ),
            vstack((
                profile_picker,
                text_block(
                    "直接点击此主机时使用的设置。磁贴菜单中的\u{201c}使用配置连接\u{201d}\
                     可临时覆盖一次，不会修改此处的绑定。",
                )
                .font_size(12.0)
                .foreground(ThemeRef::SecondaryText)
                .wrap()
                .horizontal_alignment(HorizontalAlignment::Left),
            ))
            .spacing(4.0),
            vstack((
                delivery_picker,
                text_block(
                    "跨运营商/易丢包链路可试\u{201c}平滑\u{201d}：发送按码率整平，\
                     代价是约三分之一个帧间隔的额外延迟；\u{201c}限流\u{201d}把突发压到网口速率。\
                     默认不整形，下次连接生效。",
                )
                .font_size(12.0)
                .foreground(ThemeRef::SecondaryText)
                .wrap()
                .horizontal_alignment(HorizontalAlignment::Left),
            ))
            .spacing(4.0),
            vstack((
                ToggleSwitch::new(clip0)
                    .header("与此主机共享剪贴板")
                    .on_content("开")
                    .off_content("关")
                    .on_toggled(move |v: bool| clip_draft.set(v)),
                text_block(
                    "在一台机器上复制，在另一台机器上粘贴。默认对所有主机开启（文本），可\
                     在此按主机关闭；主机端的策略也必须允许剪贴板共享。",
                )
                .font_size(12.0)
                .foreground(ThemeRef::SecondaryText)
                .wrap()
                .horizontal_alignment(HorizontalAlignment::Left),
            ))
            .spacing(4.0),
            hstack((
                button("保存")
                    .accent()
                    .icon(Symbol::Accept)
                    .on_click(commit),
                button("取消")
                    .subtle()
                    .on_click(move || set_edit.call(None)),
            ))
            .spacing(8.0)
            .horizontal_alignment(HorizontalAlignment::Right),
        ))
        .spacing(10.0),
    ))
    .on_tapped({
        let inside_tap = inside_tap.clone();
        move || inside_tap.set(true)
    })
    .max_width(460.0)
    .horizontal_alignment(HorizontalAlignment::Center)
    .vertical_alignment(VerticalAlignment::Center)
    .margin(uniform(24.0));
    let scrim_cancel = cancel.clone();
    Element::from(
        border(modal)
            .background(Color {
                a: 140,
                r: 0,
                g: 0,
                b: 0,
            })
            .on_tapped(move || {
                if inside_tap.replace(false) {
                    return;
                }
                scrim_cancel();
            }),
    )
    .keyboard_accelerator(KeyboardAccelerator::new(
        VirtualKey::Escape,
        VirtualKeyModifiers::None,
        cancel,
    ))
}

pub(crate) fn hosts_page(props: &HostsProps, cx: &mut RenderCx) -> Element {
    let ctx = &props.svc.ctx;
    let status = props.status.as_str();
    let set_screen = &props.svc.set_screen;
    let set_status = &props.svc.set_status;
    let (manual, set_manual) = cx.use_state(String::new());
    // The Add-host field's live value, read by Connect at click time. This page's `use_state` is
    // unreliable as the click's source of truth: while the modal is open the page usually has no
    // reason to re-render (you open it precisely because the host ISN'T being discovered, so no
    // discovery tick fires), and the top-down reconcile skips this unchanged-props subtree — so a
    // sync `set_manual` write never re-renders the Connect button to re-capture the address, and it
    // would connect to the empty mount-time value. Mirror every keystroke into this stable ref (the
    // pair-screen PIN pattern). `manual` still drives the text box's displayed value.
    let manual_live = cx.use_ref(String::new());
    // The WireGuard add drafts, same live-ref mirror pattern as `manual_live`: the typed
    // server public key, and THIS machine's generated keypair (private stays in the saved
    // record; the public half is shown for the host admin). WG is the only connect path.
    let wg_pubkey_live = cx.use_ref(String::new());
    let wg_keypair_live = cx.use_ref(Option::<(String, String)>::None);
    let (remote_id, set_remote_id) = cx.use_state(String::new());
    let remote_id_live = cx.use_ref(String::new());
    let (remote_password, set_remote_password) = cx.use_state(String::new());
    let remote_password_live = cx.use_ref(String::new());
    let (show_local_password, set_show_local_password) = cx.use_state(true);
    // "Add host" modal open state lives in ROOT (see `HostsProps`).
    let show_add = props.show_add;
    let set_show_add = &props.set_show_add;
    // Forget confirmation and in-progress rename live in ROOT state (see `HostsProps`) — the
    // overflow menu's flyout clicks can't re-render off a sync setter. Both are
    // `(stable key, _)` — the record's `id`, not its fp (see `position_by_key`).
    let forget = props.forget.clone();
    let rename = props.rename.clone();
    let set_forget = &props.set_forget;
    let set_rename = &props.set_rename;
    // The live edit drafts, read at Save time (see `edit_editor`). Root `rename` carries only
    // the target's stable key + initial name, so typing never round-trips through a
    // re-render. Every draft is re-seeded from the STORED host whenever the edit target
    // changes (open, cancel, or switching to another host).
    let name_draft = cx.use_ref(String::new());
    let addr_draft = cx.use_ref(String::new());
    let port_draft = cx.use_ref(String::new());
    let mac_draft = cx.use_ref(String::new());
    let clip_draft = cx.use_ref(false);
    let edit_seed = cx.use_ref(Option::<String>::None);
    {
        let active = rename.as_ref().map(|(key, _)| key.clone());
        if *edit_seed.borrow() != active {
            let stored = active.as_ref().and_then(|key| {
                let known = KnownHosts::load();
                find_host_by_key(&known.hosts, key).cloned()
            });
            name_draft.set(stored.as_ref().map(|h| h.name.clone()).unwrap_or_default());
            addr_draft.set(stored.as_ref().map(|h| h.addr.clone()).unwrap_or_default());
            port_draft.set(
                stored
                    .as_ref()
                    .map(|h| h.port.to_string())
                    .unwrap_or_default(),
            );
            mac_draft.set(
                stored
                    .as_ref()
                    .map(|h| h.mac.join(", "))
                    .unwrap_or_default(),
            );
            // Clipboard defaults ON (the serde default for a record that never wrote the
            // key); a host with no stored record at all gets the same default here.
            clip_draft.set(stored.as_ref().map(|h| h.clipboard_sync).unwrap_or(true));
            edit_seed.set(active);
        }
    }
    let hover = Hover {
        current: props.hover.clone(),
        set: props.set_hover.clone(),
    };
    let mut known = KnownHosts::load();
    // Stores written before pending-fp ids existed hold several WG hosts with an EMPTY
    // fingerprint — and the session's `learn_fp_by_addr` resolves by address, so they were
    // indistinguishable there (and older builds keyed every host row by fp, collapsing them
    // into one row; rows are keyed by the stable record id now). Repair in place, and
    // persist through merge-on-save so a concurrent session learn-write isn't reverted.
    if crate::trust::repair_pending_fps(&mut known) {
        let _ = KnownHosts::update(|k| crate::trust::repair_pending_fps(k));
    }

    // Responsive column count from the live window width (re-renders on resize): as many
    // TILE_MIN_WIDTH columns as fit the page's content width, at least one.
    let window = cx.use_inner_size();
    let content_w = (window.width - 64.0).clamp(TILE_MIN_WIDTH, 1120.0);
    let cols = (((content_w + TILE_GAP) / (TILE_MIN_WIDTH + TILE_GAP)).floor() as usize).max(1);
    // The card face is a 16:9 video area; its height derives from the tile width this grid
    // actually gets, so every card in a row shares one geometry.
    let tile_w =
        ((content_w - cols.saturating_sub(1) as f64 * TILE_GAP) / cols as f64).max(160.0);
    let video_h = (tile_w * 9.0 / 16.0).floor();
    // The live wall, mapped for the tile loop below: the record's stable key (id, else
    // addr:port) → its preview tile. Keyed by id rather than fp_hex because a WG host's
    // first connect REPLACES its pending fingerprint — an fp-keyed map would lose the tile
    // mid-wall. Empty when the wall is off — cards then render their placeholder face.
    let wall_tiles: std::collections::HashMap<String, Arc<live::LiveTile>> = {
        let guard = ctx.shared.wall.lock().unwrap();
        guard
            .as_ref()
            .map(|w| w.tiles.iter().map(|t| (t.host_id.clone(), t.clone())).collect())
            .unwrap_or_default()
    };
    let wall_live = !wall_tiles.is_empty();
    // Group-control selection + switches, read fresh each render (the handlers mutate the
    // shared set and bump hosts_rev to get this page re-run).
    let (group_selected, group_broadcast, group_enlarged) = {
        let g = ctx.shared.group.lock().unwrap();
        (g.selected.clone(), g.broadcast, g.enlarged.clone())
    };
    let mut body: Vec<Element> = Vec::new();

    // Header: title block + the page actions. ONE labelled primary — Add host, in accent —
    // and the rest icon-only with tooltips: four written-out buttons in a row read as four
    // competing calls to action (review feedback), and icon-only needs no compact-width
    // special case either.
    let icon_btn =
        |label: &str, sym: Symbol| button("").icon(sym).tooltip(label).automation_name(label);
    body.push(
        grid((
            vstack((
                text_block("电鳗云电脑").font_size(30.0).bold(),
                text_block("同一程序双向互控：分享本机双码，或输入对方双码连接。")
                    .wrap()
                    .foreground(ThemeRef::SecondaryText),
            ))
            .spacing(2.0)
            .grid_column(0)
            .vertical_alignment(VerticalAlignment::Center),
            hstack({
                let mut actions: Vec<Element> = Vec::new();
                actions.push(
                    icon_btn(
                        if wall_live { "停止屏幕墙" } else { "屏幕墙" },
                        if wall_live {
                            Symbol::Cancel
                        } else {
                            Symbol::FullScreen
                        },
                    )
                    .on_click({
                        let (c, st, swr) =
                            (ctx.clone(), set_status.clone(), props.set_wall_rev.clone());
                        move || {
                            // The wall is embedded in THIS grid now: the button toggles it —
                            // start spins up every connectable host's preview tile, stop tears
                            // the batch down; the cards re-render off the bump either way.
                            if c.shared.wall.lock().unwrap().is_some() {
                                super::wall::stop_wall(&c, &swr);
                            } else {
                                super::wall::start_wall(&c, &st, &swr);
                            }
                        }
                    })
                    .into(),
                );
                // 屏幕墙帧率:5/10/15 三档,即每个预览瓦片请求的刷新率。写回全局设置;
                // 屏幕墙运行中改动立即重启整墙生效(start_wall 会先停掉旧批次),否则下次
                // 启动屏幕墙时生效。当前档在菜单里带 ✓ 前缀,重复点选不重启。
                let cur_fps = super::live::validated_wall_fps(&ctx.settings.lock().unwrap());
                actions.push(
                    button(format!("{cur_fps} fps"))
                        .tooltip("屏幕墙每路预览的帧率(5/10/15)——运行中改动会重启屏幕墙生效")
                        .automation_name("屏幕墙帧率")
                        .menu_flyout(
                            [5u32, 10, 15]
                                .into_iter()
                                .map(|f| {
                                    menu_item(if f == cur_fps {
                                        format!("✓ {f} fps")
                                    } else {
                                        format!("{f} fps")
                                    })
                                })
                                .collect::<Vec<_>>(),
                        )
                        .on_item_clicked({
                            let (c, st, swr) =
                                (ctx.clone(), set_status.clone(), props.set_wall_rev.clone());
                            let (shr, rev) = (props.set_hosts_rev.clone(), props.hosts_rev);
                            move |item: String| {
                                let Some(fps) = item
                                    .trim_start_matches("✓ ")
                                    .strip_suffix(" fps")
                                    .and_then(|n| n.parse::<u32>().ok())
                                else {
                                    return;
                                };
                                if fps == cur_fps {
                                    return;
                                }
                                {
                                    // Merge-on-save (`Settings::update`): re-reads the file
                                    // at save time and re-applies this one field, so another
                                    // writer's change that landed in between survives.
                                    crate::trust::Settings::update(|s| {
                                        s.wall_fps = fps;
                                        true
                                    });
                                    *c.settings.lock().unwrap() =
                                        crate::trust::Settings::load();
                                }
                                // A live wall takes the new rate NOW — start_wall stops the
                                // old batch before spinning the new one.
                                if c.shared.wall.lock().unwrap().is_some() {
                                    super::wall::start_wall(&c, &st, &swr);
                                }
                                shr.call(rev + 1);
                            }
                        })
                        .into(),
                );
                // 省流模式（低性能机）：H.264 + 每路解码限 2 线程。写回全局设置；运行中
                // 改动立即重启整墙生效（start_wall 会先停掉旧批次）。
                let low_power = ctx.settings.lock().unwrap().wall_low_power;
                actions.push(
                    button(if low_power { "✓ 省流模式" } else { "省流模式" })
                        .tooltip("低性能电脑用：预览改走 H.264 + 每路解码限 2 线程，CPU 占用大幅下降；运行中改动会重启屏幕墙生效")
                        .automation_name("屏幕墙省流模式")
                        .on_click({
                            let (c, st, swr) = (ctx.clone(), set_status.clone(), props.set_wall_rev.clone());
                            let (shr, rev) = (props.set_hosts_rev.clone(), props.hosts_rev);
                            move || {
                                let now = !c.settings.lock().unwrap().wall_low_power;
                                crate::trust::Settings::update(|s| {
                                    s.wall_low_power = now;
                                    true
                                });
                                *c.settings.lock().unwrap() = crate::trust::Settings::load();
                                if c.shared.wall.lock().unwrap().is_some() {
                                    super::wall::start_wall(&c, &st, &swr);
                                }
                                shr.call(rev + 1);
                            }
                        })
                        .into(),
                );
                // 群控 controls: 全选 ticks every saved host, 群控 switches the enlarged
                // view's input between "only this machine" and "every ticked machine". Both
                // mutate Shared::group and bump hosts_rev — their handlers are wired in the
                // reactor backend, so only a root-state bump re-renders the page (the same
                // reason the flyout actions do it).
                let all_keys: Vec<String> =
                    known.hosts.iter().map(super::wall::host_key).collect();
                let all_selected =
                    !all_keys.is_empty() && all_keys.iter().all(|k| group_selected.contains(k));
                actions.push(
                    check_box(all_selected)
                        .content("全选")
                        .tooltip(if wall_live {
                            "屏幕墙运行中，选择已锁定——先停止屏幕墙再调整"
                        } else {
                            "勾选/取消全部主机——屏幕墙与群控只作用于勾选的机器"
                        })
                        .enabled(!wall_live)
                        .on_checked({
                            let (c, shr) = (ctx.clone(), props.set_hosts_rev.clone());
                            let rev = props.hosts_rev;
                            move |on: bool| {
                                {
                                    let mut g = c.shared.group.lock().unwrap();
                                    if on {
                                        for k in &all_keys {
                                            g.selected.insert(k.clone());
                                        }
                                    } else {
                                        g.selected.clear();
                                    }
                                }
                                shr.call(rev + 1);
                            }
                        })
                        .vertical_alignment(VerticalAlignment::Center)
                        .into(),
                );
                actions.push(
                    check_box(group_broadcast)
                        .content("群控")
                        .tooltip("开启后，放大窗口里的键盘/鼠标操作同时发送到所有勾选的机器")
                        .on_checked({
                            let (c, shr) = (ctx.clone(), props.set_hosts_rev.clone());
                            let rev = props.hosts_rev;
                            move |on: bool| {
                                c.shared.group.lock().unwrap().broadcast = on;
                                shr.call(rev + 1);
                            }
                        })
                        .vertical_alignment(VerticalAlignment::Center)
                        .into(),
                );
                // 批量操作（连连控任务栏的对应物）:群控开启时可用,作用于所有勾选的活瓦片
                // (一个都没勾选时 = 全部活瓦片,与广播目标一致)。
                actions.push(
                    button("批量操作")
                        .icon(Symbol::Send)
                        .enabled(group_broadcast)
                        .tooltip(if group_broadcast {
                            "对勾选的主机批量执行:发送剪贴板文本、组合键等"
                        } else {
                            "先勾选页头的\"群控\""
                        })
                        .menu_flyout(vec![
                            menu_item(BATCH_SEND_CLIP),
                            menu_separator(),
                            menu_item(BATCH_SHOW_DESKTOP),
                            menu_item(BATCH_TASKMGR),
                            menu_item(BATCH_ALT_TAB),
                            menu_separator(),
                            menu_item(BATCH_COPY),
                            menu_item(BATCH_PASTE),
                        ])
                        .on_item_clicked({
                            let c = ctx.clone();
                            move |item: String| {
                                let sh = &c.shared;
                                match item.as_str() {
                                    BATCH_SEND_CLIP => {
                                        match pf_client_core::clipboard::get_text() {
                                            Some(text) => {
                                                let n = group_input::send_text(sh, &text);
                                                tracing::info!(hosts = n, len = text.len(), "batch clipboard text sent");
                                            }
                                            None => tracing::info!("batch clipboard: no text (or concealed)"),
                                        }
                                    }
                                    // VK: LWIN 0x5B, LCTRL 0xA2, LSHIFT 0xA0, LMENU 0xA4.
                                    BATCH_SHOW_DESKTOP => group_input::send_combo(sh, &[0x5B, 0x44]),
                                    BATCH_TASKMGR => group_input::send_combo(sh, &[0xA2, 0xA0, 0x1B]),
                                    BATCH_ALT_TAB => group_input::send_combo(sh, &[0xA4, 0x09]),
                                    BATCH_COPY => group_input::send_combo(sh, &[0xA2, 0x43]),
                                    BATCH_PASTE => group_input::send_combo(sh, &[0xA2, 0x56]),
                                    _ => {}
                                }
                            }
                        })
                        .vertical_alignment(VerticalAlignment::Center)
                        .into(),
                );
                actions.push(
                    icon_btn("键盘快捷键", Symbol::Keyboard)
                        .on_click({
                            let ss = set_screen.clone();
                            move || ss.call(Screen::Help)
                        })
                        .into(),
                );
                actions.push(
                    icon_btn("设置", Symbol::Setting)
                        .on_click({
                            let (c, ss) = (ctx.clone(), set_screen.clone());
                            move || {
                                // Re-base the settings snapshot on the file before the page
                                // renders — this process is not its only writer (see
                                // settings::refresh_snapshot).
                                super::settings::refresh_snapshot(&c);
                                ss.call(Screen::Settings)
                            }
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
        .into(),
    );

    let local_peer = super::peer::local_peer();
    let local_card = match local_peer {
        Ok(local) => {
            let local_id = local.id;
            let local_password = local.password;
            card(vstack((
                text_block("允许远程控制本设备").font_size(18.0).bold(),
                text_block("本机设备 ID").foreground(ThemeRef::SecondaryText),
                hstack((
                    text_block(local_id.clone())
                        .font_size(26.0)
                        .bold()
                        .font_family("Consolas")
                        .selectable(),
                    button("复制").subtle().on_click({
                        let id = local_id.clone();
                        move || pf_client_core::clipboard::set_text(&id)
                    }),
                ))
                .spacing(8.0),
                text_block("本机临时密码").foreground(ThemeRef::SecondaryText),
                text_block(if show_local_password {
                    local_password.clone()
                } else {
                    "••••••••••".into()
                })
                .font_size(22.0)
                .font_family("Consolas")
                .selectable(),
                hstack((
                    button(if show_local_password {
                        "隐藏密码"
                    } else {
                        "显示密码"
                    })
                    .subtle()
                    .on_click({
                        let set = set_show_local_password.clone();
                        move || set.call(!show_local_password)
                    }),
                    button("刷新密码").subtle().on_click({
                        let (st, shr) = (set_status.clone(), props.set_hosts_rev.clone());
                        let rev = props.hosts_rev;
                        move || {
                            let (st, shr) = (st.clone(), shr.clone());
                            std::thread::spawn(move || {
                                match super::peer::refresh_local_password() {
                                    Ok(_) => st.call("本机临时密码已刷新".into()),
                                    Err(e) => st.call(e),
                                }
                                shr.call(rev + 1);
                            });
                        }
                    }),
                ))
                .spacing(8.0),
            ))
            .spacing(8.0))
            .grid_column(0)
        }
        Err(e) => card(
            vstack((
                text_block("本设备可被远程控制").font_size(18.0).bold(),
                text_block(e).wrap().foreground(ThemeRef::SecondaryText),
                text_block("请先完成本机服务安装和初始化").wrap(),
            ))
            .spacing(8.0),
        )
        .grid_column(0),
    };
    let remote_card = card(vstack((
        text_block("远程控制对方设备").font_size(18.0).bold(),
        text_box(remote_id.clone())
            .header("对方设备 ID")
            .placeholder_text("9 位设备代码")
            .on_text_changed({
                let live = remote_id_live.clone();
                move |value: String| {
                    live.set(value.clone());
                    set_remote_id.call(value);
                }
            }),
        PasswordBox::new()
            .value(remote_password.clone())
            .header("对方密码")
            .placeholder_text("对方访问密码")
            .on_password_changed({
                let live = remote_password_live.clone();
                move |value: String| {
                    live.set(value.clone());
                    set_remote_password.call(value);
                }
            }),
        button("远程控制")
            .accent()
            .on_click({
                let (ctx, ss, st) = (ctx.clone(), set_screen.clone(), set_status.clone());
                let (id, password) = (remote_id_live.clone(), remote_password_live.clone());
                move || {
                    super::peer::connect_by_id(
                        &ctx,
                        id.borrow().trim().to_string(),
                        password.borrow().clone(),
                        &ss,
                        &st,
                    );
                }
            }),
    ))
    .spacing(10.0))
    .grid_column(1);
    body.push(
        grid((local_card, remote_card))
            .columns([GridLength::Star(1.0), GridLength::Star(1.0)])
            .column_spacing(14.0)
            .into(),
    );

    if !status.is_empty() {
        body.push(
            InfoBar::new("连接状态")
                .message(status.to_string())
                .error()
                .is_closable(false)
                .into(),
        );
    }

    // Saved hosts — reachable even when the probe sweep hasn't refreshed yet.
    if !known.hosts.is_empty() {
        body.push(section("最近设备"));
        let mut tiles: Vec<Element> = Vec::new();
        // One catalog read per render, shared by every tile's menu and chip.
        let profiles: Vec<(String, String, Option<String>)> =
            pf_client_core::profiles::ProfilesFile::load()
                .profiles
                .into_iter()
                .map(|p| (p.id, p.name, p.accent))
                .collect();
        for k in &known.hosts {
            // The record's stable key (id, else addr:port — see `wall::host_key`): every
            // per-host action below — menu, hover, group chip, wall tile — addresses the
            // record by this, NEVER by `fp_hex` (not unique: WG clones share one, and
            // never-connected hosts all carry an empty one).
            let host_key = super::wall::host_key(k);
            let target = Target {
                name: k.name.clone(),
                addr: k.addr.clone(),
                port: k.port,
                fp_hex: Some(k.fp_hex.clone()),
                pair_optional: false,
                mac: k.mac.clone(),
                mgmt_port: k.mgmt_port,
                profile: None,
                launch: None,
                wg: k.wg.is_some(),
            };
            // A WireGuard host's QUIC port only listens on the tunnel's loopback end, so no
            // direct probe could ever reach it — and WG is the only connect path in this
            // build, so tiles carry no presence pip (and no probe sweep runs — see mod.rs).
            let menu = {
                let (svc, target) = (props.svc.clone(), target.clone());
                let (sf, sr) = (set_forget.clone(), set_rename.clone());
                let (key, name) = (host_key.clone(), k.name.clone());
                let menu_profiles = profiles.clone();
                let (hosts_rev, set_hosts_rev) = (props.hosts_rev, props.set_hosts_rev.clone());
                let (link_host, link_profile) = (k.clone(), None::<String>);
                let shortcut_host = k.clone();
                button("")
                    .icon(Symbol::More)
                    .subtle()
                    // Half the stock icon-button size: 14→7 glyph, 32→16 box, zero padding
                    // (the default ~11px side padding would clip the glyph in a 16px box).
                    .font_size(7.0)
                    .width(16.0)
                    .height(16.0)
                    .min_width(16.0)
                    .min_height(16.0)
                    .padding(edges(0.0, 0.0, 0.0, 0.0))
                    .tooltip("更多选项")
                    .automation_name("更多选项")
                    .menu_flyout({
                        // Kept short deliberately, and in sections. It had grown into a list of
                        // everything, with the entries you actually reach for (connect, library,
                        // speed) buried in list management. The per-profile families nest in
                        // SUBMENUS — one "Connect with" and one "Pin tiles" — so the top level
                        // stays a fixed handful whatever the catalog grows to.
                        let mut items = vec![menu_item(MENU_CONNECT)];

                        items.push(menu_separator());
                        // The speed test dials the host's QUIC port directly, which a
                        // WireGuard host only exposes inside the tunnel — skip it there.
                        if k.wg.is_none() {
                            items.push(menu_item(MENU_SPEED));
                        }

                        items.push(menu_separator());
                        items.push(menu_item(MENU_COPY_LINK));
                        items.push(menu_item(MENU_SHORTCUT));

                        items.push(menu_separator());
                        items.push(menu_item(MENU_EDIT));
                        items.push(menu_item(MENU_FORGET));
                        items
                    })
                    .on_item_clicked(move |item: String| match item.as_str() {
                        // The profile items are dynamic, so they are matched by prefix before
                        // the fixed ones.
                        _ if item.starts_with(MENU_PIN) || item.starts_with(MENU_UNPIN) => {
                            let (on, name) = if let Some(n) = item.strip_prefix(MENU_PIN) {
                                (true, n)
                            } else {
                                (false, item.trim_start_matches(MENU_UNPIN))
                            };
                            let Some((id, ..)) = menu_profiles.iter().find(|(_, n, _)| n == name)
                            else {
                                return;
                            };
                            tracing::info!(pin = %id, host = %key, on, "pin toggle");
                            let r = KnownHosts::update(|known| {
                                let Some(h) = find_host_by_key_mut(&mut known.hosts, &key)
                                else {
                                    return false;
                                };
                                h.pinned_profiles.retain(|x| x != id);
                                if on {
                                    h.pinned_profiles.push(id.clone());
                                }
                                true
                            });
                            if let Err(e) = r {
                                tracing::warn!(error = %format!("{e:#}"), "saving a pin");
                            }
                            // The store changed behind the tiles and nothing the page reads
                            // as state did — the bump is what makes the pinned tile appear
                            // (or vanish) NOW, not on the next discovery tick.
                            set_hosts_rev.call(hosts_rev + 1);
                        }
                        MENU_SHORTCUT => {
                            let url = pf_client_core::deeplink::DeepLink::for_host(
                                &shortcut_host,
                                None,
                                None,
                            )
                            .to_url();
                            match crate::deeplink::write_shortcut(&shortcut_host.name, &url) {
                                Ok(p) => tracing::info!(path = %p.display(), "shortcut written"),
                                Err(e) => tracing::warn!(error = %e, "writing the shortcut"),
                            }
                        }
                        MENU_COPY_LINK => {
                            let url = pf_client_core::deeplink::DeepLink::for_host(
                                &link_host,
                                None,
                                link_profile.as_deref(),
                            )
                            .to_url();
                            pf_client_core::clipboard::set_text(&url);
                        }
                        MENU_CONNECT => {
                            initiate(&svc.ctx, target.clone(), &svc.set_screen, &svc.set_status)
                        }
                        MENU_SPEED => {
                            *svc.ctx.shared.target.lock().unwrap() = target.clone();
                            // New run: invalidate any still-in-flight probe, reset the screen.
                            svc.ctx
                                .shared
                                .speed_gen
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            svc.set_speed.call(SpeedState::Running);
                            svc.set_screen.call(Screen::SpeedTest);
                        }
                        MENU_EDIT => sr.call(Some((key.clone(), name.clone()))),
                        MENU_FORGET => sf.call(Some((key.clone(), name.clone()))),
                        // "Connect with"'s submenu leaves: a bare profile name, or
                        // SUB_WITH_DEFAULT. `Some("")` — not `None` — so Default settings
                        // really does override a bound host for this one connect.
                        other => {
                            let profile_id = if other == SUB_WITH_DEFAULT {
                                Some(String::new())
                            } else {
                                menu_profiles
                                    .iter()
                                    .find(|(_, n, _)| n == other)
                                    .map(|(id, _, _)| id.clone())
                            };
                            if let Some(id) = profile_id {
                                let mut target = target.clone();
                                target.profile = Some(id);
                                initiate(&svc.ctx, target, &svc.set_screen, &svc.set_status)
                            }
                        }
                    })
            };
            let (ctx2, ss, st) = (ctx.clone(), set_screen.clone(), set_status.clone());
            let pinned_base = target.clone();
            // This host's live preview tile, when the wall owns one — the card's face becomes
            // its picture, and the tile's status rides under the name while it says something.
            // Keyed by the record's stable key (see the wall_tiles map's note).
            let live_tile = wall_tiles.get(&host_key).cloned();
            let live_status = live_tile
                .as_ref()
                .map(|t| t.status.lock().unwrap().clone());
            // While this tile is enlarged in the overlay the card shows a static note, not a
            // second live canvas: two canvases on one tile steal each other's published frames
            // (newest-wins take) and double the per-frame GPU upload — a real lag source for
            // the overlay.
            let enlarged_here = group_enlarged.as_deref() == Some(host_key.as_str());
            let (face_tile, face_status) = if enlarged_here {
                (None, Some("放大显示中…".to_string()))
            } else {
                (live_tile.clone(), live_status)
            };
            // The group-control tick chip (top-left). Toggling mutates the shared selection
            // and bumps hosts_rev — the chip's handler is backend-wired, like the flyout's.
            // Locked while the wall runs (its tiles were started FROM the selection).
            let select: Option<(bool, bool, Box<dyn Fn()>)> = {
                let (c, shr, rev) = (ctx.clone(), props.set_hosts_rev.clone(), props.hosts_rev);
                let key = host_key.clone();
                Some((
                    group_selected.contains(&host_key),
                    !wall_live,
                    Box::new(move || {
                        {
                            let mut g = c.shared.group.lock().unwrap();
                            if !g.selected.remove(&key) {
                                g.selected.insert(key.clone());
                            }
                        }
                        shr.call(rev + 1);
                    }),
                ))
            };
            // A live wall tile already IS the connection. The plain card tap goes INERT while
            // the tile is live (a second dial would read as this client's reconnect and
            // preempt the tile host-side); the overlay opens ONLY from the ⛶ button, per the
            // operator's ask. Enlarging switches the tile to its 10 Mbps / 60 Hz / high-cap
            // quality LIVE (SetBitrate + request_mode — no reconnect, so the picture and the
            // input path never drop).
            let (on_tap, enlarge): (Option<Box<dyn Fn()>>, Option<Box<dyn Fn()>>) =
                if live_tile.is_some() {
                    let (c, st, swr) =
                        (ctx.clone(), set_status.clone(), props.set_wall_rev.clone());
                    let host = k.clone();
                    let on_enlarge: Box<dyn Fn()> = Box::new(move || {
                        open_control_window(&c, &host, &st, &swr);
                    });
                    (None, Some(on_enlarge))
                } else {
                    (
                        Some(Box::new(move || {
                            initiate(&ctx2, target.clone(), &ss, &st)
                        })),
                        None,
                    )
                };
            // 群控 direct control: with the switch on, every TICKED host's live card face
            // accepts pointer input and broadcasts it (an empty selection means all live
            // tiles, matching group_input::targets).
            let ctl: Option<(Arc<Shared>, Arc<live::LiveTile>)> = if group_broadcast
                && (group_selected.is_empty() || group_selected.contains(&host_key))
            {
                live_tile.clone().map(|t| (ctx.shared.clone(), t))
            } else {
                None
            };
            tiles.push(host_tile(
                &host_key,
                &hover,
                &k.name,
                face_status,
                face_tile,
                video_h,
                Some(menu),
                on_tap,
                select,
                enlarge,
                ctl,
            ));

            // …then this host's pinned host+profile tiles, in the order they were pinned
            // (design §5.2a). They share the host's live status because they read the same
            // record, and a pin whose profile is gone simply doesn't render. Their menu is
            // deliberately short: a pinned tile is a shortcut, not a second host, so it carries
            // only what STARTS it (the library — this tile's connect with a title picked first,
            // which is why the grid it opens launches with the tile's profile), the link that
            // reproduces it, and the way to remove it. Everything that configures the machine —
            // pair, speed test, wake, edit, forget, and pinning itself — stays on the primary
            // tile's menu, the one place you decide it.
            for id in &k.pinned_profiles {
                let Some((id, name, _accent)) = profiles.iter().find(|(pid, ..)| pid == id) else {
                    continue;
                };
                let (ctx3, ss3, st3) = (ctx.clone(), set_screen.clone(), set_status.clone());
                let mut pinned_target = pinned_base.clone();
                pinned_target.profile = Some(id.clone());
                let pinned_menu = {
                    let (key, pin_id) = (host_key.clone(), id.clone());
                    let (hosts_rev, set_hosts_rev) = (props.hosts_rev, props.set_hosts_rev.clone());
                    let link_host = k.clone();
                    let link_profile = id.clone();
                    let unpin_label = format!("{MENU_UNPIN}{name}");
                    let unpin_item = unpin_label.clone();
                    button("")
                        .icon(Symbol::More)
                        .subtle()
                        // Half size, same as the saved-host tile's "⋯" above.
                        .font_size(7.0)
                        .width(16.0)
                        .height(16.0)
                        .min_width(16.0)
                        .min_height(16.0)
                        .padding(edges(0.0, 0.0, 0.0, 0.0))
                        .tooltip("更多选项")
                        .automation_name("更多选项")
                        .menu_flyout({
                            let mut items = Vec::new();
                            items.push(menu_item(MENU_COPY_LINK));
                            items.push(menu_separator());
                            items.push(menu_item(unpin_label));
                            items
                        })
                        .on_item_clicked(move |item: String| match item.as_str() {
                            MENU_COPY_LINK => {
                                let url = pf_client_core::deeplink::DeepLink::for_host(
                                    &link_host,
                                    None,
                                    Some(link_profile.as_str()),
                                )
                                .to_url();
                                pf_client_core::clipboard::set_text(&url);
                            }
                            other if other == unpin_item => {
                                tracing::info!(pin = %pin_id, host = %key, on = false, "pin toggle");
                                let r = KnownHosts::update(|known| {
                                    let Some(h) =
                                        find_host_by_key_mut(&mut known.hosts, &key)
                                    else {
                                        return false;
                                    };
                                    h.pinned_profiles.retain(|x| x != &pin_id);
                                    true
                                });
                                if let Err(e) = r {
                                    tracing::warn!(error = %format!("{e:#}"), "saving a pin");
                                }
                                // Same reason as the primary tile's toggle: nothing the page reads
                                // as state changed, so the bump is what makes this tile vanish NOW.
                                set_hosts_rev.call(hosts_rev + 1);
                            }
                            _ => {}
                        })
                };
                tiles.push(host_tile(
                    // Its own hover key: two tiles for one host must not light up together.
                    &format!("{}#{id}", host_key),
                    &hover,
                    // A pinned tile is a host+profile shortcut: the name says both. No live
                    // face — a preview tile belongs to the host's primary card.
                    &format!("{} · {name}", k.name),
                    None,
                    None,
                    video_h,
                    Some(pinned_menu),
                    Some(Box::new(move || {
                        initiate(&ctx3, pinned_target.clone(), &ss3, &st3)
                    })),
                    // Profile shortcut tiles stay out of the group-control selection, the
                    // overlay button and direct control alike.
                    None,
                    None,
                    None,
                ));
            }
        }
        body.push(tile_grid(tiles, cols, TILE_GAP));
    }

    // Forget confirmation, armed while `forget` holds a pending host. ALWAYS MOUNTED with
    // `is_open` doing the arming, and in a STABLE trailing layer rather than in `body`
    // (whose child list shifts with discovery): unmounting — or positionally re-pairing —
    // a ContentDialog trips the reactor backend's phantom-child bookkeeping (the handle
    // dies before `remove_child` runs, the dialog stops being recognised as phantom, and a
    // visual child that never existed gets RemoveAt()'d — E_BOUNDS panic; see the
    // delete-profile dialog in settings.rs). Confirmed first, since it's destructive and
    // re-establishing trust needs a fresh pairing.
    let forget_confirm: Element = {
        let sf = set_forget.clone();
        let pending = forget.clone();
        let content = pending
            .as_ref()
            .map(|(_, name)| {
                format!(
                    "忘记 \u{201C}{name}\u{201D}？重新连接需要再次配对（或信任）\
                     该主机。"
                )
            })
            .unwrap_or_default();
        ContentDialog::new("移除已保存的主机？")
            .content(content)
            .primary_button_text("移除")
            .close_button_text("取消")
            .is_open(pending.is_some())
            .on_closed(move |r: ContentDialogResult| {
                if r == ContentDialogResult::Primary
                    && let Some((key, _)) = &pending
                {
                    // Merge-on-save: a session learn-write that landed since this dialog
                    // opened survives the removal. Keyed by the record's stable id, never
                    // fp (`remove_by_fp` would delete every WG clone twin at once).
                    let _ = KnownHosts::update(|known| {
                        let Some(i) = position_by_key(&known.hosts, key) else {
                            return false;
                        };
                        known.hosts.remove(i);
                        true
                    });
                }
                sf.call(None); // re-renders the page; the row is gone on the next load
            })
            .into()
    };

    let page = page_wide(body);

    // "Add host" modal: a scrim + centered card. It's an in-tree overlay, not a WinUI
    // ContentDialog, because ContentDialog is text-only in windows-reactor (no room for a text
    // field). The scrim border fills the cell and is hit-testable, so it blocks the page behind;
    // it closes only via Cancel/Connect (a scrim tap would bubble `Tapped` up from the card too).
    let connect_manual = {
        let (ctx2, ss, st, live, sa) = (
            ctx.clone(),
            set_screen.clone(),
            set_status.clone(),
            manual_live.clone(),
            set_show_add.clone(),
        );
        let (wg_pubkey_live, wg_keypair_live) = (
            wg_pubkey_live.clone(),
            wg_keypair_live.clone(),
        );
        move || {
            let text = live.borrow();
            let text = text.trim();
            if text.is_empty() {
                return;
            }
            let (addr, port) = match text.rsplit_once(':') {
                Some((a, p)) => (a.to_string(), p.parse().unwrap_or(9777)),
                None => (text.to_string(), 9777),
            };
            // WireGuard is the ONLY connect path: the server key is required. Validate it NOW
            // (a bad key must not close the modal on a dead record), and use this machine's
            // stable keypair (loaded from / minted into the config dir — one WG identity per
            // device).
            let server_pub = wg_pubkey_live.borrow().trim().to_string();
            if server_pub.is_empty() {
                st.call("请填写服务器公钥（主机端 host.key.pub 的内容）".to_string());
                return;
            }
            if let Err(e) = pf_native_link::identity::parse_identity(&server_pub) {
                st.call(format!("WireGuard 服务器公钥无效：{e}"));
                return;
            }
            let Some((client_priv, _)) =
                wg_keypair_live.borrow().clone().or_else(|| wg_machine_keypair())
            else {
                st.call("无法生成本机 WireGuard 密钥（配置目录不可写）".to_string());
                return;
            };
            let peer = WgPeer {
                server_pub,
                client_priv,
            };
            // Persist the WG keys on this host's record (updating it in place when the
            // address is already saved), so the next connect needs no dialog at all.
            // Merge-on-save (`KnownHosts::update`): a session learn-write that landed since
            // the modal opened survives this save.
            let r = KnownHosts::update(|known| {
                // Repair stores written before pending ids existed: any host still on an
                // empty fp gets a unique one FIRST, or the addr-match below and every
                // fp-keyed menu (edit/forget/…) collapses all such hosts into one row.
                crate::trust::repair_pending_fps(known);
                if let Some(h) = known
                    .hosts
                    .iter_mut()
                    .find(|h| h.addr == addr && h.port == port)
                {
                    h.wg = Some(peer.clone());
                } else {
                    // A saved-before-connect host gets its row identity from
                    // `..Default::default()`'s minted `id`; the deterministic pending fp
                    // (same value in this closure's two runs) is for the trust path —
                    // `learn_fp_by_addr` swaps in the real fingerprint on first connect.
                    let pending =
                        mint_pending_fp(&format!("{addr}:{port}:{}", peer.client_priv));
                    known.hosts.push(KnownHost {
                        name: addr.clone(),
                        addr: addr.clone(),
                        port,
                        fp_hex: pending,
                        wg: Some(peer.clone()),
                        ..Default::default()
                    });
                }
                true
            });
            if let Err(e) = r {
                st.call(format!("无法保存主机记录：{e}"));
                return;
            }
            sa.call(false);
            initiate(
                &ctx2,
                Target {
                    name: addr.clone(),
                    addr,
                    port,
                    fp_hex: None,
                    pair_optional: false,
                    mac: Vec::new(),
                    mgmt_port: None,
                    profile: None,
                    launch: None,
                    wg: true,
                },
                &ss,
                &st,
            );
        }
    };
    // This machine's WG keypair, loaded (or minted once) when the modal opens: STABLE per
    // device, so the public half the user hands to a host admin never changes between
    // sessions, machines reboots, or dialog reopenings.
    if show_add && wg_keypair_live.borrow().is_none() {
        wg_keypair_live.set(wg_machine_keypair());
    }
    let wg_client_pub = wg_keypair_live
        .borrow()
        .as_ref()
        .map(|(_, p)| p.clone())
        .unwrap_or_default();
    let modal = dialog_surface(
        scroll_view(vstack((
            text_block("添加主机").font_size(20.0).bold(),
            text_block(
                "输入主机的公网地址或域名。仅在使用非默认端口时才附加 :port\
                 （默认端口为 9777）。WireGuard 是唯一连接方式：服务器公钥必填。",
            )
            .font_size(13.0)
            .wrap()
            .foreground(ThemeRef::SecondaryText),
            text_box(manual)
                .header("地址")
                .placeholder_text("203.0.113.10  or  host.example.com")
                .on_text_changed({
                    let live = manual_live.clone();
                    move |s: String| {
                        live.set(s.clone());
                        set_manual.call(s);
                    }
                })
                .margin(edges(0.0, 6.0, 0.0, 0.0)),
            text_box("")
                .header("服务器公钥（必填）")
                .placeholder_text("主机端 pf-wgtunnel genkey 生成的 .pub 内容")
                .on_text_changed({
                    let live = wg_pubkey_live.clone();
                    move |s: String| live.set(s)
                }),
            vstack((
                hstack((
                    text_block("本机公钥 —— 发给主机管理员，写入其 peers 列表（每行一个）")
                        .font_size(12.0)
                        .foreground(ThemeRef::SecondaryText)
                        .wrap()
                        .horizontal_alignment(HorizontalAlignment::Left),
                    button("复制")
                        .subtle()
                        .icon(Symbol::Copy)
                        .on_click({
                            let (pubkey, st) = (wg_client_pub.clone(), set_status.clone());
                            move || {
                                if pubkey.is_empty() {
                                    return;
                                }
                                pf_client_core::clipboard::set_text(&pubkey);
                                st.call("本机公钥已复制到剪贴板".to_string());
                            }
                        }),
                ))
                .spacing(8.0),
                text_block(if wg_client_pub.is_empty() {
                    "（打开此对话框时生成）"
                } else {
                    &wg_client_pub
                })
                .font_size(11.0)
                .font_family("Consolas")
                .selectable()
                .wrap()
                .horizontal_alignment(HorizontalAlignment::Left),
            ))
            .spacing(2.0),
            hstack((
                button("连接")
                    .accent()
                    .icon(Symbol::Forward)
                    .on_click(connect_manual),
                button("取消").on_click({
                    let sa = set_show_add.clone();
                    move || sa.call(false)
                }),
            ))
            .spacing(8.0)
            .horizontal_alignment(HorizontalAlignment::Right)
            .margin(edges(0.0, 6.0, 0.0, 0.0)),
        ))
        .spacing(12.0)),
    )
    .max_width(460.0)
    .horizontal_alignment(HorizontalAlignment::Center)
    .vertical_alignment(VerticalAlignment::Center)
    // Entrance: fade + slide up, driven by the root tween (`add_anim` 0 → 1). The card starts
    // a bit low and rises to centre — for a centred element, extra top margin shifts it down by
    // half the difference, so the offset is doubled.
    .opacity(props.add_anim)
    .margin(edges(
        24.0,
        24.0 + (1.0 - props.add_anim) * 56.0,
        24.0,
        24.0,
    ));

    // The scrim fades in with the same tween. Its layer slot is STABLE (a same-kind,
    // background-less Border when closed — invisible and not hit-testable) so the layer
    // list never changes shape around the always-mounted dialog after it. A tap on the
    // scrim, or Escape, cancels — with the same bubble-swallow flag the sheets use.
    let add_slot: Element = if show_add {
        let inside_tap = std::rc::Rc::new(std::cell::Cell::new(false));
        let cancel = {
            let sa = set_show_add.clone();
            move || sa.call(false)
        };
        let scrim_cancel = cancel.clone();
        Element::from(
            border(Element::from(modal).on_tapped({
                let inside_tap = inside_tap.clone();
                move || inside_tap.set(true)
            }))
            .background(Color {
                a: (140.0 * props.add_anim) as u8,
                r: 0,
                g: 0,
                b: 0,
            })
            .on_tapped(move || {
                if inside_tap.replace(false) {
                    return;
                }
                scrim_cancel();
            }),
        )
        .keyboard_accelerator(KeyboardAccelerator::new(
            VirtualKey::Escape,
            VirtualKeyModifiers::None,
            cancel,
        ))
    } else {
        border(vstack(Vec::<Element>::new())).into()
    };
    // The host editor sheet, in its own stable slot (see the add modal's note).
    let edit_slot: Element = if let Some((key, initial)) = &rename {
        edit_editor(
            key,
            initial,
            name_draft.clone(),
            addr_draft.clone(),
            port_draft.clone(),
            mac_draft.clone(),
            clip_draft.clone(),
            set_rename.clone(),
        )
    } else {
        border(vstack(Vec::<Element>::new())).into()
    };
    grid(vec![page, add_slot, edit_slot, forget_confirm]).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record with the given id / addr / fp — everything else default. `fp` defaults to
    /// shared/empty deliberately in the tests below: the whole point is that fp is not a key.
    fn host(id: Option<&str>, addr: &str, port: u16, fp_hex: &str) -> KnownHost {
        KnownHost {
            name: addr.to_string(),
            addr: addr.to_string(),
            port,
            fp_hex: fp_hex.to_string(),
            id: id.map(str::to_string),
            ..Default::default()
        }
    }

    /// The bug this page's keying fixed: two WireGuard clone-image hosts share ONE
    /// certificate fingerprint. An fp-keyed edit landed on whichever twin came first in the
    /// file; keying by the stable record id must address exactly the intended one.
    #[test]
    fn position_by_key_tells_clone_twins_apart_where_fp_could_not() {
        let shared_fp = "a".repeat(64);
        let hosts = vec![
            host(Some("id-a"), "10.0.0.1", 9777, &shared_fp),
            host(Some("id-b"), "10.0.0.2", 9777, &shared_fp),
        ];
        assert_eq!(position_by_key(&hosts, "id-a"), Some(0));
        assert_eq!(position_by_key(&hosts, "id-b"), Some(1));
        // …and an fp "key" is simply not a key: it is never consulted.
        assert_eq!(position_by_key(&hosts, &shared_fp), None);
        let mut hosts = hosts;
        find_host_by_key_mut(&mut hosts, "id-b").unwrap().addr = "10.0.0.22".into();
        assert_eq!(hosts[0].addr, "10.0.0.1", "the other twin is untouched");
        assert_eq!(hosts[1].addr, "10.0.0.22");
    }

    /// Never-connected hosts all carry an EMPTY fingerprint — same collision, same fix.
    #[test]
    fn position_by_key_tells_never_connected_hosts_apart() {
        let hosts = vec![
            host(Some("id-x"), "10.0.0.1", 9777, ""),
            host(Some("id-y"), "10.0.0.2", 9777, ""),
        ];
        assert_eq!(position_by_key(&hosts, "id-y"), Some(1));
        assert_eq!(position_by_key(&hosts, ""), None);
    }

    /// A record that predates ids has its `addr:port` as its key (`wall::host_key`'s
    /// fallback), captured when the menu opened — the open-time snapshot, so it still
    /// resolves the record the sheet was opened FOR. (`load()` mints ids for such records,
    /// so this path is belt-and-braces for a record written before ids existed.)
    #[test]
    fn position_by_key_falls_back_to_addr_port_for_records_without_id() {
        let hosts = vec![
            host(Some("id-a"), "10.0.0.1", 9777, &"a".repeat(64)),
            host(None, "192.168.1.50", 9777, &"b".repeat(64)),
        ];
        assert_eq!(position_by_key(&hosts, "192.168.1.50:9777"), Some(1));
        // An id-keyed record is found by id even when its addr:port string is someone
        // else's key.
        assert_eq!(find_host_by_key(&hosts, "id-a").unwrap().addr, "10.0.0.1");
        assert_eq!(position_by_key(&hosts, "no-such-key"), None);
    }
}
