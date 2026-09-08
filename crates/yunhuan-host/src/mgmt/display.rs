//! Display-tagged management endpoints: virtual-display policy, state, layout, and custom
//! presets. Split out of the `mgmt` facade (plan §W5).

use super::shared::*;

/// One preset's human-facing description + the fields it expands to, so the console can render a
/// preset picker with an accurate "what this does" preview without hardcoding the expansion.
#[derive(Serialize, ToSchema)]
pub(crate) struct PresetInfo {
    /// The preset id (`default` | `gaming-rig` | `shared-desktop` | `hotdesk` | `workstation`).
    id: String,
    /// One-line story shown next to the option.
    summary: String,
    /// The effective policy this preset expands to (the same fields a `custom` policy carries).
    fields: crate::vdisplay::policy::EffectivePolicy,
}

/// Full display-management state for the console: the stored policy, every preset's expansion, the
/// resolved effective policy, and which options this build actually enforces yet (Stage 0 wires
/// keep-alive linger + topology; the rest are stored but not yet acted on).
#[derive(Serialize, ToSchema)]
pub(crate) struct DisplaySettingsState {
    /// The stored policy (preset + custom fields), or the built-in default when unconfigured.
    settings: crate::vdisplay::policy::DisplayPolicy,
    /// True once a `display-settings.json` exists (the console has configured this host).
    configured: bool,
    /// The effective (preset-expanded) policy currently in force.
    effective: crate::vdisplay::policy::EffectivePolicy,
    /// Every named preset and what it expands to (for the picker's preview).
    presets: Vec<PresetInfo>,
    /// The operator's saved custom presets (`display-presets.json`) — named field-bundles rendered
    /// alongside the built-ins. Managed via `POST/PUT/DELETE /display/presets`; applied by writing a
    /// `Custom` policy carrying the preset's fields.
    custom_presets: Vec<crate::vdisplay::policy::CustomPreset>,
    /// Option names this build enforces right now. All five axes are now acted on (keep_alive +
    /// topology since Stage 0-2, identity Stage 3, mode_conflict Stage 4, layout Stage 5) — the console
    /// reads this to know which controls are live vs. "coming soon" (per-backend nuance, e.g. layout
    /// position apply being KWin-only, is reported per display in `/display/state`).
    enforced: Vec<String>,
}

pub(crate) fn preset_summary(id: &str) -> &'static str {
    match id {
        "default" => "Good for most setups. Reconnects resume quickly, the stream is the whole desktop, and extra viewers each get their own screen.",
        "gaming-rig" => "For a machine with no monitor that you only stream from. The game keeps running when you disconnect, and whoever connects next takes it over.",
        "shared-desktop" => "For a PC you also use in person. Your real monitors are never blanked or left with a leftover display, and extra viewers each get their own screen.",
        "hotdesk" => "One person at a time — roam between your own devices with an instant reconnect. Anyone else is told the box is busy.",
        "workstation" => "Your multi-monitor daily driver. Displays come back exactly where you arranged them, each client keeps its own settings, and the desktop is yours alone.",
        _ => "",
    }
}

pub(crate) fn display_settings_state() -> DisplaySettingsState {
    use crate::vdisplay::policy::{self, Preset};
    let store = policy::prefs();
    let settings = store.get();
    let configured = store.configured().is_some();
    let presets = [
        ("default", Preset::Default),
        ("gaming-rig", Preset::GamingRig),
        ("shared-desktop", Preset::SharedDesktop),
        ("hotdesk", Preset::Hotdesk),
        ("workstation", Preset::Workstation),
    ]
    .into_iter()
    .filter_map(|(id, p)| {
        policy::preset_fields(p).map(|e| PresetInfo {
            id: id.to_string(),
            summary: preset_summary(id).to_string(),
            fields: e,
        })
    })
    .collect();
    let mut enforced: Vec<String> = vec![
        "keep_alive".into(),
        "topology".into(),
        "mode_conflict".into(),
        "identity".into(),
        "layout".into(),
        "game_session".into(),
        // EXPERIMENTAL, Windows-only in effect: acted on at the `exclusive` isolate
        // (`vdisplay/windows/manager.rs`); stored-but-inert elsewhere.
        "ddc_power_off".into(),
        "pnp_disable_monitors".into(),
        // EXPERIMENTAL, Windows + AMD-driver-only in effect (the ADL connector-emulation lever;
        // inert wherever `atiadlxx.dll` is absent). The console additionally gates the toggle's
        // VISIBILITY on an AMD GPU being present, so only the hosts it can act on ever see it.
        "edid_lock".into(),
    ];
    // `capture_monitor` routes every session to the MIRROR backend, and that backend exists only on
    // Linux — `vdisplay::open`'s mirror arm is `#[cfg(target_os = "linux")]`, because `pf-capture`
    // has no Windows entry point that can capture an arbitrary head. This list is precisely the
    // "which controls are live vs. coming soon" contract, so claiming it unconditionally is what let
    // the Windows console offer a picker that saved and then did nothing
    // (`design/per-monitor-portal-capture.md` §5.3).
    if cfg!(target_os = "linux") {
        enforced.push("capture_monitor".into());
    }
    DisplaySettingsState {
        effective: settings.effective(),
        settings,
        configured,
        presets,
        custom_presets: policy::load_custom_presets(),
        enforced,
    }
}

/// Display-management policy
///
/// The stored virtual-display policy (lifecycle, topology, conflict handling, identity, layout),
/// every preset's expansion, and which options this build enforces yet. See
/// `design/display-management.md`.
#[utoipa::path(
    get,
    path = "/display/settings",
    tag = "display",
    operation_id = "getDisplaySettings",
    responses(
        (status = OK, description = "Stored policy + preset expansions + enforced options", body = DisplaySettingsState),
        (status = UNAUTHORIZED, description = "Missing or invalid bearer token", body = ApiError),
    )
)]
pub(crate) async fn get_display_settings() -> Json<DisplaySettingsState> {
    Json(display_settings_state())
}

/// Set the display-management policy
///
/// Persists a new policy (validated + clamped) and applies it from the next connect/teardown — a
/// running session keeps the display it opened on. `keep_alive: forever` (the gaming-rig preset) is
/// honored (the display is Pinned; free it via `POST /display/release`).
#[utoipa::path(
    put,
    path = "/display/settings",
    tag = "display",
    operation_id = "setDisplaySettings",
    request_body = crate::vdisplay::policy::DisplayPolicy,
    responses(
        (status = OK, description = "Policy stored; the new state", body = DisplaySettingsState),
        (status = BAD_REQUEST, description = "Malformed policy body", body = ApiError),
        (status = INTERNAL_SERVER_ERROR, description = "Policy could not be persisted", body = ApiError),
        (status = UNAUTHORIZED, description = "Missing or invalid bearer token", body = ApiError),
    )
)]
pub(crate) async fn set_display_settings(
    ApiJson(policy): ApiJson<crate::vdisplay::policy::DisplayPolicy>,
) -> Response {
    #[cfg_attr(target_os = "linux", allow(unused_mut))]
    let mut policy = policy;
    // A pin nothing can honor must not be STORED as though it were. Off Linux there is no mirror
    // backend (`MonitorsResponse::pin_supported`), so drop the field rather than persisting a
    // setting whose only effect would be to mislead: the console re-reads this state after the PUT
    // and would otherwise render a screen as "streamed" while every session kept creating a virtual
    // display. Coerced rather than rejected with a 400 on purpose — this PUT is WHOLE-OBJECT, so a
    // host that already stored a pin (before this build) would have every later settings save
    // rejected over a field the operator cannot even see, taking the other axes down with it. This
    // way such a policy self-heals on the next write, and the response body shows the truth
    // immediately.
    #[cfg(not(target_os = "linux"))]
    if let Some(dropped) = policy.capture_monitor.take() {
        tracing::warn!(
            "management API: ignoring capture_monitor={dropped:?} — streaming a chosen physical \
             monitor is Linux-only (no Windows mirror backend); the pin was NOT stored"
        );
    }
    // `keep_alive: forever` (the gaming-rig preset) is now honored: the display is Pinned (Linux
    // registry + Windows `MgrState::Pinned`) and freed via `POST /display/release` (the escape hatch).
    if let Err(e) = crate::vdisplay::policy::prefs().set(policy) {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("persist display policy: {e:#}"),
        );
    }
    tracing::info!("management API: display policy updated");
    // The policy carries the capture-monitor pin, so a picker change must re-aim absolute input now
    // rather than at the next host restart — and must clear the anchor when the pin is cleared.
    #[cfg(target_os = "linux")]
    crate::refresh_capture_monitor_anchor("display policy updated");
    Json(display_settings_state()).into_response()
}

/// One live or kept virtual display.
#[derive(Serialize, ToSchema)]
pub(crate) struct ApiDisplayInfo {
    /// Stable-enough id for the `/display/release` `slot` argument.
    slot: u64,
    /// Backend name (`pf-vdisplay`, `kwin`, …).
    backend: String,
    /// `WIDTHxHEIGHT@HZ`.
    mode: String,
    /// `active` | `lingering` | `pinned`.
    state: String,
    /// Milliseconds until a lingering display is torn down (absent when active/pinned).
    expires_in_ms: Option<u64>,
    /// Live sessions holding the display.
    sessions: u32,
    /// Short client label, when the owner tracks it.
    client: Option<String>,
    /// Display group (shared desktop) id — several displays with the same group form one desktop (§6A).
    group: u32,
    /// This display's ordinal within its group, in acquire order (0-based).
    display_index: u32,
    /// Desktop-space top-left `x` (auto-row or the console's manual arrangement, §6.2).
    x: i32,
    /// Desktop-space top-left `y`.
    y: i32,
    /// Stable per-client identity slot keying persistent config + manual layout (absent = shared/anonymous).
    identity_slot: Option<u32>,
    /// Effective topology for this display's group (`extend` | `primary` | `exclusive`).
    topology: String,
}

/// The host's managed virtual displays right now.
#[derive(Serialize, ToSchema)]
pub(crate) struct DisplayStateResponse {
    displays: Vec<ApiDisplayInfo>,
}

/// One physical monitor this host has, as the compositor reports it.
#[derive(Serialize, ToSchema)]
pub(crate) struct ApiMonitorInfo {
    /// Connector name (`DP-1`, `HDMI-A-2`) — the value `YUNHUAN_CAPTURE_MONITOR` takes.
    connector: String,
    /// Human label for a picker (`make model`, else the connector).
    description: String,
    /// `WIDTHxHEIGHT@HZ` of the current mode (size only when the refresh is unknown).
    mode: String,
    /// Desktop-space top-left — what makes a head identifiable when two share a size.
    x: i32,
    y: i32,
    /// Logical scale factor.
    scale: f64,
    /// The compositor's primary/focused head.
    primary: bool,
    /// Driven right now. A disabled head is still listed, so it can be explained rather than missing.
    enabled: bool,
    /// Best-effort: this is one of OUR virtual displays, not a real head (reliable on KWin only).
    managed: bool,
    /// True when `YUNHUAN_CAPTURE_MONITOR` currently names this monitor.
    selected: bool,
}

/// The host's physical monitors + which one capture is pinned to.
#[derive(Serialize, ToSchema)]
pub(crate) struct MonitorsResponse {
    /// Compositor backend the enumeration came from (`kwin`, `mutter`, …), when one was resolved.
    compositor: Option<String>,
    /// The heads, ordered left-to-right by desktop position.
    monitors: Vec<ApiMonitorInfo>,
    /// The configured `YUNHUAN_CAPTURE_MONITOR`, if any — reported even when it matches nothing,
    /// so the console can show "pinned to DP-2, which this host doesn't have".
    pinned: Option<String>,
    /// Whether this build can actually STREAM one of these monitors.
    ///
    /// Enumeration and capture are separate capabilities, and on Windows only the first exists: the
    /// heads below are real and worth showing (they explain the topology, and `/display/state`
    /// cross-references them), but `pf-capture`'s sole Windows entry point is `open_idd_push` — a
    /// frame channel pushed by our OWN IddCx virtual display. There is no desktop-duplication
    /// capturer to point at a chosen head (DXGI Desktop Duplication was deliberately removed), so
    /// `vdisplay::open` has no mirror arm outside Linux and a pin could not be honored.
    ///
    /// The console renders the picker read-only on `false`. Reported as a capability rather than
    /// sniffed client-side from the OS so the answer comes from the build that would have to honor
    /// it — when a Windows mirror backend lands, this flips and the UI needs no change.
    pin_supported: bool,
    /// Why the list is empty, when enumeration failed (compositor unreachable, unsupported
    /// platform). `None` with an empty list means "asked, and there are none".
    error: Option<String>,
}

/// Physical monitors
///
/// The heads this host actually has — for pinning capture at one (`YUNHUAN_CAPTURE_MONITOR`) and
/// for rendering a picker. Read-only: this never creates, moves or disables anything. Note these
/// are *not* the managed virtual displays — those are `/display/state`. See
/// `design/per-monitor-portal-capture.md` §5.1.
#[utoipa::path(
    get,
    path = "/display/monitors",
    tag = "display",
    operation_id = "getDisplayMonitors",
    responses(
        (status = OK, description = "The host's physical monitors", body = MonitorsResponse),
        (status = UNAUTHORIZED, description = "Missing or invalid bearer token", body = ApiError),
    )
)]
pub(crate) async fn get_display_monitors() -> Json<MonitorsResponse> {
    // The EFFECTIVE pin (env override, else the stored policy) — so the picker highlights what
    // sessions will actually mirror, not just what the console last wrote.
    #[cfg(target_os = "linux")]
    let pinned = crate::vdisplay::capture_monitor();
    // Off Linux there is no mirror backend, so there is nothing a pin could aim (see
    // `MonitorsResponse::pin_supported`). Kept `None` DELIBERATELY rather than reporting the stored
    // value: `pinned` is what the console highlights as "this is the screen sessions stream", and a
    // highlight on a head nothing will ever capture is precisely the lie this endpoint is here to
    // stop telling. `pin_supported: false` is how the unsupportedness is reported instead.
    #[cfg(not(target_os = "linux"))]
    let pinned: Option<String> = None;
    // Enumeration works on Windows; capture of an enumerated head does not.
    let pin_supported = cfg!(target_os = "linux");
    // Enumeration shells out / round-trips D-Bus + Wayland (and on Windows walks the CCD
    // database, which can serialize on the display-config lock), so keep it off the async worker.
    let (compositor, listed) = tokio::task::spawn_blocking(|| {
        // Windows has no compositor to detect — asking used to fail with Linux advice about
        // XDG_CURRENT_DESKTOP, which landed verbatim in `error` below and was the console's only
        // explanation for an empty picker. Report the display API we actually used instead.
        #[cfg(windows)]
        {
            (
                Some("windows".to_string()),
                crate::vdisplay::monitors::list_windows(),
            )
        }
        #[cfg(not(windows))]
        match crate::vdisplay::detect() {
            Ok(c) => (Some(c.id().to_string()), crate::vdisplay::monitors::list(c)),
            Err(e) => (None, Err(e)),
        }
    })
    .await
    .unwrap_or_else(|e| (None, Err(anyhow::anyhow!("enumeration task failed: {e}"))));
    let (monitors, error) = match listed {
        Ok(ms) => (
            ms.into_iter()
                .map(|m| ApiMonitorInfo {
                    mode: m.mode_label(),
                    selected: pinned
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(&m.connector)),
                    connector: m.connector,
                    description: m.description,
                    x: m.x,
                    y: m.y,
                    scale: m.scale,
                    primary: m.primary,
                    enabled: m.enabled,
                    managed: m.managed,
                })
                .collect(),
            None,
        ),
        Err(e) => (Vec::new(), Some(format!("{e:#}"))),
    };
    Json(MonitorsResponse {
        compositor,
        monitors,
        pinned,
        pin_supported,
        error,
    })
}

/// Request body for `releaseDisplay`.
#[derive(Deserialize, ToSchema)]
pub(crate) struct ReleaseDisplayRequest {
    /// Slot to release (see `state`); omit to release **all** kept displays.
    #[serde(default)]
    slot: Option<u64>,
}

/// Result of a `/display/release`.
#[derive(Serialize, ToSchema)]
pub(crate) struct ReleaseDisplayResult {
    /// Number of kept displays torn down.
    released: usize,
}

/// Live virtual displays
///
/// The host's managed virtual displays right now — active (streaming), lingering (kept after
/// disconnect, counting down to teardown), or pinned (kept indefinitely). See
/// `design/display-management.md`.
#[utoipa::path(
    get,
    path = "/display/state",
    tag = "display",
    operation_id = "getDisplayState",
    responses(
        (status = OK, description = "The live/kept virtual displays", body = DisplayStateResponse),
        (status = UNAUTHORIZED, description = "Missing or invalid bearer token", body = ApiError),
    )
)]
pub(crate) async fn get_display_state() -> Json<DisplayStateResponse> {
    let snap = crate::vdisplay::registry::snapshot();
    Json(DisplayStateResponse {
        displays: snap
            .displays
            .into_iter()
            .map(|d| ApiDisplayInfo {
                slot: d.slot,
                backend: d.backend,
                mode: format!("{}x{}@{}", d.mode.0, d.mode.1, d.mode.2),
                state: d.state,
                expires_in_ms: d.expires_in_ms,
                sessions: d.sessions,
                client: d.client,
                group: d.group,
                display_index: d.display_index,
                x: d.position.0,
                y: d.position.1,
                identity_slot: d.identity_slot,
                topology: d.topology,
            })
            .collect(),
    })
}

/// Release kept virtual displays
///
/// Tear down lingering/pinned displays now — so a physical-screen user gets their screen back
/// without waiting out the linger. `slot` releases one; omit it to release all kept displays.
/// Active (streaming) displays are never torn down here (that is session control).
#[utoipa::path(
    post,
    path = "/display/release",
    tag = "display",
    operation_id = "releaseDisplay",
    request_body = ReleaseDisplayRequest,
    responses(
        (status = OK, description = "The number of kept displays released", body = ReleaseDisplayResult),
        (status = UNAUTHORIZED, description = "Missing or invalid bearer token", body = ApiError),
    )
)]
pub(crate) async fn release_display(
    ApiJson(req): ApiJson<ReleaseDisplayRequest>,
) -> Json<ReleaseDisplayResult> {
    let released = crate::vdisplay::registry::release(req.slot);
    tracing::info!(slot = ?req.slot, released, "management API: display release");
    Json(ReleaseDisplayResult { released })
}

/// Request body for `setDisplayLayout`: per-identity-slot desktop offsets, keyed by the identity-slot
/// id as a string (the same id `/display/state` reports as `identity_slot`).
#[derive(Deserialize, ToSchema)]
pub(crate) struct DisplayLayoutRequest {
    /// `{"<identity_slot>": {"x": …, "y": …}}` — where each arranged display's top-left sits.
    #[serde(default)]
    positions: std::collections::BTreeMap<String, crate::vdisplay::policy::Position>,
}

/// Arrange virtual displays
///
/// Set the **manual** desktop arrangement — per-identity-slot `(x, y)` offsets so a multi-monitor
/// group (§6A/§6B) comes back where the operator placed it. Persisted into the policy's layout block
/// and switched to manual mode; applied from the next connect (a live group re-applies on its next
/// acquire). Locks in the current effective behavior as explicit fields, so arranging displays never
/// silently changes keep-alive/topology/conflict/identity. See `design/display-management.md` §6.2.
#[utoipa::path(
    put,
    path = "/display/layout",
    tag = "display",
    operation_id = "setDisplayLayout",
    request_body = DisplayLayoutRequest,
    responses(
        (status = OK, description = "Layout stored; the new settings state", body = DisplaySettingsState),
        (status = INTERNAL_SERVER_ERROR, description = "Layout could not be persisted", body = ApiError),
        (status = UNAUTHORIZED, description = "Missing or invalid bearer token", body = ApiError),
    )
)]
pub(crate) async fn set_display_layout(ApiJson(req): ApiJson<DisplayLayoutRequest>) -> Response {
    let store = crate::vdisplay::policy::prefs();
    // Lock the current effective behavior into explicit fields + set the manual arrangement (pure
    // transform, unit-tested in `policy.rs`) — so arranging displays is orthogonal to the other policy
    // axes. (`effective` keep_alive is never `Forever` via the API — the settings PUT rejects it.)
    let policy = store.get().effective().with_manual_layout(
        req.positions,
        store.game_session(),
        store.ddc_power_off(),
        store.pnp_disable_monitors(),
        store.edid_lock(),
        store.get().capture_monitor,
    );
    if let Err(e) = store.set(policy) {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("persist display layout: {e:#}"),
        );
    }
    tracing::info!(
        positions = display_settings_state().settings.layout.positions.len(),
        "management API: display layout updated"
    );
    Json(display_settings_state()).into_response()
}

/// List the saved custom presets
///
/// The operator's named field-bundles (`display-presets.json`). These also ride the
/// `GET /display/settings` response (`custom_presets`), so the console rarely needs this directly.
#[utoipa::path(
    get,
    path = "/display/presets",
    tag = "display",
    operation_id = "listCustomPresets",
    responses(
        (status = OK, description = "The saved custom presets", body = Vec<crate::vdisplay::policy::CustomPreset>),
        (status = UNAUTHORIZED, description = "Missing or invalid bearer token", body = ApiError),
    )
)]
pub(crate) async fn list_custom_presets() -> Json<Vec<crate::vdisplay::policy::CustomPreset>> {
    Json(crate::vdisplay::policy::load_custom_presets())
}

/// Save a custom preset
///
/// Stores a named bundle of the display-behavior axes (+ the game-session axis) the operator can
/// apply later. The host assigns a stable id, returned in the body. Applying a preset is a
/// `PUT /display/settings` with a `Custom` policy carrying its `fields` — no separate apply route.
#[utoipa::path(
    post,
    path = "/display/presets",
    tag = "display",
    operation_id = "createCustomPreset",
    request_body = crate::vdisplay::policy::CustomPresetInput,
    responses(
        (status = CREATED, description = "Preset created", body = crate::vdisplay::policy::CustomPreset),
        (status = BAD_REQUEST, description = "Empty name", body = ApiError),
        (status = UNAUTHORIZED, description = "Missing or invalid bearer token", body = ApiError),
        (status = INTERNAL_SERVER_ERROR, description = "Could not persist the catalog", body = ApiError),
    )
)]
pub(crate) async fn create_custom_preset(
    ApiJson(input): ApiJson<crate::vdisplay::policy::CustomPresetInput>,
) -> Response {
    if input.name.trim().is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "preset name must not be empty");
    }
    match crate::vdisplay::policy::add_custom_preset(input) {
        Ok(preset) => (StatusCode::CREATED, Json(preset)).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// Update a custom preset
#[utoipa::path(
    put,
    path = "/display/presets/{id}",
    tag = "display",
    operation_id = "updateCustomPreset",
    params(("id" = String, Path, description = "The custom preset id")),
    request_body = crate::vdisplay::policy::CustomPresetInput,
    responses(
        (status = OK, description = "Preset updated", body = crate::vdisplay::policy::CustomPreset),
        (status = BAD_REQUEST, description = "Empty name", body = ApiError),
        (status = UNAUTHORIZED, description = "Missing or invalid bearer token", body = ApiError),
        (status = NOT_FOUND, description = "No custom preset with that id", body = ApiError),
        (status = INTERNAL_SERVER_ERROR, description = "Could not persist the catalog", body = ApiError),
    )
)]
pub(crate) async fn update_custom_preset(
    Path(id): Path<String>,
    ApiJson(input): ApiJson<crate::vdisplay::policy::CustomPresetInput>,
) -> Response {
    if input.name.trim().is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "preset name must not be empty");
    }
    match crate::vdisplay::policy::update_custom_preset(&id, input) {
        Ok(Some(preset)) => Json(preset).into_response(),
        Ok(None) => api_error(StatusCode::NOT_FOUND, "no custom preset with that id"),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// Delete a custom preset
///
/// Removes it from the catalog. The active policy is untouched — if this preset was the one applied,
/// the running behavior stays exactly as it was (the catalog and `display-settings.json` are decoupled).
#[utoipa::path(
    delete,
    path = "/display/presets/{id}",
    tag = "display",
    operation_id = "deleteCustomPreset",
    params(("id" = String, Path, description = "The custom preset id")),
    responses(
        (status = NO_CONTENT, description = "Preset deleted"),
        (status = UNAUTHORIZED, description = "Missing or invalid bearer token", body = ApiError),
        (status = NOT_FOUND, description = "No custom preset with that id", body = ApiError),
        (status = INTERNAL_SERVER_ERROR, description = "Could not persist the catalog", body = ApiError),
    )
)]
pub(crate) async fn delete_custom_preset(Path(id): Path<String>) -> Response {
    match crate::vdisplay::policy::delete_custom_preset(&id) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => api_error(StatusCode::NOT_FOUND, "no custom preset with that id"),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}
