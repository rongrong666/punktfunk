//! Rebrand our virtual devices' DISPLAYED identity in Device Manager: FriendlyName (the list
//! name), Mfg (属性"常规"页的"制造商") and — for devices bound to OUR OWN driver packages —
//! the class key's ProviderName ("驱动程序"页的"提供商") + DriverDesc.
//!
//! Why: the names come from the signed driver packages' INFs ("Punktfunk Virtual Display" /
//! "Punktfunk Pad Audio" / Punktfunk Mfg+ProviderName), and the pf-vdisplay package cannot be
//! edited without a WDK rebuild + re-sign. The devnode's `FriendlyName` registry value outranks
//! the INF description everywhere a name is shown, Device Manager keeps no name cache (F5
//! refreshes), and Mfg/ProviderName are plain registry values the runtime may rewrite — so these
//! writes are the whole rebrand. The "数字签名者" field is the .cat signature itself: untouched
//! and untouchable.
//!
//! Where: `HKLM\SYSTEM\CurrentControlSet\Enum\<InstanceId>` — the devnode's instance key (the
//! PnP instance id's second segment is the CLASS name, so the display adapter lives under
//! `Enum\ROOT\DISPLAY\<NNNN>`, not the `Enum\ROOT\pf_vdisplay` path the install-time PowerShell
//! used to enumerate — which never exists, and silently no-op'd on an empty pipe). The
//! "提供商" lives one hop away: the instance key's `Driver` value (`"{class-guid}\NNNN"`)
//! points at `HKLM\SYSTEM\CurrentControlSet\Control\Class\<class-guid>\<NNNN>`.
//!
//! When: every `serve` start. The service runs as LocalSystem, the ONLY principal with write
//! access to the Enum/Class keys (an elevated Administrator has read-only), so the install-time
//! attempt in `install.rs` is a best-effort head start and this run is the one that reliably
//! lands — including on machines installed before this fix. Idempotent; never fails startup: a
//! box where a write is refused still serves, it just keeps showing the old strings (WARN
//! logged).
//!
//! Two device kinds are swept here: the pf-vdisplay DISPLAY adapter ([`ensure_vdisplay_brand`],
//! matched on description/hardware id) and our AUDIO devnodes under `Enum\ROOT\MEDIA\00NN`
//! ([`ensure_audio_devnode_brand`], matched on their durable `Device Parameters` markers: the
//! pad-audio `PunktfunkPadIndex`, and the minted endpoints' `PunktfunkAudioRole` = 1 speakers /
//! 2 mic — "Punktfunk Speakers/Microphone" → "Yunhuan Speakers/Microphone"). The minted audio
//! ENDPOINT names propagate through minted.rs's own stamp channel (re-stamped every host start);
//! this sweep covers the DEVNODE half (Device Manager + the fallback name in the endpoint's
//! parenthetical).
//!
//! The virtual MOUSE is NOT swept here: its `SWD\PUNKTFUNK\PF_MOUSE_0` devnode only exists while
//! the host process holds it (the keeper closes the handle on exit and PnP removes the node), so
//! a serve-startup sweep would race its creation — the mouse's Mfg/ProviderName stamping lives
//! in pf-inject's keeper path (`mouse_windows.rs::stamp_registry_brand` /
//! `stamp_driver_class_brand`).

use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
use winreg::RegKey;

/// The display-class branch of the Enum tree — every display adapter's instance key lives here.
const ENUM_ROOT_DISPLAY: &str = r"SYSTEM\CurrentControlSet\Enum\ROOT\DISPLAY";
/// The MEDIA-class branch of the Enum tree — our audio devnodes (`ROOT\MEDIA\00NN`): the
/// pad-audio ones that `audio::windows::pad_endpoint` mints and the "Yunhuan Speakers"/"Yunhuan
/// Microphone" ones that `audio::windows::minted` mints, all bound to Valve's Steam Streaming
/// drivers.
const ENUM_ROOT_MEDIA: &str = r"SYSTEM\CurrentControlSet\Enum\ROOT\MEDIA";
/// The brand stamped into the Mfg (制造商) and ProviderName (提供商) values.
const BRAND: &str = "Yunhuan";
/// Registry-path prefix every devnode instance key shares — stripped to render an instance id
/// for logging.
const ENUM_PREFIX: &str = r"SYSTEM\CurrentControlSet\Enum\";

/// Which identity fields [`stamp_devnode`] writes on a matched devnode.
struct BrandPolicy {
    /// FriendlyName override (the Device Manager list name).
    friendly_name: &'static str,
    /// Write Mfg=`BRAND` on the instance key (属性"常规"页的"制造商").
    mfg: bool,
    /// Follow the instance key's `Driver` value to its class key and write ProviderName=`BRAND`
    /// ("驱动程序"页的"提供商") + DriverDesc — ONLY for devnodes bound to OUR OWN driver
    /// packages. A devnode riding a third-party driver (pad-audio → Valve's Steam Streaming
    /// Speakers) keeps the real provider name.
    provider: bool,
    /// DriverDesc written on the class key alongside ProviderName (our own drivers only — some
    /// surfaces show the class-key DriverDesc rather than the devnode's name).
    driver_desc: &'static str,
}

/// pf-vdisplay: our own signed driver package — full rebrand.
const DISPLAY_POLICY: BrandPolicy = BrandPolicy {
    friendly_name: "Yunhuan Virtual Display",
    mfg: true,
    provider: true,
    driver_desc: "Yunhuan Virtual Display",
};
/// Audio devnodes (pad-audio AND the minted Speakers/Microphone): the devnode is ours, but the
/// bound DRIVER is Valve's — rebrand the devnode's own fields, never the class key's
/// provider/description. `friendly_name` is overridden per node at sweep time.
const AUDIO_DEVNODE_POLICY: BrandPolicy = BrandPolicy {
    friendly_name: "",
    mfg: true,
    provider: false,
    driver_desc: "",
};

/// The pad-audio devnode brand shown in Device Manager ("声音、视频和游戏控制器").
const PAD_AUDIO_NAME: &str = "Yunhuan Pad Audio";
/// The minted loopback sink / virtual mic devnode brands (the `PunktfunkAudioRole` marker values
/// are persisted identity — see `minted.rs::Role::value`).
const MINTED_SPEAKERS_NAME: &str = "Yunhuan Speakers";
const MINTED_MIC_NAME: &str = "Yunhuan Microphone";

/// Per-run outcome, so the install-time caller (`install.rs`) can print an honest summary instead
/// of the old "empty pipe exits 0" fake success.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RenameReport {
    /// Instance keys that matched one of our devices.
    pub matched: usize,
    /// Keys whose FriendlyName we wrote this run.
    pub renamed: usize,
    /// Keys already carrying the right FriendlyName (the common idempotent case).
    pub already_branded: usize,
    /// Mfg values written this run.
    pub mfg_written: usize,
    /// Class keys whose ProviderName/DriverDesc we wrote this run.
    pub provider_written: usize,
    /// Writes we attempted and FAILED (ACL refusal, …) — warned per key.
    pub failed: usize,
}

// ── pure decision/parse helpers (unit-tested below) ────────────────────────────────────────────

/// A devnode under `Enum\ROOT\DISPLAY` is ours if its stored description names the virtual
/// display (either brand) or any hardware id carries `pf_vdisplay`. The Enum key's `DeviceDesc`
/// value is the raw INF indirect string (`@oemNN.inf,%…%;Punktfunk Virtual Display`), so a plain
/// substring match sees the name either way.
fn is_punktfunk_vdisplay(device_desc: Option<&str>, hardware_ids: &[String]) -> bool {
    let desc_matches = device_desc.is_some_and(|d| {
        d.contains("Punktfunk Virtual Display") || d.contains("Yunhuan Virtual Display")
    });
    let hwid_matches = hardware_ids
        .iter()
        .any(|h| h.to_ascii_lowercase().contains("pf_vdisplay"));
    desc_matches || hwid_matches
}

/// Parse a devnode's `Driver` value (`"{4d36e968-…}\0007"`) into the class key's registry path
/// under `Control\Class`. Anything malformed yields None (the hop is simply skipped).
fn class_key_path(driver_value: &str) -> Option<String> {
    let (guid, index) = driver_value.split_once('\\')?;
    if !guid.starts_with('{') || !guid.ends_with('}') || index.is_empty() {
        return None;
    }
    Some(format!(
        r"SYSTEM\CurrentControlSet\Control\Class\{guid}\{index}"
    ))
}

/// The per-devnode write plan, given the policy and what the instance key currently holds — the
/// pure half of [`stamp_devnode`].
#[derive(Debug, PartialEq, Eq)]
struct StampPlan {
    /// FriendlyName to write, or None when already correct.
    friendly_name: Option<&'static str>,
    /// Mfg needs (re)writing.
    mfg: bool,
    /// Class-key path to stamp ProviderName/DriverDesc on, when the policy asks AND the devnode
    /// has a bound driver (no `Driver` value yet = not bound — skipped, retried next start).
    provider_path: Option<String>,
}

fn plan_stamp(
    policy: &BrandPolicy,
    existing_friendly: Option<&str>,
    existing_mfg: Option<&str>,
    driver_value: Option<&str>,
) -> StampPlan {
    StampPlan {
        friendly_name: (existing_friendly != Some(policy.friendly_name))
            .then_some(policy.friendly_name),
        mfg: policy.mfg && existing_mfg != Some(BRAND),
        provider_path: if policy.provider {
            driver_value.and_then(class_key_path)
        } else {
            None
        },
    }
}

// ── the shared stamping machinery ───────────────────────────────────────────────────────────────

/// Apply `policy` to one matched devnode's instance key (`{branch}\{name}`), following the
/// `Driver` hop to the class key when the policy asks. Every failure warns and is counted in
/// `report`, never propagated.
fn stamp_devnode(
    hklm: &RegKey,
    branch: &str,
    name: &str,
    policy: &BrandPolicy,
    report: &mut RenameReport,
) {
    let instance_id = format!(
        r"{}\{name}",
        branch.strip_prefix(ENUM_PREFIX).unwrap_or(branch)
    );
    let sub = format!(r"{branch}\{name}");
    let node = match hklm.open_subkey_with_flags(&sub, KEY_READ) {
        Ok(k) => k,
        Err(e) => {
            report.failed += 1;
            tracing::warn!(error = %e, "rebrand: cannot read {instance_id} — device keeps its old identity");
            return;
        }
    };
    let friendly: Option<String> = node.get_value("FriendlyName").ok();
    let mfg: Option<String> = node.get_value("Mfg").ok();
    let driver: Option<String> = node.get_value("Driver").ok();
    let plan = plan_stamp(
        policy,
        friendly.as_deref(),
        mfg.as_deref(),
        driver.as_deref(),
    );
    if plan.friendly_name.is_none() {
        report.already_branded += 1;
    }
    if plan.friendly_name.is_some() || plan.mfg {
        match hklm.open_subkey_with_flags(&sub, KEY_SET_VALUE) {
            Ok(w) => {
                if let Some(target) = plan.friendly_name {
                    match w.set_value("FriendlyName", &target) {
                        Ok(()) => {
                            report.renamed += 1;
                            tracing::info!(
                                "rebrand: {instance_id} FriendlyName set to '{target}' \
                                 (Device Manager shows it on refresh)"
                            );
                        }
                        Err(e) => {
                            report.failed += 1;
                            tracing::warn!(
                                error = %e,
                                "rebrand: cannot write {instance_id} FriendlyName (Enum keys are \
                                 writable by SYSTEM only — the serve-start run under LocalSystem \
                                 is the one that lands this)"
                            );
                        }
                    }
                }
                if plan.mfg {
                    match w.set_value("Mfg", &BRAND) {
                        Ok(()) => {
                            report.mfg_written += 1;
                            tracing::info!("rebrand: {instance_id} Mfg set to '{BRAND}'");
                        }
                        Err(e) => {
                            report.failed += 1;
                            tracing::warn!(error = %e, "rebrand: cannot write {instance_id} Mfg");
                        }
                    }
                }
            }
            Err(e) => {
                report.failed += 1;
                tracing::warn!(
                    error = %e,
                    "rebrand: cannot open {instance_id} for write (Enum keys are writable by \
                     SYSTEM only — the serve-start run under LocalSystem is the one that lands \
                     this)"
                );
            }
        }
    }
    if let Some(class_path) = plan.provider_path {
        stamp_class_key(hklm, &class_path, policy.driver_desc, report, &instance_id);
    }
}

/// Write ProviderName=`BRAND` (+ DriverDesc) on a bound driver's class key. Only ever called for
/// OUR OWN driver packages (see [`BrandPolicy::provider`]).
fn stamp_class_key(
    hklm: &RegKey,
    class_path: &str,
    driver_desc: &str,
    report: &mut RenameReport,
    instance_id: &str,
) {
    let k = match hklm.open_subkey_with_flags(class_path, KEY_READ) {
        Ok(k) => k,
        Err(e) => {
            report.failed += 1;
            tracing::warn!(error = %e, "rebrand: cannot read {class_path} (driver key for {instance_id})");
            return;
        }
    };
    let provider: Option<String> = k.get_value("ProviderName").ok();
    let desc: Option<String> = k.get_value("DriverDesc").ok();
    let want_provider = provider.as_deref() != Some(BRAND);
    let want_desc =
        (!driver_desc.is_empty() && desc.as_deref() != Some(driver_desc)).then_some(driver_desc);
    if !want_provider && want_desc.is_none() {
        return;
    }
    match hklm.open_subkey_with_flags(class_path, KEY_SET_VALUE) {
        Ok(w) => {
            let mut landed = false;
            if want_provider {
                match w.set_value("ProviderName", &BRAND) {
                    Ok(()) => landed = true,
                    Err(e) => {
                        report.failed += 1;
                        tracing::warn!(error = %e, "rebrand: cannot write {class_path} ProviderName");
                    }
                }
            }
            if let Some(target) = want_desc {
                match w.set_value("DriverDesc", &target) {
                    Ok(()) => landed = true,
                    Err(e) => {
                        report.failed += 1;
                        tracing::warn!(error = %e, "rebrand: cannot write {class_path} DriverDesc");
                    }
                }
            }
            if landed {
                report.provider_written += 1;
                tracing::info!(
                    "rebrand: {instance_id} driver provider set to '{BRAND}' ({class_path})"
                );
            }
        }
        Err(e) => {
            report.failed += 1;
            tracing::warn!(
                error = %e,
                "rebrand: cannot open {class_path} for write (Class keys are writable by SYSTEM \
                 only — the serve-start run under LocalSystem is the one that lands this)"
            );
        }
    }
}

// ── the sweeps ─────────────────────────────────────────────────────────────────────────────────

/// Rebrand every punktfunk virtual-display devnode (FriendlyName + Mfg + its own driver
/// package's ProviderName/DriverDesc). Idempotent, best-effort: each failure warns and is
/// counted, never propagated — a host that cannot touch the Enum/Class keys still starts.
pub fn ensure_vdisplay_brand() -> RenameReport {
    let mut report = RenameReport::default();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let display_root = match hklm.open_subkey_with_flags(ENUM_ROOT_DISPLAY, KEY_READ) {
        Ok(k) => k,
        Err(e) => {
            // NotFound means no display adapter at all (a VM with none) — not a warning.
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(
                    error = %e,
                    "vdisplay rename: cannot read {ENUM_ROOT_DISPLAY} — adapter keeps its INF identity"
                );
            }
            return report;
        }
    };
    for name in display_root.enum_keys().flatten() {
        let Ok(node) = display_root.open_subkey_with_flags(&name, KEY_READ) else {
            continue;
        };
        let desc: Option<String> = node.get_value("DeviceDesc").ok();
        let hwids: Vec<String> = node.get_value("HardwareID").unwrap_or_default();
        if !is_punktfunk_vdisplay(desc.as_deref(), &hwids) {
            continue;
        }
        report.matched += 1;
        stamp_devnode(
            &hklm,
            ENUM_ROOT_DISPLAY,
            &name,
            &DISPLAY_POLICY,
            &mut report,
        );
    }
    report
}

/// Which of our audio devnodes a `ROOT\MEDIA` instance key is, from its `Device Parameters`
/// markers — the pure half of [`ensure_audio_devnode_brand`]. `audio_role` is the minted
/// provider's `PunktfunkAudioRole` DWORD (1 = speakers, 2 = mic); `has_pad_index` is the
/// presence of the pad provisioner's `PunktfunkPadIndex`. The role marker wins if both exist
/// (they never coexist today — separate devnodes — but the minted roles have the more specific
/// name).
fn media_audio_brand_name(audio_role: Option<u32>, has_pad_index: bool) -> Option<&'static str> {
    match audio_role {
        Some(1) => Some(MINTED_SPEAKERS_NAME),
        Some(2) => Some(MINTED_MIC_NAME),
        Some(_) => None, // an unknown future role: no name to claim it with
        None if has_pad_index => Some(PAD_AUDIO_NAME),
        None => None,
    }
}

/// Rebrand every audio devnode we minted ("Punktfunk Pad Audio" → "Yunhuan Pad Audio",
/// "Punktfunk Speakers"/"Punktfunk Microphone" → "Yunhuan Speakers"/"Yunhuan Microphone"):
/// FriendlyName + Mfg — NEVER the class key's ProviderName/DriverDesc (the bound driver is
/// Valve's, a third-party package whose provider stays "Valve"). A devnode is OURS iff its
/// `Device Parameters` key carries one of the durable markers (see [`media_audio_brand_name`]) —
/// DeviceDesc is not durable (the bound driver INF can overwrite it), and foreign MEDIA nodes
/// (Steam's own Streaming Speakers devnode included) must never be touched. Idempotent; never
/// fails startup — same contract as [`ensure_vdisplay_brand`]. Only the DEVNODE's identity is
/// rebranded here; the endpoint name stamps ("DualSense Wireless Controller" for games, and the
/// minted endpoints' own stamps — re-stamped by minted.rs on every host start) are not this
/// sweep's job.
pub fn ensure_audio_devnode_brand() -> RenameReport {
    let mut report = RenameReport::default();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let media_root = match hklm.open_subkey_with_flags(ENUM_ROOT_MEDIA, KEY_READ) {
        Ok(k) => k,
        Err(e) => {
            // NotFound = no MEDIA-class root devnodes at all (nothing ever provisioned).
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(
                    error = %e,
                    "audio-devnode rename: cannot read {ENUM_ROOT_MEDIA} — devnodes keep their old identity"
                );
            }
            return report;
        }
    };
    for name in media_root.enum_keys().flatten() {
        // Ours iff a durable marker value exists under `Device Parameters` (see the fn doc).
        let params =
            media_root.open_subkey_with_flags(format!(r"{name}\Device Parameters"), KEY_READ);
        let (audio_role, has_pad) = match &params {
            Ok(k) => (
                k.get_value::<u32, _>(crate::audio::minted::ROLE_MARKER)
                    .ok(),
                k.get_raw_value(crate::audio::pad_endpoint::PAD_INDEX_VALUE)
                    .is_ok(),
            ),
            Err(_) => (None, false),
        };
        let Some(brand_name) = media_audio_brand_name(audio_role, has_pad) else {
            continue;
        };
        report.matched += 1;
        let policy = BrandPolicy {
            friendly_name: brand_name,
            ..AUDIO_DEVNODE_POLICY
        };
        stamp_devnode(&hklm, ENUM_ROOT_MEDIA, &name, &policy, &mut report);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_old_brand_description() {
        let desc = Some("@oem11.inf,%pf_vdisplay.DeviceDesc%;Punktfunk Virtual Display");
        assert!(is_punktfunk_vdisplay(desc, &[]));
    }

    #[test]
    fn matches_the_new_brand_description() {
        // After one successful run the FriendlyName shows the new brand, but DeviceDesc keeps the
        // INF string — a rebuilt/resigned future package could carry the new brand in DeviceDesc.
        assert!(is_punktfunk_vdisplay(Some("Yunhuan Virtual Display"), &[]));
    }

    #[test]
    fn matches_on_the_hardware_id_alone() {
        let hwids = vec!["root\\pf_vdisplay".to_string()];
        assert!(is_punktfunk_vdisplay(None, &hwids));
        assert!(is_punktfunk_vdisplay(Some("Generic PnP Monitor"), &hwids));
    }

    #[test]
    fn hardware_id_match_is_case_insensitive() {
        assert!(is_punktfunk_vdisplay(
            None,
            &["ROOT\\PF_VDISPLAY".to_string()]
        ));
    }

    #[test]
    fn ignores_real_adapters() {
        assert!(!is_punktfunk_vdisplay(
            Some("NVIDIA GeForce RTX 4090"),
            &["PCI\\VEN_10DE&DEV_2684".to_string()],
        ));
        assert!(!is_punktfunk_vdisplay(None, &[]));
    }

    #[test]
    fn class_key_path_parses_a_driver_value() {
        assert_eq!(
            class_key_path("{4d36e968-e325-11ce-bfc1-08002be10318}\\0007").as_deref(),
            Some(
                r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0007"
            )
        );
    }

    #[test]
    fn class_key_path_rejects_garbage() {
        for bad in [
            "",
            "no-brace-here\\0007",
            "{4d36e968}",     // no index half
            "{4d36e968}\\",   // empty index
            "{4d36e968}0007", // no separator
            "4d36e968\\0007", // missing braces
        ] {
            assert_eq!(class_key_path(bad), None, "should reject: {bad}");
        }
    }

    #[test]
    fn plan_writes_everything_on_a_fresh_old_brand_node() {
        let plan = plan_stamp(
            &DISPLAY_POLICY,
            Some("Punktfunk Virtual Display"),
            Some("Punktfunk"),
            Some("{4d36e968-e325-11ce-bfc1-08002be10318}\\0007"),
        );
        assert_eq!(plan.friendly_name, Some("Yunhuan Virtual Display"));
        assert!(plan.mfg);
        assert!(plan.provider_path.is_some());
    }

    #[test]
    fn plan_is_a_noop_once_fully_branded() {
        let plan = plan_stamp(
            &DISPLAY_POLICY,
            Some("Yunhuan Virtual Display"),
            Some("Yunhuan"),
            Some("{4d36e968-e325-11ce-bfc1-08002be10318}\\0007"),
        );
        assert_eq!(plan.friendly_name, None);
        assert!(!plan.mfg);
        // The class-key hop is still planned (its own values are checked at write time).
        assert!(plan.provider_path.is_some());
    }

    #[test]
    fn plan_without_a_bound_driver_skips_the_class_key() {
        let plan = plan_stamp(&DISPLAY_POLICY, None, None, None);
        assert_eq!(plan.friendly_name, Some("Yunhuan Virtual Display"));
        assert!(plan.mfg);
        assert_eq!(plan.provider_path, None);
    }

    #[test]
    fn pad_audio_never_plans_the_provider_hop() {
        // Even with a bound driver, the third-party (Valve) class key is off-limits.
        let policy = BrandPolicy {
            friendly_name: PAD_AUDIO_NAME,
            ..AUDIO_DEVNODE_POLICY
        };
        let plan = plan_stamp(
            &policy,
            Some("Punktfunk Pad Audio"),
            Some("Punktfunk"),
            Some("{4d36e96c-e325-11ce-bfc1-08002be10318}\\0012"),
        );
        assert_eq!(plan.friendly_name, Some("Yunhuan Pad Audio"));
        assert!(plan.mfg);
        assert_eq!(plan.provider_path, None);
    }

    #[test]
    fn pad_audio_branded_node_is_a_noop() {
        let policy = BrandPolicy {
            friendly_name: PAD_AUDIO_NAME,
            ..AUDIO_DEVNODE_POLICY
        };
        let plan = plan_stamp(&policy, Some("Yunhuan Pad Audio"), Some("Yunhuan"), None);
        assert_eq!(
            plan,
            StampPlan {
                friendly_name: None,
                mfg: false,
                provider_path: None,
            }
        );
    }

    #[test]
    fn media_markers_map_to_the_right_brand() {
        assert_eq!(
            media_audio_brand_name(Some(1), false),
            Some("Yunhuan Speakers")
        );
        assert_eq!(
            media_audio_brand_name(Some(2), false),
            Some("Yunhuan Microphone")
        );
        assert_eq!(
            media_audio_brand_name(None, true),
            Some("Yunhuan Pad Audio")
        );
    }

    #[test]
    fn media_foreign_or_unknown_nodes_claim_nothing() {
        // Steam's own Streaming devnodes carry no marker; an unknown future role value gets no
        // name rather than a wrong one.
        assert_eq!(media_audio_brand_name(None, false), None);
        assert_eq!(media_audio_brand_name(Some(99), false), None);
        // Both markers (never happens today): the minted role's more specific name wins.
        assert_eq!(
            media_audio_brand_name(Some(2), true),
            Some("Yunhuan Microphone")
        );
    }
}
