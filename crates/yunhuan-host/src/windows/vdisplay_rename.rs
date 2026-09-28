//! Rebrand the pf-vdisplay adapter's DISPLAYED name: write `FriendlyName = "Yunhuan Virtual
//! Display"` onto every punktfunk virtual-display devnode's Enum key.
//!
//! Why: the adapter name in Device Manager comes from the signed driver package's INF
//! `DeviceDesc` ("Punktfunk Virtual Display"), and a catalog-signed package cannot be edited
//! without a WDK rebuild + re-sign. The devnode's `FriendlyName` registry value outranks the INF
//! description everywhere a name is shown, and Device Manager keeps no name cache (F5 refreshes)
//! — so this write is the whole rebrand.
//!
//! Where: `HKLM\SYSTEM\CurrentControlSet\Enum\ROOT\DISPLAY\<NNNN>` — the devnode's instance key.
//! The PnP instance id's second segment is the CLASS name (`DISPLAY`), not the hardware id, so
//! `Enum\ROOT\pf_vdisplay` — the path the install-time PowerShell enumerated before this module —
//! never exists and the rename silently no-op'd (an empty PowerShell pipe exits 0, which the
//! caller printed as success).
//!
//! When: every `serve` start. The service runs as LocalSystem, the ONLY principal with write
//! access to Enum keys (an elevated Administrator has read-only), so the install-time attempt in
//! `install.rs` is a best-effort head start and this run is the one that reliably lands —
//! including on machines installed before this fix. Idempotent; never fails startup: a box where
//! the write is refused still serves, it just keeps showing the old name (WARN logged).

use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
use winreg::RegKey;

/// The display-class branch of the Enum tree — every display adapter's instance key lives here.
const ENUM_ROOT_DISPLAY: &str = r"SYSTEM\CurrentControlSet\Enum\ROOT\DISPLAY";
/// The brand the INF DeviceDesc still says (signed package) and the brand we show.
const FRIENDLY_NAME: &str = "Yunhuan Virtual Display";

/// Per-run outcome, so the install-time caller (`install.rs`) can print an honest summary instead
/// of the old "empty pipe exits 0" fake success.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RenameReport {
    /// Instance keys that matched the virtual display.
    pub matched: usize,
    /// Keys whose FriendlyName we wrote this run.
    pub renamed: usize,
    /// Keys already carrying the right FriendlyName (the common idempotent case).
    pub already_branded: usize,
    /// Keys we tried and FAILED to write (ACL refusal, …) — warned per key.
    pub failed: usize,
}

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

/// Rebrand every punktfunk virtual-display devnode's FriendlyName. Idempotent, best-effort: each
/// failure warns and is counted, never propagated — a host that cannot touch the Enum keys still
/// starts.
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
                    "vdisplay rename: cannot read {ENUM_ROOT_DISPLAY} — adapter keeps its INF name"
                );
            }
            return report;
        }
    };
    for name in display_root.enum_keys().flatten() {
        let instance_id = format!(r"ROOT\DISPLAY\{name}");
        let Ok(node) = display_root.open_subkey_with_flags(&name, KEY_READ) else {
            continue;
        };
        let desc: Option<String> = node.get_value("DeviceDesc").ok();
        let hwids: Vec<String> = node.get_value("HardwareID").unwrap_or_default();
        if !is_punktfunk_vdisplay(desc.as_deref(), &hwids) {
            continue;
        }
        report.matched += 1;
        // Skip the write entirely when already branded — an Administrator-context run (the
        // install-time leg) would otherwise WARN on the ACL refusal every single time.
        let existing: Option<String> = node.get_value("FriendlyName").ok();
        if existing.as_deref() == Some(FRIENDLY_NAME) {
            report.already_branded += 1;
            continue;
        }
        let write = hklm
            .open_subkey_with_flags(format!(r"{ENUM_ROOT_DISPLAY}\{name}"), KEY_SET_VALUE)
            .and_then(|k| k.set_value("FriendlyName", &FRIENDLY_NAME));
        match write {
            Ok(()) => {
                report.renamed += 1;
                tracing::info!(
                    "vdisplay rename: {instance_id} FriendlyName set to '{FRIENDLY_NAME}' \
                     (Device Manager shows it on refresh)"
                );
            }
            Err(e) => {
                report.failed += 1;
                tracing::warn!(
                    error = %e,
                    "vdisplay rename: cannot write {instance_id} FriendlyName (Enum keys are \
                     writable by SYSTEM only — the serve-start run under LocalSystem is the one \
                     that lands this) — adapter keeps its INF name"
                );
            }
        }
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
        assert!(is_punktfunk_vdisplay(
            Some("Yunhuan Virtual Display"),
            &[]
        ));
    }

    #[test]
    fn matches_on_the_hardware_id_alone() {
        let hwids = vec!["root\\pf_vdisplay".to_string()];
        assert!(is_punktfunk_vdisplay(None, &hwids));
        assert!(is_punktfunk_vdisplay(Some("Generic PnP Monitor"), &hwids));
    }

    #[test]
    fn hardware_id_match_is_case_insensitive() {
        assert!(is_punktfunk_vdisplay(None, &["ROOT\\PF_VDISPLAY".to_string()]));
    }

    #[test]
    fn ignores_real_adapters() {
        assert!(!is_punktfunk_vdisplay(
            Some("NVIDIA GeForce RTX 4090"),
            &["PCI\\VEN_10DE&DEV_2684".to_string()],
        ));
        assert!(!is_punktfunk_vdisplay(None, &[]));
    }
}
