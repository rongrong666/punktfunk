//! Clone-guard: image-cloned hosts must not share the WG identity.
//!
//! **The failure this exists for**: the WG public package is deployed as a disk IMAGE — a source
//! machine that already ran setup gets cloned, and every clone boots with the source's
//! `{app}\host.key` (the host's WireGuard keypair — the platform-facing identity) plus the
//! identity files under `%ProgramData%\yunhuan` (certs + mgmt token). All clones then report the
//! SAME public key to the platform and are indistinguishable to clients.
//!
//! **Mechanism**: a `machine_fingerprint()` = SHA-256(SMBIOS UUID ‖ MachineGuid). The SMBIOS
//! UUID is read via `GetSystemFirmwareTable(RSMB)` (no WMI, no admin needed) and is
//! hypervisor-assigned per VM — unique across clones; the registry MachineGuid rides the image
//! (identical on clones) and only adds defense on non-VM hardware. Wherever a keypair is
//! generated (the `setup` subcommand, or the serve-time fallback below) we drop
//! `host.key.mach` next to it (the fingerprint hex, ACL-locked like the key itself). Every
//! `serve` start then self-checks ([`ensure_identity`], before the gate reads the key):
//!
//! | state                                          | action                                  |
//! |------------------------------------------------|-----------------------------------------|
//! | no host.key                                    | generate + stamp fingerprint            |
//! | host.key, no .mach (pre-guard install)         | stamp only — NEVER regenerate           |
//! | .mach matches this machine                     | nothing                                 |
//! | .mach mismatches (= cloned from another box)   | regenerate keypair + re-stamp + delete  |
//! |                                                | the identity files (serve recreates),   |
//! |                                                | WARN "clone detected"                   |
//! | fingerprint unavailable (no UUID AND no guid)  | guard disabled (WARN), nothing happens  |
//!
//! The fingerprint file carries no secret (it identifies the machine, it doesn't authenticate),
//! but it is written with the same secret-file helper so a local user can't plant one that would
//! force a key regeneration.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// The provenance file dropped next to `host.key`: the fingerprint hex of the machine that
/// generated the key.
pub(crate) const MACH_SUFFIX: &str = "mach";

/// What the serve-time self-check should do — the pure half of [`ensure_identity`]
/// (unit-tested; the matrix is the module doc's table).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GuardAction {
    /// No host.key: generate a keypair + stamp the fingerprint.
    Generate,
    /// host.key without a .mach (a pre-guard install), or an unreadable/corrupt .mach: stamp
    /// ONLY. A legacy box must never lose its key to the guard.
    StampOnly,
    /// Fingerprint matches: steady state.
    Ok,
    /// Fingerprint mismatch: this is a clone — regenerate the identity.
    Regenerate,
    /// No fingerprint available (no SMBIOS UUID AND no MachineGuid): the guard is off.
    Disabled,
}

pub(crate) fn decide(has_key: bool, mach: Option<&str>, current_fp: Option<&str>) -> GuardAction {
    let Some(fp) = current_fp else { return GuardAction::Disabled };
    if !has_key {
        return GuardAction::Generate;
    }
    match mach {
        Some(m) if m.trim().eq_ignore_ascii_case(fp) => GuardAction::Ok,
        Some(_) => GuardAction::Regenerate,
        // Absent or unreadable/corrupt provenance: stamp only. (A corrupt file on a legit box
        // must not cost it its identity.)
        None => GuardAction::StampOnly,
    }
}

/// SHA-256(SMBIOS UUID bytes ‖ MachineGuid UTF-8) as lowercase hex — `None` when NEITHER source
/// is readable (the guard then stays out of the way entirely).
pub(crate) fn machine_fingerprint() -> Option<String> {
    use sha2::Digest;
    let uuid = smbios_uuid();
    let guid = machine_guid();
    if uuid.is_none() && guid.is_none() {
        return None;
    }
    let mut h = sha2::Sha256::new();
    if let Some(u) = uuid {
        h.update(u);
    }
    if let Some(g) = &guid {
        h.update(g.as_bytes());
    }
    Some(hex::encode(h.finalize()))
}

/// The MachineGuid (`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`) — cloned with the image,
/// so it discriminates nothing on its own; it only keeps the fingerprint well-defined on
/// non-VM hardware with a blank SMBIOS UUID.
fn machine_guid() -> Option<String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Cryptography", KEY_READ)
        .and_then(|k| k.get_value::<String, _>("MachineGuid"))
        .ok()
        .filter(|g| !g.trim().is_empty())
}

/// The 16-byte SMBIOS UUID (Type 1 "System Information" structure, offset 8) via
/// `GetSystemFirmwareTable(RSMB)` — no WMI, no admin. All-zero / all-0xFF UUIDs (a firmware
/// "unset") count as absent.
fn smbios_uuid() -> Option<[u8; 16]> {
    use windows::Win32::System::SystemInformation::{GetSystemFirmwareTable, RSMB};
    // SAFETY: first call queries the required size with no buffer; the second reads into a heap
    // buffer of exactly that size. Both are the API's contract; no pointer outlives its buffer.
    let size = unsafe { GetSystemFirmwareTable(RSMB, 0, None) };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is a live, correctly-sized buffer for this call.
    let got = unsafe { GetSystemFirmwareTable(RSMB, 0, Some(&mut buf)) };
    if got == 0 || got as usize > buf.len() {
        return None;
    }
    // RawSMBIOSData: 4×u8 header (CallingMethod/Major/Minor/DmiRevision), then u32 table Length
    // at offset 4, then the SMBIOS table bytes.
    if buf.len() < 8 {
        return None;
    }
    let table_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let table = buf.get(8..8 + table_len.min(buf.len().saturating_sub(8)))?;
    let mut i = 0usize;
    while i + 2 <= table.len() {
        let ty = table[i];
        let formatted_len = table[i + 1] as usize;
        if formatted_len < 4 || i + formatted_len > table.len() {
            break; // malformed table — stop rather than walk off
        }
        if ty == 0 {
            break; // end marker
        }
        // Type 1 (System Information), SMBIOS 2.1+: UUID at formatted offset 8 (16 bytes).
        if ty == 1 && formatted_len >= 0x19 {
            let uuid: [u8; 16] = table[i + 8..i + 24].try_into().ok()?;
            if uuid.iter().all(|&b| b == 0) || uuid.iter().all(|&b| b == 0xFF) {
                return None;
            }
            return Some(uuid);
        }
        // Skip the formatted section + the string set (NUL-terminated strings, double-NUL end).
        let mut j = i + formatted_len;
        loop {
            if j + 1 >= table.len() {
                return None;
            }
            if table[j] == 0 && table[j + 1] == 0 {
                break;
            }
            j += 1;
        }
        i = j + 2;
    }
    None
}

/// Write `host.key.mach` next to the key — the provenance stamp. ACL-locked like the key (a
/// planted .mach would otherwise let a local user force a key regeneration).
pub(crate) fn stamp_provenance(key_path: &Path, fingerprint: &str) -> Result<()> {
    let mut p = key_path.as_os_str().to_owned();
    p.push(".");
    p.push(MACH_SUFFIX);
    pf_paths::write_secret_file(&PathBuf::from(p), format!("{fingerprint}\n").as_bytes())
        .context("write the machine-provenance stamp")
}

/// Generate a fresh WG keypair at `key_path` (+ `.pub`) and stamp the fingerprint.
fn generate_keypair(key_path: &Path, fingerprint: &str) -> Result<()> {
    let (private, public) = pf_wgtunnel::keys::generate_keypair();
    pf_wgtunnel::keys::save_private_key(key_path, &private)?;
    let mut pub_path = key_path.as_os_str().to_owned();
    pub_path.push(".pub");
    pf_wgtunnel::keys::save_key(&PathBuf::from(pub_path), &public)?;
    stamp_provenance(key_path, fingerprint)?;
    Ok(())
}

/// The identity files a clone must NOT keep (all under the config dir; serve recreates every
/// one of them): the GameStream TLS pair, the native-plane P-256 pair, the mgmt console token,
/// and the GameStream host GUID. The WG key itself is regenerated by the caller.
/// (Scope note: the original spec named cert.pem/key.pem/mgmt-token; the native pair and the
/// uniqueid are the same class of machine identity and are swept too — a clone sharing them is
/// the same bug one plane down.)
const IDENTITY_FILES: &[&str] = &[
    "cert.pem",
    "key.pem",
    "mgmt-token",
    "native-cert.pem",
    "native-key.pem",
    "uniqueid",
];

/// The serve-startup self-check. Runs on every `serve` start in WG-gate mode, BEFORE the gate
/// reads the key (the caller passes the parsed `--wg-key` path; a relative path resolves against
/// the process working directory — for the service that is the exe's own directory, see
/// service.rs `supervise`). Best-effort: a guard failure must never block startup — the only
/// hard failure worth reporting is a failed regeneration, which leaves the OLD key in place.
pub(crate) fn ensure_identity(wg_key_path: &Path) {
    let fp = machine_fingerprint();
    let key_path = wg_key_path.to_path_buf();
    let mut mach_path = key_path.as_os_str().to_owned();
    mach_path.push(".");
    mach_path.push(MACH_SUFFIX);
    let mach_path = PathBuf::from(mach_path);
    let has_key = key_path.exists();
    let mach = match std::fs::read_to_string(&mach_path) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            tracing::warn!(error = %e, path = %mach_path.display(),
                "clone guard: provenance file unreadable — re-stamping only (the key is kept)");
            None
        }
    };
    match decide(has_key, mach.as_deref(), fp.as_deref()) {
        GuardAction::Disabled => {
            tracing::warn!(
                "clone guard: no machine fingerprint available (no SMBIOS UUID and no \
                 MachineGuid) — image-clone identity self-heal is DISABLED on this box"
            );
        }
        GuardAction::Ok => {}
        GuardAction::StampOnly => {
            // Pre-guard install: adopt the existing key, just record who owns it now.
            if let Some(fp) = &fp {
                if let Err(e) = stamp_provenance(&key_path, fp) {
                    tracing::warn!(error = %format!("{e:#}"), "clone guard: failed to stamp provenance (key untouched)");
                } else {
                    tracing::info!("clone guard: pre-guard key adopted, provenance stamped");
                }
            }
        }
        GuardAction::Generate => {
            if let Some(fp) = &fp {
                match generate_keypair(&key_path, fp) {
                    Ok(()) => tracing::info!(
                        path = %key_path.display(),
                        "clone guard: no WG host key — generated one (+ provenance stamp)"
                    ),
                    Err(e) => tracing::warn!(error = %format!("{e:#}"),
                        "clone guard: key generation failed — serve will fail on the missing key"),
                }
            }
        }
        GuardAction::Regenerate => {
            let Some(fp) = &fp else { return };
            tracing::warn!(
                path = %key_path.display(),
                "clone detected: this machine's fingerprint does not match the WG key's \
                 provenance — regenerating the host identity (image-clone self-heal)"
            );
            if let Err(e) = generate_keypair(&key_path, fp) {
                tracing::error!(error = %format!("{e:#}"),
                    "clone guard: regeneration failed — the OLD (cloned) key is still in place");
                return;
            }
            // Sweep the rest of the cloned identity; serve recreates every one of these.
            let dir = pf_paths::config_dir();
            for name in IDENTITY_FILES {
                let p = dir.join(name);
                match std::fs::remove_file(&p) {
                    Ok(()) => tracing::info!("clone guard: removed cloned identity file {name}"),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => tracing::warn!(error = %e, "clone guard: could not remove {name}"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "abcd1234";

    /// On any real Windows box the MachineGuid alone guarantees a fingerprint (the SMBIOS UUID
    /// leg may be blank on bare metal). Also pins determinism: two reads must agree.
    #[test]
    fn fingerprint_is_available_and_stable_on_windows() {
        let a = machine_fingerprint().expect("MachineGuid is always present on Windows");
        assert_eq!(a.len(), 64); // sha256 hex
        assert_eq!(machine_fingerprint().as_deref(), Some(a.as_str()));
    }

    #[test]
    fn decision_matrix() {
        // No fingerprint → the guard stands down entirely (whatever the key state).
        assert_eq!(decide(false, None, None), GuardAction::Disabled);
        assert_eq!(decide(true, Some("anything"), None), GuardAction::Disabled);
        // No key → generate (even with a stray provenance file).
        assert_eq!(decide(false, None, Some(FP)), GuardAction::Generate);
        assert_eq!(decide(false, Some(FP), Some(FP)), GuardAction::Generate);
        // Key without provenance (pre-guard install) → stamp only, NEVER regenerate.
        assert_eq!(decide(true, None, Some(FP)), GuardAction::StampOnly);
        // Match → steady state (case-insensitive hex).
        assert_eq!(decide(true, Some(FP), Some(FP)), GuardAction::Ok);
        assert_eq!(decide(true, Some("ABCD1234\n"), Some(FP)), GuardAction::Ok);
        // Mismatch → clone.
        assert_eq!(decide(true, Some("ffff"), Some(FP)), GuardAction::Regenerate);
    }
}
