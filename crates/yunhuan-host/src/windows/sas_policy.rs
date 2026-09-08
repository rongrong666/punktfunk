//! Startup hygiene for the Ctrl+Alt+Del (SAS) forward: make sure the `SoftwareSASGeneration`
//! policy allows a service-raised software SAS.
//!
//! `sas.dll!SendSAS` (pf-inject's `sas.rs`) is gated by
//! `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SoftwareSASGeneration`:
//! 1 = services (session 0) may raise a software SAS, 2 = apps, 3 = both, 0 = disabled
//! outright, absent = disabled by default. Since 2026-09-01 the architecture is: the session-0
//! **supervisor** (`service run`) makes the call on the session-1 host child's behalf over a
//! shared event — 2026-09-01 field-verified: the apps leg (2) only honours MICROSOFT-SIGNED programs (an unsigned Rust test
//! exe's SendSAS is silently refused even at value 3, while signed PowerShell works on the same box; see
//! pf-inject sas.rs). The supervisor path works at either 1 or 3 (session 0 = the services leg), so **3 is kept
//! as the written value to cover BOTH legs — it costs nothing on the services path and lets a
//! signed caller work too. A pre-existing 1 still works for the new architecture, but is
//! upgraded (it predates the supervisor relay, and 2's obsolete "app in session 1" meaning is
//! why it was ever written).
//!
//! The matrix is deliberate: an ABSENT value is the unconfigured default and gets 3; an existing
//! 1 is our own obsolete default and is upgraded to 3; any OTHER existing value is an
//! administrator's explicit choice and is never rewritten — 0 included, which then earns a WARN
//! at startup (the forward will not work) rather than a silent override. Every failure path
//! warns and returns: a host that cannot touch the policy key still starts.
//!
//! The matrix is deliberate: an ABSENT value is the unconfigured default and gets 3; an existing
//! 1 is our own obsolete default and is upgraded to 3; any OTHER existing value is an
//! administrator's explicit choice and is never rewritten — 0 included, which then earns a WARN
//! at startup (the forward will not work) rather than a silent override. Every failure path
//! warns and returns: a host that cannot touch the policy key still starts.
//!
//! Runs at `serve` startup (next to the other startup recoveries in main.rs) and at
//! `service install`. Uses the crate's existing `winreg` dependency.

use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
use winreg::RegKey;

const SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const VALUE: &str = "SoftwareSASGeneration";

/// What an already-present (or absent) value asks us to do — the pure half of
/// [`ensure_software_sas`], split out so the matrix is testable without touching a real registry.
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    /// No value: write the working default (3 — both policy legs; the session-0 supervisor's
    /// SendSAS only needs the services leg, but 3 costs nothing and 1 is our own obsolete
    /// default from the pre-relay architecture, see the module doc).
    WriteDefault,
    /// Our own obsolete default (1 = services-only, from the pre-relay architecture): upgrade
    /// to 3 so both legs are covered.
    UpgradeToThree,
    /// A working value (2, 3, or anything else nonzero): leave it, note it at info.
    Leave(u32),
    /// Explicitly disabled by an administrator: leave it, but warn — the forward will not work.
    WarnDisabled,
}

fn decide(existing: Option<u32>) -> Decision {
    match existing {
        None => Decision::WriteDefault,
        Some(0) => Decision::WarnDisabled,
        Some(1) => Decision::UpgradeToThree,
        Some(v) => Decision::Leave(v),
    }
}

/// Ensure `SoftwareSASGeneration` permits a service-raised SAS. Idempotent; never fails the caller.
pub fn ensure_software_sas() {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    // Read with read-only rights first, so a host WITHOUT write access to the key (a dev-box
    // `serve` run as a plain user) still gets the accurate "already set" answer instead of a
    // misleading warning.
    let read_key = match hklm.open_subkey_with_flags(SUBKEY, KEY_READ) {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "SAS policy: cannot read {SUBKEY} — Ctrl+Alt+Del forwarding may be unavailable"
            );
            return;
        }
    };
    let existing_read: std::io::Result<u32> = read_key.get_value(VALUE);
    let existing = match existing_read {
        Ok(v) => Some(v),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        // Present but not readable as a DWORD (a stray REG_SZ, ...) — leave it and say so.
        Err(e) => {
            tracing::warn!(
                error = %e,
                "SAS policy: {VALUE} present but not a readable DWORD — leaving it unchanged"
            );
            return;
        }
    };
    match decide(existing) {
        Decision::Leave(v) => {
            // INFO (not debug): this line is the only startup proof that the NEW host binary is
            // the one running when the value already exists — the write path logs INFO, but a
            // pre-configured box would otherwise print nothing, leaving "old exe still deployed"
            // indistinguishable from "new exe, value already set".
            tracing::info!("SAS policy: {VALUE}={v} already set — leaving it")
        }
        Decision::WarnDisabled => tracing::warn!(
            "SAS policy: {VALUE}=0 (software SAS disabled by an administrator) — \
             Ctrl+Alt+Del forwarding will not work"
        ),
        Decision::WriteDefault => {
            let write = hklm
                .open_subkey_with_flags(SUBKEY, KEY_SET_VALUE)
                .and_then(|k| k.set_value(VALUE, &3u32));
            match write {
                Ok(()) => tracing::info!(
                    "SAS policy: wrote {VALUE}=3 (both policy legs covered; the session-0 supervisor raises the SAS) — \
                     Ctrl+Alt+Del forwarding enabled"
                ),
                Err(e) => tracing::warn!(
                    error = %e,
                    "SAS policy: failed to write {VALUE}=3 — Ctrl+Alt+Del forwarding may be \
                     unavailable"
                ),
            }
        }
        Decision::UpgradeToThree => {
            let write = hklm
                .open_subkey_with_flags(SUBKEY, KEY_SET_VALUE)
                .and_then(|k| k.set_value(VALUE, &3u32));
            match write {
                Ok(()) => tracing::info!(
                    "SAS policy: upgraded {VALUE} 1→3 (both policy legs covered; the session-0 \
                     supervisor raises the SAS) — Ctrl+Alt+Del forwarding enabled"
                ),
                Err(e) => tracing::warn!(
                    error = %e,
                    "SAS policy: {VALUE}=1 but failed to upgrade to 3 — Ctrl+Alt+Del forwarding \
                     may be unavailable"
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_value_gets_the_service_default() {
        assert_eq!(decide(None), Decision::WriteDefault);
    }

    #[test]
    fn an_explicit_disable_is_respected_but_flagged() {
        assert_eq!(decide(Some(0)), Decision::WarnDisabled);
    }

    #[test]
    fn our_obsolete_services_only_default_is_upgraded() {
        assert_eq!(decide(Some(1)), Decision::UpgradeToThree);
    }

    #[test]
    fn any_other_configured_value_is_left_alone() {
        for v in [2u32, 3, u32::MAX] {
            assert_eq!(decide(Some(v)), Decision::Leave(v));
        }
    }
}
