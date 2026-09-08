//! Raising the host's Secure Attention Sequence (Ctrl+Alt+Del) on request.
//!
//! The SAS is uncapturable on the CLIENT by design (Winlogon takes Ctrl+Alt+Del below every
//! user-mode hook), so the native plane carries a dedicated event
//! ([`yunhuan_core::input::InputKind::SecureAttention`]) and the host answers it with
//! `sas.dll!SendSAS` — the documented-ish escape hatch every remote-desktop stack uses.
//!
//! **Who may call SendSAS is the whole game.** `SoftwareSASGeneration` (the host's
//! `sas_policy` keeps it at 3) has two legs: "services" (1, included in 3) means a session-0
//! service process, and "apps" (2, included in 3) sounds like any app — but 2026-09-01
//! field-verified on the deployment box: the apps leg only honours MICROSOFT-SIGNED programs.
//! An unsigned session-1 `serve` process (even LocalSystem) calling SendSAS is silently
//! refused — PowerShell (signed) on the same box pops the security screen instantly, an
//! unsigned Rust test exe never moves `OpenInputDesktop` off Default. So the architecture is:
//!
//! - the `serve` child (session 1, unsigned) NEVER calls SendSAS itself. On a SecureAttention
//!   event it [`request_sas`]s: `SetEvent` on the shared auto-reset event
//!   `Global\PunktfunkSAS`.
//! - the supervisor (`punktfunk-host service run`, session 0, LocalSystem — the services leg
//!   the policy DOES cover) runs [`sas_listener_loop`], which owns that event and calls
//!   [`send_sas`] on every signal.
//! - a bare `serve` on a dev box (no supervisor, no listener) gets `Ok(false)` from
//!   [`request_sas`] and falls back to a direct [`send_sas`] — best-effort, same as before.
//!
//! sas.dll is loaded lazily and cached: it ships with Windows (System32) but is not importable
//! at link time (no import library in the SDK), and a host without it just can't SAS.

use anyhow::Result;

/// `SendSAS(AsUser: BOOL)` — void return; the call either posts the SAS or fails silently at
/// the Winlogon level, so the result here is "we reached the DLL", and the caller's session /
/// signature is what actually decides whether the security screen appears (see the module doc).
/// (`BOOL` spelled as its definition — `i32` — because the crate's windows feature set doesn't
/// surface the alias.)
type SendSasFn = unsafe extern "system" fn(i32);

/// Fire one SAS. `Ok(())` means the call was made; the error string names the failing stage so
/// the one-shot warning in the caller carries the remediation.
pub fn send_sas() -> Result<()> {
    use windows::Win32::Foundation::{GetLastError, HMODULE};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    static SEND_SAS: std::sync::OnceLock<Result<SendSasFn, u32>> = std::sync::OnceLock::new();
    let f = *SEND_SAS.get_or_init(|| {
        // SAFETY: "sas.dll" is a NUL-terminated literal; LoadLibraryW either returns a valid
        // module handle or null (checked). The library is never unloaded, so the function
        // pointer stays valid for the process lifetime.
        let module: HMODULE = unsafe { LoadLibraryW(windows::core::w!("sas.dll")) }
            .map_err(|e| e.code().0 as u32)?;
        let addr = unsafe { GetProcAddress(module, windows::core::s!("SendSAS")) }
            .ok_or_else(|| unsafe { GetLastError().0 })?;
        Ok(unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, SendSasFn>(addr) })
    });
    let f = match f {
        Ok(f) => f,
        Err(code) => {
            anyhow::bail!(
                "sas.dll/SendSAS unavailable (win32 error {code}) — a software SAS needs \
                 SoftwareSASGeneration=3 under \
                 HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System (the host \
                 writes/upgrades 3 at startup; an explicit 0 disables software SAS and is \
                 respected) AND a caller the policy honours — the session-0 service, not an \
                 unsigned session-1 process"
            )
        }
    };
    // SAFETY: `f` is the resolved SendSAS export (above); 0 = FALSE = AsUser, i.e. raise the SAS
    // as the service, which is the form the SoftwareSASGeneration "services" policy gates.
    unsafe { f(0) }
    Ok(())
}

// ---- the supervisor hand-off (see the module doc) ---------------------------------------------

/// Access mask for [`request_sas`]'s `OpenEventW`: SYNCHRONIZE (0x0010_0000) | EVENT_MODIFY_STATE
/// (0x0002). The windows crate 0.62 surfaces EVENT_MODIFY_STATE but no SYNCHRONIZE constant, so
/// both are spelled here — they are fixed Win32 ABI values.
const SAS_OPEN_ACCESS: windows::Win32::System::Threading::SYNCHRONIZATION_ACCESS_RIGHTS =
    windows::Win32::System::Threading::SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0002);

/// Ask the session-0 supervisor to raise the SAS on our behalf: `SetEvent` on the shared
/// `Global\PunktfunkSAS` event its [`sas_listener_loop`] waits on.
///
/// `Ok(true)` = the signal was delivered (a listener exists — the service supervisor).
/// `Ok(false)` = the event does not exist, i.e. nobody is listening (a bare `serve` on a dev
/// box) — the caller then falls back to a direct [`send_sas`]. `Err` = a real Win32 failure
/// opening or signalling the event.
pub fn request_sas() -> Result<bool> {
    use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows::Win32::System::Threading::{OpenEventW, SetEvent};
    // SAFETY: the name is a NUL-terminated literal; OpenEventW only reads it. The returned handle
    // is used for exactly one SetEvent and closed immediately — no aliasing, no lifetime escape.
    let event = unsafe {
        OpenEventW(
            SAS_OPEN_ACCESS,
            false,
            windows::core::w!("Global\\PunktfunkSAS"),
        )
    };
    let event = match event {
        Ok(h) => h,
        Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    // SAFETY: `event` is a live event HANDLE from the open above; SetEvent only signals it, and
    // CloseHandle releases exactly our reference.
    unsafe {
        let r = SetEvent(event);
        let _ = windows::Win32::Foundation::CloseHandle(event);
        r?;
    }
    Ok(true)
}

/// The supervisor side of the hand-off: own `Global\PunktfunkSAS` (auto-reset, initially
/// non-signalled) and call [`send_sas`] every time a session-1 `serve` process signals it.
/// Runs forever — the loop only exits on a setup failure (returned as `Err`); the thread dies
/// with the service process, so no stop path is needed.
///
/// Session 0 + LocalSystem is exactly the "services" leg `SoftwareSASGeneration` honours, which
/// is why this process — and not the session-1 host child — makes the SendSAS call.
pub fn sas_listener_loop() -> Result<()> {
    use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    // SAFETY: null security attributes (the default descriptor — both ends are SYSTEM, so the
    // Global\ name is openable from either process), auto-reset (bManualReset = false), initially
    // non-signalled, NUL-terminated literal name. The handle is owned by this thread forever.
    let event = unsafe {
        CreateEventW(
            None,
            false,
            false,
            windows::core::w!("Global\\PunktfunkSAS"),
        )?
    };
    tracing::info!("SAS: listener up on Global\\PunktfunkSAS (session-0 service will raise the SAS)");
    // A SetEvent that raced the wait between iterations would be lost on auto-reset only if no
    // waiter ever came back — we re-wait immediately, and the event stays signalled until one
    // wait consumes it, so a burst collapses into one SAS at worst (fine: repeated SASes are
    // idempotent at the Winlogon level).
    loop {
        // SAFETY: `event` is the live handle created above; INFINITE wait on an owned handle.
        unsafe { WaitForSingleObject(event, u32::MAX) };
        match send_sas() {
            Ok(()) => tracing::info!("SAS: signalled by the host — raised software SAS via sas.dll"),
            Err(e) => tracing::warn!(error = %format!("{e:#}"), "SAS: send_sas failed"),
        }
    }
}
