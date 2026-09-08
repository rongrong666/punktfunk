//! DPAPI at-rest protection for the WG private key (Windows).
//!
//! The key file's threat model is an offline copy: `host.key` sitting readable next to the
//! binaries means anyone who lifts the directory owns the tunnel. `CryptProtectData` with
//! `CRYPTPROTECT_LOCAL_MACHINE` binds the blob to THIS machine — a copied file decrypts
//! nowhere else, and the WG identity stays a random 256-bit key (no derivation-from-MAC
//! weakening). Machine scope (not user scope) because both of the file's readers must be able
//! to open it: the LocalSystem host service and the client app running as the logged-on user.
//!
//! The on-disk form is a text file `pfwg-dpapi:v1:<base64 blob>` (see [`crate::keys`]): the
//! prefix makes the format self-describing, so a plaintext legacy key and a protected blob can
//! share one load path — and the plaintext form upgrades in place on first read.

use std::io;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPT_INTEGER_BLOB,
};

fn win32_err(e: windows::core::Error) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, format!("DPAPI: {e}"))
}

/// Encrypt `plaintext` (the base64 private key) into a base64 DPAPI blob, machine-bound.
pub fn protect_string(plaintext: &str) -> io::Result<String> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `input` borrows `plaintext` (alive across the call) read-only; `output` is
    // stack-owned and filled by the call. No optional entropy, no prompt UI. The output blob
    // is process-memory we free with LocalFree below.
    unsafe {
        CryptProtectData(
            &raw const input,
            windows::core::PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_LOCAL_MACHINE,
            &mut output,
        )
    }
    .map_err(win32_err)?;
    // SAFETY: on success the API guarantees `output` describes a valid LocalAlloc'd buffer of
    // `cbData` bytes; the slice copy happens before the free.
    let blob = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }
        .to_vec();
    // SAFETY: `output.pbData` is the LocalAlloc'd buffer the API handed us; freed exactly once.
    unsafe { LocalFree(Some(HLOCAL(output.pbData as *mut _))) };
    Ok(B64.encode(blob))
}

/// Decrypt a base64 DPAPI blob back into the plaintext (base64 private key) string.
pub fn unprotect_string(blob_b64: &str) -> io::Result<String> {
    let blob = B64.decode(blob_b64.trim()).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("bad DPAPI blob base64: {e}"))
    })?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: blob.len() as u32,
        pbData: blob.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: same contract as protect_string, inverted. A blob not decryptable in this
    // machine context (copied from another box, or a corrupted file) is a clean error.
    unsafe {
        CryptUnprotectData(
            &raw const input,
            None,
            None,
            None,
            None,
            0,
            &mut output,
        )
    }
    .map_err(win32_err)?;
    // SAFETY: see protect_string — valid buffer of cbData bytes, copied before LocalFree.
    let plain = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }
        .to_vec();
    unsafe { LocalFree(Some(HLOCAL(output.pbData as *mut _))) };
    String::from_utf8(plain)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("DPAPI plaintext not UTF-8: {e}")))
}

#[cfg(test)]
mod tests {
    #[test]
    fn dpapi_roundtrip() {
        let secret = "t3VfAKEtZXmwb2RlLWtleS0zMi1ieXRlcw=="; // stand-in base64
        let blob = super::protect_string(secret).unwrap();
        assert!(!blob.contains(secret), "the blob must not contain the plaintext");
        assert_eq!(super::unprotect_string(&blob).unwrap(), secret);
    }
}
