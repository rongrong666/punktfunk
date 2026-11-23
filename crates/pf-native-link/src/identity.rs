//! User-facing peer identity and password-based tunnel authentication.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use sha2::{Digest, Sha256};

pub const DEVICE_ID_LEN: usize = 9;
pub const PASSWORD_MIN_LEN: usize = 8;
pub const PASSWORD_MAX_LEN: usize = 128;

/// A short numeric lookup label. It is not an authentication secret: the access password
/// authenticates the WireGuard session after the directory resolves this label to a public key.
pub fn device_id(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest([b"punktfunk-device-v1".as_slice(), public_key].concat());
    let n = u32::from_be_bytes(digest[..4].try_into().unwrap()) % 1_000_000_000;
    format!("{n:09}")
}

pub fn validate_device_id(id: &str) -> bool {
    id.len() == DEVICE_ID_LEN && id.bytes().all(|b| b.is_ascii_digit())
}

pub fn parse_identity(encoded: &str) -> Result<[u8; 32], String> {
    let bytes = B64.decode(encoded.trim()).map_err(|e| e.to_string())?;
    bytes
        .try_into()
        .map_err(|_| "identity must contain 32 bytes".to_string())
}

pub fn validate_password(password: &str) -> Result<(), String> {
    let len = password.len();
    if !(PASSWORD_MIN_LEN..=PASSWORD_MAX_LEN).contains(&len) {
        return Err(format!(
            "password must be {PASSWORD_MIN_LEN}..={PASSWORD_MAX_LEN} bytes, got {len}"
        ));
    }
    if password.chars().any(char::is_control) {
        return Err("password must not contain control characters".into());
    }
    Ok(())
}

/// Ten unambiguous ASCII characters, generated locally on each device.
pub fn generate_password() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
    let mut random = [0u8; 10];
    getrandom::getrandom(&mut random).expect("OS random number generator");
    random
        .into_iter()
        .map(|b| ALPHABET[(b as usize * ALPHABET.len()) / 256] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_is_stable_numeric_and_not_a_secret() {
        let id = device_id(&[7u8; 32]);
        assert_eq!(id, device_id(&[7u8; 32]));
        assert!(validate_device_id(&id));
        assert_ne!(id, device_id(&[8u8; 32]));
        assert!(!validate_device_id("123"));
        assert!(!validate_device_id("12345678a"));
    }

    #[test]
    fn access_password_validation_is_enforced() {
        assert!(validate_password("correct horse").is_ok());
        assert!(validate_password("short").is_err());
        assert!(validate_password("bad\npassword").is_err());
    }

    #[test]
    fn generated_passwords_are_accepted() {
        for _ in 0..16 {
            let password = generate_password();
            assert_eq!(password.len(), 10);
            validate_password(&password).unwrap();
        }
    }
}
