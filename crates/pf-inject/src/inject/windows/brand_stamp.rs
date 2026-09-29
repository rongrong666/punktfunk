//! Brand stamping for our SwDevice devnodes: write the FriendlyName/Mfg straight into a devnode's
//! Enum key, and (for OUR OWN driver packages) follow the `Driver` value to the class key and
//! rebrand ProviderName/DriverDesc. Shared by the resident virtual mouse and keyboard
//! (`mouse_windows.rs` / `keyboard_windows.rs`) — extracted when the keyboard needed the exact
//! same machinery.
//!
//! Why the registry route alongside `SwDevicePropertySet`: the SWD property store IS the Enum
//! key, and it is what Device Manager reads — the same mechanism the serve-startup sweep uses
//! (yunhuan-host `vdisplay_rename`). Needed because `SwDevicePropertySet` is only documented to
//! reliably update a property that was set at creation, and a REVIVED devnode carries an old
//! build's create-time properties. Everything here runs as LocalSystem (the host service), the
//! only principal with write access to the Enum/Class keys; failures warn and are ignored (the
//! API half may still have landed, and the next service start retries).

use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ, REG_VALUE_TYPE,
};

/// The brand stamped into the devnode's Mfg (制造商) value and the class key's ProviderName
/// (提供商) — the same string our INFs' `[Strings]` sections carry.
pub(super) const BRAND: &str = "Yunhuan";

pub(super) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Write one REG_SZ value on an open key.
fn reg_write_sz(key: HKEY, value: &str, data: &str) -> windows::core::Result<()> {
    let value = wide(value);
    let bytes: Vec<u8> = data
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .chain([0, 0])
        .collect();
    // SAFETY: `key` is a live open key with KEY_SET_VALUE; `value` is NUL-terminated UTF-16;
    // `bytes` is the UTF-16LE bytes of `data` + NUL, matching REG_SZ.
    unsafe { RegSetValueExW(key, PCWSTR(value.as_ptr()), None, REG_SZ, Some(&bytes)) }.ok()
}

/// Read one REG_SZ value from a HKLM subkey (None on any failure — absence included).
fn reg_read_sz(subkey: &str, value: &str) -> Option<String> {
    let subkey_w = wide(subkey);
    let value_w = wide(value);
    // SAFETY: NUL-terminated inputs; `key` opened read-only and closed exactly once; the two-call
    // sizing dance sizes `buf` from the first call's reported byte length.
    unsafe {
        let mut key = HKEY::default();
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            None,
            KEY_QUERY_VALUE,
            &mut key,
        )
        .ok()
        .ok()?;
        let out = (|| {
            let mut ty = REG_VALUE_TYPE(0);
            let mut len = 0u32;
            RegQueryValueExW(key, PCWSTR(value_w.as_ptr()), None, Some(&mut ty), None, Some(&mut len))
                .ok()
                .ok()?;
            if ty != REG_SZ || len < 2 {
                return None;
            }
            let mut buf = vec![0u16; (len as usize + 1) / 2];
            RegQueryValueExW(
                key,
                PCWSTR(value_w.as_ptr()),
                None,
                None,
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut len),
            )
            .ok()
            .ok()?;
            let units = &buf[..(len as usize) / 2];
            Some(String::from_utf16_lossy(
                units.split(|u| *u == 0).next().unwrap_or(units),
            ))
        })();
        let _ = RegCloseKey(key);
        out
    }
}

/// Parse a devnode's `Driver` value (`"{class-guid}\NNNN"`) into the class key's registry path
/// under `Control\Class`. Twin of the unit-tested `class_key_path` in yunhuan-host's
/// `vdisplay_rename.rs` (pf-inject can't import the host crate — keep the two in sync).
fn driver_class_key_path(driver_value: &str) -> Option<String> {
    let (guid, index) = driver_value.split_once('\\')?;
    if !guid.starts_with('{') || !guid.ends_with('}') || index.is_empty() {
        return None;
    }
    Some(format!(
        r"SYSTEM\CurrentControlSet\Control\Class\{guid}\{index}"
    ))
}

/// Belt-and-braces brand stamp: write the FriendlyName AND Mfg straight into the devnode's Enum
/// key (`HKLM\SYSTEM\CurrentControlSet\Enum\<instance_id>`). See the module doc for why this
/// exists alongside `SwDevicePropertySet`.
pub(super) fn stamp_registry_brand(instance_id: &str, name: &str) {
    let subkey = wide(&format!(r"SYSTEM\CurrentControlSet\Enum\{instance_id}"));
    // SAFETY: subkey is NUL-terminated UTF-16; `key` opened with KEY_SET_VALUE and closed once.
    unsafe {
        let mut key = HKEY::default();
        if let Err(e) = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            None,
            KEY_SET_VALUE,
            &mut key,
        )
        .ok()
        {
            tracing::warn!(
                error = %e,
                "swdevice brand: cannot open Enum\\{instance_id} for write (needs SYSTEM) — \
                 Device Manager may keep showing the old identity until the service restarts"
            );
            return;
        }
        for (value, data) in [("FriendlyName", name), ("Mfg", BRAND)] {
            match reg_write_sz(key, value, data) {
                Ok(()) => {
                    tracing::debug!("swdevice brand: Enum\\{instance_id} {value} = '{data}' written")
                }
                Err(e) => tracing::warn!(
                    error = %e,
                    "swdevice brand: {value} write to Enum\\{instance_id} failed"
                ),
            }
        }
        let _ = RegCloseKey(key);
    }
}

/// One-shot rebrand of the BOUND DRIVER's class key (ProviderName + DriverDesc) — the "驱动程序"
/// tab's 提供商. Only callable after the driver binds (before that the devnode has no `Driver`
/// value); the keeper fires it on the first observed attach. Only ever used for OUR OWN driver
/// packages (pf_mouse/pf_keyboard) — a devnode riding a third-party driver keeps the real
/// provider (see yunhuan-host `vdisplay_rename`).
pub(super) fn stamp_driver_class_brand(instance_id: &str, driver_desc: &str) {
    let enum_key = format!(r"SYSTEM\CurrentControlSet\Enum\{instance_id}");
    let Some(driver) = reg_read_sz(&enum_key, "Driver") else {
        tracing::warn!(
            "swdevice brand: Enum\\{instance_id} has no Driver value yet — the 提供商 field \
             keeps the old brand until the next service start"
        );
        return;
    };
    let Some(class_path) = driver_class_key_path(&driver) else {
        tracing::warn!("swdevice brand: malformed Driver value '{driver}' on Enum\\{instance_id}");
        return;
    };
    let subkey = wide(&class_path);
    // SAFETY: subkey is NUL-terminated UTF-16; `key` opened with KEY_SET_VALUE and closed once.
    unsafe {
        let mut key = HKEY::default();
        if let Err(e) = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            None,
            KEY_SET_VALUE,
            &mut key,
        )
        .ok()
        {
            tracing::warn!(error = %e, "swdevice brand: cannot open {class_path} for write");
            return;
        }
        for (value, data) in [("ProviderName", BRAND), ("DriverDesc", driver_desc)] {
            match reg_write_sz(key, value, data) {
                Ok(()) => tracing::debug!("swdevice brand: {class_path} {value} = '{data}' written"),
                Err(e) => {
                    tracing::warn!(error = %e, "swdevice brand: {value} write to {class_path} failed")
                }
            }
        }
        let _ = RegCloseKey(key);
        tracing::info!("swdevice brand: driver provider set to '{BRAND}' ({class_path})");
    }
}
