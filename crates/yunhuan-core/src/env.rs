//! The pre-rename environment bridge (2026-09-01, punktfunk → yunhuan).
//!
//! Every `PUNKTFUNK_*` knob was renamed `YUNHUAN_*`. A deployed `host.env`, a service
//! registration, or an operator's shell written against the old prefix must keep working
//! untouched, so each binary calls [`apply_legacy_env_prefix`] FIRST in `main`: every
//! `PUNKTFUNK_*` variable present without its `YUNHUAN_*` counterpart is copied to the new
//! name (the new name always wins when both are set). From then on the tree reads only
//! `YUNHUAN_*`.
//!
//! One deliberate exception lives outside this shim: `YUNHUAN_CONFIG_DIR` itself, which
//! `pf_paths::config_dir` reads with a `PUNKTFUNK_CONFIG_DIR` fallback — the service reads it
//! before any main runs the shim (it decides where `host.env` lives).

// The env bridge mutates the process environment — the same `abi`-style carve-out from the
// crate-level `deny(unsafe_code)` (this module parses no wire data; the unsafe is one
// `set_var` behind a documented first-thing-in-main contract).
#![allow(unsafe_code)]

/// Copy every pre-rename `PUNKTFUNK_*` env var to its `YUNHUAN_*` name (new name wins).
/// Idempotent. MUST run before the process spawns threads: `set_var` is process-global and
/// `unsafe` beside concurrent readers since edition 2024 — "first thing in main" is the
/// contract, the same one `load_host_env`'s call sites already document.
pub fn apply_legacy_env_prefix() {
    // Collect first: mutating the environment while iterating it is not a defined mix.
    let copies: Vec<(String, std::ffi::OsString)> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let suffix = k.to_str()?.strip_prefix("PUNKTFUNK_")?;
            let new = format!("YUNHUAN_{suffix}");
            // New name wins when both are set.
            if std::env::var_os(&new).is_some() {
                return None;
            }
            Some((new, v))
        })
        .collect();
    let n = copies.len();
    for (k, v) in copies {
        // SAFETY: per the fn contract, this runs first in main, before any thread exists —
        // nothing else is reading or writing the environment concurrently.
        unsafe { std::env::set_var(k, v) };
    }
    if n > 0 {
        tracing::info!(mapped = n, "mapped pre-rename PUNKTFUNK_* env vars to YUNHUAN_*");
    }
}
