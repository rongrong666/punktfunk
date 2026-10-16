//! `yunhuan-host setup [--env-dir DIR] [--dry-run]` — the WG public package's one-click init,
//! in-tree. Replaces the dist package's `init-and-start-host.cmd`, which shipped the whole
//! operations runbook (driver install, GPU priority pin, keygen, firewall, service, platform
//! report) as a PLAINTEXT batch file next to the installer.
//!
//! The steps mirror the retired script (same order, same idempotence contract — safe to re-run,
//! existing keys/config/drivers are kept), with everything pathwise anchored on the exe's own
//! directory (`{app}` after a real install), never "the folder a script happened to sit in":
//!
//! 0. elevation gate (built-in Administrators membership, the crate's proven check);
//! 1. every step appends to `%ProgramData%\yunhuan\logs\host.log` (the same file the service
//!    writes; a UTF-8 BOM is prepended on creation so GBK-locale Notepad detects UTF-8) in
//!    addition to the console;
//! 2. pf-vdisplay driver presence check — with a twist vs. the old script: the script shelled
//!    the bundled installer for it, but the installer now runs `setup` itself, so that would
//!    recurse. Missing driver = clear error telling the operator to run the installer (the
//!    installer's own [Run] legs do the actual driver staging);
//! 3. the pf-vdisplay REALTIME GPU-priority pin (`PFVD_RT_GPU=1` machine env, written straight
//!    to the registry instead of setx) + a device bounce ONLY when the value changed (the old
//!    script bounced unconditionally; a bounce interrupts the display, so a re-run that changes
//!    nothing must not flicker);
//! 4. the host WireGuard keypair (`{app}\host.key` + `.pub`), generated via pf-wgtunnel's own
//!    `keys::generate_keypair` (in-process — no dependency on a sibling pf-wgtunnel.exe) and
//!    kept if present. The service's working directory IS the exe's directory (service.rs
//!    `supervise`), so the relative `--wg-key host.key` in host.env resolves here;
//! 5. the WG gate firewall rule (`yunhuan-wg-9777-udp`, inbound UDP 9777);
//! 6. host.env convergence to the WG serve command (ASCII-only, ACL-locked via pf_paths'
//!    secret-file writer — the SYSTEM service's environment is not something a local user may
//!    read or plant). An existing WG host.env is kept (the GPU-priority pin is appended if
//!    missing — the old script's behaviour);
//! 7. service install + (re)start, reusing the crate's own service module (idempotent
//!    reconfigure-in-place, legacy PunktfunkHost removal included);
//! 8. the legacy tray sweep (the WG variant ships no tray: remove the Run value, kill running
//!    processes, delete the exe + the toast AUMID key — idempotent, absent = fine);
//! 9. the platform report: `report.env` detection in `--env-dir` (the installer passes `{src}` —
//!    the folder the setup.exe was launched from) or next to the exe; the file is read,
//!    persisted into client-windows-settings.json by the existing `report` subcommand, then
//!    DELETED (it carries the device token). Package ships no report.env — the platform drops a
//!    per-machine-model one next to the installer at provisioning time.
//!
//! `--dry-run` prints what WOULD change and touches nothing (dev-box smoke — the dev box must
//! not gain drivers/services).

use anyhow::{Context, Result};
use std::path::PathBuf;

/// The machine-wide env key the pf-vdisplay driver reads at device start (GPU priority raise).
const GPU_ENV_VALUE: &str = "PFVD_RT_GPU";
/// The WG gate's firewall rule name (open WireGuard gate: one public UDP port).
const WG_FW_RULE: &str = "yunhuan-wg-9777-udp";
/// The WG-mode serve command — what host.env's YUNHUAN_HOST_CMD must converge to.
const WG_HOST_CMD: &str = "serve --wg-key host.key";
/// The platform bootstrap file (report.env) — carries the device token; consumed + deleted.
const REPORT_ENV_NAME: &str = "report.env";

/// The serve command with the hub-registration flags appended (`None` = no flags).
/// Values come from report.env verbatim (trimmed by the parser) — an addr:port and a
/// token, neither of which contains whitespace by contract.
fn wg_serve_cmd(register: Option<(&str, Option<&str>)>) -> String {
    let mut c = WG_HOST_CMD.to_string();
    if let Some((addr, token)) = register {
        c.push_str(&format!(" --wg-register {addr}"));
        if let Some(t) = token {
            c.push_str(&format!(" --wg-register-token {t}"));
        }
    }
    c
}

struct Setup {
    log_path: PathBuf,
    dry_run: bool,
    /// Hard failures that must make the exit code non-zero (the installer's [Run] surfaces them
    /// in its log but must not abort): missing driver, keygen failure, service not running.
    hard_failed: Vec<String>,
}

impl Setup {
    /// Print + append to host.log. Every operator-facing line funnels through here.
    fn say(&self, line: &str) {
        println!("{line}");
        if !self.dry_run {
            let _ = std::fs::OpenOptions::new()
                .append(true)
                .open(&self.log_path)
                .and_then(|mut f| {
                    use std::io::Write;
                    writeln!(f, "{line}")
                });
        }
    }

    fn hard_fail(&mut self, what: &str) {
        self.say(&format!("ERROR: {what}"));
        self.hard_failed.push(what.to_string());
    }
}

/// The host.log BOM contract (the retired init script's 0b step): UTF-8 BOM at the head of a
/// fresh file, or prepended to one that lacks it. Split out pure for the unit test.
fn ensure_bom(existing: Option<&[u8]>) -> Vec<u8> {
    const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
    match existing {
        Some(b) if b.starts_with(&BOM) => b.to_vec(),
        Some(b) => BOM.into_iter().chain(b.iter().copied()).collect(),
        None => BOM.to_vec(),
    }
}

/// The WG-mode host.env content — pure ASCII (the service silently falls back to a default
/// command if the file is UTF-8-with-BOM or GBK, which Notepad-produced edits easily are).
fn wg_host_env(register: Option<(&str, Option<&str>)>) -> String {
    format!(
        "{}\n\
         YUNHUAN_ENCODER=auto\n\
         YUNHUAN_VIDEO_SOURCE=virtual\n\
         YUNHUAN_VDISPLAY=pf\n\
         YUNHUAN_GPU_PRIORITY_CLASS=realtime\n\
         RUST_LOG=info\n",
        wg_host_cmd_line(register)
    )
}

/// What an existing host.env asks us to do — the pure half of the convergence step.
#[derive(Debug, PartialEq, Eq)]
enum HostEnvAction {
    /// Already the WG serve command: keep it; the bool = the GPU-priority pin is present.
    /// This is ALSO the answer when the line carries --wg-register args and report.env
    /// dropped nothing new: an operator re-run without a bootstrap file must not strip the
    /// registration a previous drop installed.
    Keep { has_gpu_pin: bool },
    /// A WG serve line exists but report.env dropped a DIFFERENT registration this run
    /// (a hub move or a token rotation): converge the line to the newly dropped value.
    Update { has_gpu_pin: bool },
    /// Anything else (or absent): rewrite with the WG content.
    Rewrite,
}

/// The host.env line that marks an already-converged WG config (the full KEY=VALUE line).
fn wg_host_cmd_line(register: Option<(&str, Option<&str>)>) -> String {
    format!("YUNHUAN_HOST_CMD={}", wg_serve_cmd(register))
}

/// The line prefix an existing WG serve command is recognised by (the register flags may
/// follow it). A COMMENTED line does not match — the default host.env comments it out.
const WG_CMD_PREFIX: &str = "YUNHUAN_HOST_CMD=serve --wg-key host.key";

fn host_env_action(
    existing: Option<&str>,
    register: Option<(&str, Option<&str>)>,
) -> HostEnvAction {
    let line = existing.and_then(|text| text.lines().find(|l| l.starts_with(WG_CMD_PREFIX)));
    let has_gpu_pin = existing.is_some_and(|text| {
        text.lines()
            .any(|l| l.starts_with("YUNHUAN_GPU_PRIORITY_CLASS="))
    });
    match (line, register) {
        // A new drop, and the line already says exactly it: nothing to do.
        (Some(l), Some(_)) if l == wg_host_cmd_line(register) => {
            HostEnvAction::Keep { has_gpu_pin }
        }
        // A new drop, and the line disagrees (old hub / old token): converge to the drop.
        (Some(_), Some(_)) => HostEnvAction::Update { has_gpu_pin },
        // No drop this run: keep whatever the line says — register flags included.
        (Some(_), None) => HostEnvAction::Keep { has_gpu_pin },
        // Absent, foreign, or commented: rewrite from scratch.
        (None, _) => HostEnvAction::Rewrite,
    }
}

/// The converged host.env text for an [`HostEnvAction::Update`]: the WG serve line
/// replaced with the newly dropped one, every other line kept (and the GPU pin appended
/// when missing — the Keep arm's rule, applied here too).
fn converge_update(existing: &str, register: Option<(&str, Option<&str>)>, has_gpu_pin: bool) -> String {
    let mut out: Vec<String> = existing
        .lines()
        .map(|l| {
            if l.starts_with(WG_CMD_PREFIX) {
                wg_host_cmd_line(register)
            } else {
                l.to_string()
            }
        })
        .collect();
    if !has_gpu_pin {
        out.push("YUNHUAN_GPU_PRIORITY_CLASS=realtime".to_string());
    }
    let mut text = out.join("\n");
    text.push('\n');
    text
}

pub fn run(args: &[String]) -> Result<()> {
    let mut env_dir: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--env-dir" => {
                env_dir = Some(PathBuf::from(it.next().context("--env-dir needs a directory")?))
            }
            "--dry-run" => dry_run = true,
            other => anyhow::bail!("setup: unknown argument {other} (want [--env-dir DIR] [--dry-run])"),
        }
    }

    let exe = std::env::current_exe().context("current_exe")?;
    let exe_dir = exe
        .parent()
        .map(PathBuf::from)
        .context("exe has no parent dir")?;
    let log_dir = pf_paths::config_dir().join("logs");
    let log_path = log_dir.join("host.log");

    if !crate::plugins::is_elevated() {
        anyhow::bail!(
            "setup needs administrator rights — approve the UAC prompt / run from an elevated shell"
        );
    }

    if !dry_run {
        // DACL-locked logs dir (same policy as the service's own logs) + the BOM contract.
        let _ = pf_paths::create_private_dir(&log_dir);
        let existing = std::fs::read(&log_path).ok();
        let with_bom = ensure_bom(existing.as_deref());
        if existing.as_deref() != Some(with_bom.as_slice()) {
            std::fs::write(&log_path, &with_bom)
                .with_context(|| format!("write {}", log_path.display()))?;
        }
    }

    let mut s = Setup {
        log_path,
        dry_run,
        hard_failed: Vec::new(),
    };
    s.say("");
    s.say("============ yunhuan-host setup ============");
    s.say(&format!("working dir (exe dir): {}", exe_dir.display()));
    if dry_run {
        s.say("(--dry-run: nothing will be changed)");
    }

    // ── driver presence ────────────────────────────────────────────────────────────────
    let drivers = crate::install::run_capture("pnputil", &["/enum-drivers"]);
    if drivers.to_ascii_lowercase().contains("pf_vdisplay") {
        s.say("[driver] pf-vdisplay present — kept.");
    } else {
        s.hard_fail(
            "pf-vdisplay driver not installed. Run the yunhuan installer (yunhuan-host-setup-*.exe) \
             — it stages the drivers; `setup` alone cannot install them.",
        );
    }

    // ── GPU priority pin + bounce-on-change ────────────────────────────────────────────
    {
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
        use winreg::RegKey;
        const ENV_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
        let current: Option<String> = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(ENV_KEY, KEY_READ)
            .and_then(|k| k.get_value(GPU_ENV_VALUE))
            .ok();
        if current.as_deref() == Some("1") {
            s.say("[gpu] PFVD_RT_GPU=1 already set — kept (no device bounce needed).");
        } else if dry_run {
            s.say("[gpu] would set PFVD_RT_GPU=1 (machine env) and bounce the pf-vdisplay device.");
        } else {
            let write = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(ENV_KEY, KEY_SET_VALUE)
                .and_then(|k| k.set_value(GPU_ENV_VALUE, &"1"));
            match write {
                Ok(()) => {
                    s.say("[gpu] PFVD_RT_GPU=1 set machine-wide; bouncing the pf-vdisplay device…");
                    for id in crate::install::pf_vdisplay_instance_ids() {
                        if crate::install::run_quiet("pnputil", &["/restart-device", &id]) {
                            s.say(&format!("[gpu] restarted {id}"));
                        } else {
                            s.say(&format!(
                                "[gpu] WARNING: pnputil /restart-device {id} failed — a reboot applies the pin."
                            ));
                        }
                    }
                }
                Err(e) => s.say(&format!("[gpu] WARNING: could not write {GPU_ENV_VALUE}: {e} — set it machine-wide by hand.")),
            }
        }
    }

    // ── host WG keypair ────────────────────────────────────────────────────────────────
    let key_path = exe_dir.join("host.key");
    let pub_path = exe_dir.join("host.key.pub");
    if key_path.exists() {
        s.say("[key] host.key exists — keeping it.");
    } else if dry_run {
        s.say("[key] would generate host.key + host.key.pub");
    } else {
        let (private, public) = pf_wgtunnel::keys::generate_keypair();
        pf_wgtunnel::keys::save_private_key(&key_path, &private)
            .and_then(|()| pf_wgtunnel::keys::save_key(&pub_path, &public))
            .context("write host.key / host.key.pub")?;
        // Clone guard (identity_guard): stamp the generating machine's fingerprint next to the
        // key, so an image clone of this box gets a fresh identity at its first serve start.
        if let Some(fp) = crate::identity_guard::machine_fingerprint() {
            if let Err(e) = crate::identity_guard::stamp_provenance(&key_path, &fp) {
                s.say(&format!("[key] WARNING: could not write host.key.mach: {e:#}"));
            }
        }
        s.say("[key] generated host.key (DPAPI-protected at rest) + host.key.pub");
    }
    match std::fs::read_to_string(&pub_path) {
        Ok(p) => s.say(&format!("[key] server public key (reported to the platform): {}", p.trim())),
        Err(_) if dry_run => s.say("[key] (dry-run: no public key yet)"),
        Err(e) => s.say(&format!("[key] WARNING: could not read host.key.pub: {e}")),
    }

    // ── firewall rule ─────────────────────────────────────────────────────────────────
    let have_rule = crate::install::run_quiet(
        "netsh",
        &["advfirewall", "firewall", "show", "rule", &format!("name={WG_FW_RULE}")],
    );
    if have_rule {
        s.say(&format!("[fw] rule {WG_FW_RULE} exists — kept."));
    } else if dry_run {
        s.say(&format!("[fw] would add inbound UDP 9777 rule ({WG_FW_RULE})."));
    } else if crate::install::run_quiet(
        "netsh",
        &[
            "advfirewall", "firewall", "add", "rule", &format!("name={WG_FW_RULE}"), "dir=in",
            "action=allow", "protocol=UDP", "localport=9777",
        ],
    ) {
        s.say("[fw] inbound UDP 9777 allowed (yunhuan-wg-9777-udp).");
    } else {
        s.hard_fail("could not add the firewall rule (netsh failed).");
    }

    // ── host.env convergence ───────────────────────────────────────────────────────────
    // The platform's bootstrap file (report.env) is located HERE (the report step below
    // reuses this): the hub-registration pair it may carry is a host.env input, and the
    // convergence must see it BEFORE writing anything.
    let env_file = env_dir
        .map(|d| d.join(REPORT_ENV_NAME))
        .filter(|p| p.exists())
        .or_else(|| {
            let p = exe_dir.join(REPORT_ENV_NAME);
            p.exists().then_some(p)
        });
    // The hub-registration pair this drop carries, if any — report::parse_env_file keeps
    // the keys out of the settings JSON; their persistence form is host.env itself.
    let wg_register: Option<(String, Option<String>)> = env_file
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|text| crate::report::wg_register_from_env_text(&text));
    if let Some((addr, token)) = &wg_register {
        s.say(&format!(
            "[svc] report.env carries hub registration: --wg-register {addr}{}",
            token.as_ref().map(|_| " --wg-register-token (set)").unwrap_or("")
        ));
    }
    {
        let env_path = crate::service::host_env_path();
        let existing = std::fs::read_to_string(&env_path).ok();
        let register = wg_register
            .as_ref()
            .map(|(a, t)| (a.as_str(), t.as_deref()));
        match host_env_action(existing.as_deref(), register) {
            HostEnvAction::Keep { has_gpu_pin } => {
                s.say("[svc] host.env already points at the WG serve command — keeping it.");
                if !has_gpu_pin {
                    if dry_run {
                        s.say("[svc] would append YUNHUAN_GPU_PRIORITY_CLASS=realtime to host.env.");
                    } else {
                        let _ = pf_paths::restrict_existing_secret_file(&env_path);
                        let _ = std::fs::OpenOptions::new()
                            .append(true)
                            .open(&env_path)
                            .and_then(|mut f| {
                                use std::io::Write;
                                writeln!(f, "YUNHUAN_GPU_PRIORITY_CLASS=realtime")
                            });
                        s.say("[svc] appended YUNHUAN_GPU_PRIORITY_CLASS=realtime to host.env.");
                    }
                }
            }
            HostEnvAction::Update { has_gpu_pin } => {
                if dry_run {
                    s.say("[svc] would converge host.env's serve command to this drop's hub registration.");
                } else {
                    let text = converge_update(
                        existing.as_deref().unwrap_or_default(),
                        register,
                        has_gpu_pin,
                    );
                    pf_paths::write_secret_file(&env_path, text.as_bytes())
                        .with_context(|| format!("write {}", env_path.display()))?;
                    s.say("[svc] host.env converge-updated to this drop's hub registration.");
                }
            }
            HostEnvAction::Rewrite => {
                if dry_run {
                    s.say("[svc] would rewrite host.env with the WG serve command (ASCII-only).");
                } else {
                    pf_paths::write_secret_file(&env_path, wg_host_env(register).as_bytes())
                        .with_context(|| format!("write {}", env_path.display()))?;
                    s.say("[svc] host.env written (WG serve command, ASCII-only, ACL-locked).");
                }
            }
        }
    }

    // ── service install + (re)start ────────────────────────────────────────────────────
    // Idempotent: reconfigures in place and removes a legacy pre-rename PunktfunkHost. No args:
    // the installer's own `service install` [Run] leg carries the wizard flags; here we only
    // need the service registered and running with the converged host.env.
    if dry_run {
        s.say("[svc] would install + (re)start the YunhuanHost service.");
    } else {
        crate::service::main(&["install".to_string()])?;
        crate::service::main(&["restart".to_string()])?;
        let status = crate::install::run_capture("sc", &["query", crate::service::SERVICE_NAME]);
        if status.contains("RUNNING") {
            s.say("[svc] YunhuanHost service is RUNNING (open WG gate on UDP 9777).");
        } else {
            s.hard_fail("the YunhuanHost service is not running after restart — check logs.");
        }
    }

    // ── legacy tray sweep ─────────────────────────────────────────────────────────────
    // The WG public package ships NO status tray (cloud hosts need none). A machine upgraded
    // from an older package keeps the tray otherwise — HKLM Run value + running processes +
    // the exe on disk — so sweep all three (plus the inert toast-AUMID key). Best-effort and
    // idempotent: absent pieces are not errors. setup is WG-variant-only (the installer gates
    // it behind WithWgSetup), so this never touches a retail install's tray.
    {
        if dry_run {
            s.say("[tray] would sweep the legacy tray (Run value + running processes + exe + AUMID key).");
        } else {
            // Kill first (the exe can't be deleted while a session runs it).
            let _ = crate::install::run_quiet("taskkill", &["/F", "/IM", "yunhuan-tray.exe"]);
            use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_SET_VALUE};
            use winreg::RegKey;
            let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
            match hklm
                .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", KEY_SET_VALUE)
                .and_then(|k| k.delete_value("YunhuanTray"))
            {
                Ok(()) => s.say("[tray] removed the YunhuanTray auto-start registry value."),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => s.say(&format!("[tray] WARNING: could not remove the Run value: {e}")),
            }
            match hklm
                .open_subkey_with_flags(r"SOFTWARE\Classes\AppUserModelId", KEY_ALL_ACCESS)
                .and_then(|k| k.delete_subkey_all("unom.yunhuan.tray"))
            {
                Ok(()) => s.say("[tray] removed the toast AppUserModelId key."),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => s.say(&format!("[tray] WARNING: could not remove the AUMID key: {e}")),
            }
            let tray_exe = exe_dir.join("yunhuan-tray.exe");
            match std::fs::remove_file(&tray_exe) {
                Ok(()) => s.say("[tray] deleted the legacy yunhuan-tray.exe."),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => s.say(&format!("[tray] WARNING: could not delete {}: {e}", tray_exe.display())),
            }
        }
    }

    // ── platform report (report.env consumed + deleted) ────────────────────────────────
    // `env_file` was located at the convergence step above. Absent is NOT an error: the
    // package ships no report.env; the platform drops one per machine model at
    // provisioning time.
    if dry_run {
        s.say("[report] would report the device to the platform (if configured).");
    } else {
        let key = key_path.to_string_lossy().into_owned();
        let result = match &env_file {
            Some(p) => {
                s.say(&format!("[report] {} found — reading + persisting its keys.", p.display()));
                crate::report::run(&[
                    "--env-file".to_string(),
                    p.to_string_lossy().into_owned(),
                    "--wg-key".to_string(),
                    key,
                ])
            }
            None => crate::report::run(&["--wg-key".to_string(), key]),
        };
        match result {
            Ok(()) => {}
            Err(e) => s.say(&format!("[report] WARNING: report failed: {e:#} (serve re-reports on every start)")),
        }
        if let Some(p) = &env_file {
            // The bootstrap file carries the device token — never leave it behind.
            let _ = std::fs::remove_file(p);
            s.say("[report] report.env deleted.");
        }
    }

    s.say("");
    if s.hard_failed.is_empty() {
        s.say(&format!("[done] setup finished. Log: {}", s.log_path.display()));
        Ok(())
    } else {
        let n = s.hard_failed.len();
        s.say(&format!("[done] setup finished with {n} hard failure(s) — see above."));
        anyhow::bail!("setup: {n} step(s) failed: {}", s.hard_failed.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bom_is_written_once() {
        assert_eq!(ensure_bom(None), vec![0xEF, 0xBB, 0xBF]);
        assert_eq!(ensure_bom(Some(b"abc")), vec![0xEF, 0xBB, 0xBF, b'a', b'b', b'c']);
        // Already-BOM'd input is returned unchanged (idempotent).
        let b = ensure_bom(Some(b"abc"));
        assert_eq!(ensure_bom(Some(&b)), b);
    }

    #[test]
    fn host_env_convergence_matrix() {
        // Absent / foreign content → rewrite.
        assert_eq!(host_env_action(None, None), HostEnvAction::Rewrite);
        assert_eq!(
            host_env_action(Some("YUNHUAN_HOST_CMD=serve --gamestream\nRUST_LOG=info\n"), None),
            HostEnvAction::Rewrite
        );
        // The WG command present → keep; pin detection is separate.
        assert_eq!(
            host_env_action(Some(&wg_host_env(None)), None),
            HostEnvAction::Keep { has_gpu_pin: true }
        );
        assert_eq!(
            host_env_action(Some("YUNHUAN_HOST_CMD=serve --wg-key host.key\nRUST_LOG=info\n"), None),
            HostEnvAction::Keep { has_gpu_pin: false }
        );
        // A COMMENTED WG line is not the command (the default host.env comments it out).
        assert_eq!(
            host_env_action(Some("# YUNHUAN_HOST_CMD=serve --wg-key host.key\n"), None),
            HostEnvAction::Rewrite
        );
    }

    /// Hub registration in the convergence: a fresh drop writes the flags; a re-run with
    /// no drop keeps them; a new drop converges (covers a hub move / token rotation).
    #[test]
    fn host_env_hub_registration_lifecycle() {
        let reg = Some(("101.132.74.90:21999", Some("tok-aaa")));
        // Fresh box, drop carries the pair → the flags land in the serve command.
        assert_eq!(host_env_action(None, reg), HostEnvAction::Rewrite);
        assert_eq!(
            wg_host_cmd_line(reg),
            "YUNHUAN_HOST_CMD=serve --wg-key host.key --wg-register 101.132.74.90:21999 --wg-register-token tok-aaa"
        );
        // No token this drop: only --wg-register.
        let bare = Some(("101.132.74.90:21999", None));
        assert_eq!(
            wg_host_cmd_line(bare),
            "YUNHUAN_HOST_CMD=serve --wg-key host.key --wg-register 101.132.74.90:21999"
        );

        let converged = "YUNHUAN_HOST_CMD=serve --wg-key host.key --wg-register 101.132.74.90:21999 --wg-register-token tok-aaa\nYUNHUAN_GPU_PRIORITY_CLASS=realtime\n";
        // Same drop again → keep (idempotent).
        assert_eq!(
            host_env_action(Some(converged), reg),
            HostEnvAction::Keep { has_gpu_pin: true }
        );
        // A re-run WITHOUT any drop must not strip the registered flags.
        assert_eq!(
            host_env_action(Some(converged), None),
            HostEnvAction::Keep { has_gpu_pin: true }
        );
        // A NEW drop (token rotation / hub move) converges the line to the new value.
        let rotated = Some(("101.132.74.90:21999", Some("tok-bbb")));
        assert_eq!(
            host_env_action(Some(converged), rotated),
            HostEnvAction::Update { has_gpu_pin: true }
        );
        let out = converge_update(converged, rotated, true);
        assert!(out.contains("--wg-register-token tok-bbb"));
        assert!(!out.contains("tok-aaa"));
        assert!(out.contains("YUNHUAN_GPU_PRIORITY_CLASS=realtime"));
        // …and an Update on a box missing the pin re-appends it.
        let no_pin = "YUNHUAN_HOST_CMD=serve --wg-key host.key --wg-register 101.132.74.90:21999 --wg-register-token tok-aaa\n";
        let out = converge_update(no_pin, rotated, false);
        assert!(out.contains("YUNHUAN_GPU_PRIORITY_CLASS=realtime"));
        // Update converges once: the rotated result is a Keep against the same drop.
        assert_eq!(
            host_env_action(Some(&out), rotated),
            HostEnvAction::Keep { has_gpu_pin: true }
        );
        // A token-less new drop also rewrites (drops the old token flag).
        let out = converge_update(converged, bare, true);
        assert!(out.contains("--wg-register 101.132.74.90:21999\n"));
        assert!(!out.contains("--wg-register-token"));
    }
}
