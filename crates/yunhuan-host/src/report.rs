//! Device report to the middle platform (中台): POST this host's hostname, public/private IP
//! plus its WireGuard public key when the install script runs `yunhuan-host report`, and again
//! on every `serve` start — the IPs can drift under a reboot or a reassigned lease, and the
//! platform upserts by public key.
//!
//! Configuration lives in `client-windows-settings.json` — the one JSON the platform already
//! knows how to write; the client shells never clobber the keys (the Settings store carries
//! unknown keys through load→save). At install time the platform can instead drop a
//! `report.env` (KEY=VALUE) next to the installer: `report --env-file` reads it, persists
//! the keys into the settings JSON, and the script deletes the file afterwards.
//! Lookup order:
//!   0. `--env-file` values (install bootstrap, highest priority),
//!   1. environment variables YUNHUAN_REPORT_URL / _TOKEN / _HEADER (an operator's one-off
//!      override, and how tests drive it),
//!   2. %APPDATA%\yunhuan\client-windows-settings.json   (the canonical, per-user location),
//!   3. %ProgramData%\yunhuan\client-windows-settings.json (where a host machine without the
//!      client installed gets it; the LocalSystem service reads it here).
//! JSON keys: "report_url" (absent = reporting is skipped, except mg mode which has a
//! built-in endpoint), "report_token" (sent as a header; absent = no header), "report_header"
//! (header-name override, default `X-Device-Token`), "report_mode" ("sw" = the default
//! devices/report contract above; "mg" = the MiGu endpoint, body is just
//! {"mac_address","public_key"}).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;

/// Header the device token rides in, unless `YUNHUAN_REPORT_HEADER` overrides it.
const DEFAULT_TOKEN_HEADER: &str = "X-Device-Token";

/// Where a `mg`-mode report goes when no explicit URL is configured. `sw` mode has no
/// default — its URL varies per deployment and must be configured.
const MG_DEFAULT_URL: &str = "http://pc.yunhuanyun.com:28686/api/v1/migu/report";

/// Plain-text IPv4 echo endpoints, tried in order (China-reachable first).
const PUBLIC_IP_ENDPOINTS: &[&str] = &[
    "http://ip.3322.net",
    "https://api.ipify.org",
    "http://members.3322.org/dyndns/getip",
];

/// Which platform the report talks to — `YUNHUAN_REPORT_MODE`. `sw` is the long-standing
/// devices/report contract (hostname + IPs + public key); `mg` is the MiGu endpoint
/// (mac_address + public key only).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReportMode {
    Sw,
    Mg,
}

impl ReportMode {
    fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "sw" => Some(Self::Sw),
            "mg" => Some(Self::Mg),
            _ => None,
        }
    }
}

/// The resolved report configuration.
pub struct ReportConfig {
    pub url: String,
    pub token: Option<String>,
    pub header: String,
    pub mode: ReportMode,
}

/// Configuration from a key lookup — `None` when the platform URL is not set (and the mode
/// has no built-in default to fall back on).
fn config_from(get: impl Fn(&str) -> Option<String>) -> Option<ReportConfig> {
    let non_empty = |s: String| (!s.trim().is_empty()).then(|| s.trim().to_string());
    let mode = match get("YUNHUAN_REPORT_MODE").and_then(non_empty) {
        None => ReportMode::Sw,
        Some(m) => match ReportMode::parse(&m) {
            Some(m) => m,
            None => {
                tracing::warn!(mode = %m, "unknown YUNHUAN_REPORT_MODE — using sw");
                ReportMode::Sw
            }
        },
    };
    let url = match get("YUNHUAN_REPORT_URL").and_then(non_empty) {
        Some(url) => url,
        // mg has a fixed platform endpoint, so mode=mg alone is enough to arm reporting.
        None if mode == ReportMode::Mg => MG_DEFAULT_URL.to_string(),
        None => return None,
    };
    Some(ReportConfig {
        url,
        token: get("YUNHUAN_REPORT_TOKEN").and_then(non_empty),
        header: get("YUNHUAN_REPORT_HEADER")
            .and_then(non_empty)
            .unwrap_or_else(|| DEFAULT_TOKEN_HEADER.to_string()),
        mode,
    })
}

/// Configuration from the process environment.
pub fn from_env() -> Option<ReportConfig> {
    config_from(|k| std::env::var(k).ok())
}

/// env-key → JSON-key mapping between the operator-facing variables and the settings file.
const JSON_KEYS: &[(&str, &str)] = &[
    ("YUNHUAN_REPORT_URL", "report_url"),
    ("YUNHUAN_REPORT_TOKEN", "report_token"),
    ("YUNHUAN_REPORT_HEADER", "report_header"),
    ("YUNHUAN_REPORT_MODE", "report_mode"),
];

/// The hub/directory keys a report.env may additionally carry (the platform drops them
/// per machine MODEL — fleet-global but secret, so they ride the per-host bootstrap file,
/// never the public package). They are LAUNCH parameters, not report config: parsed here,
/// consumed by `setup`'s host.env convergence, and deliberately NOT in [`JSON_KEYS`], so
/// they can never land in client-windows-settings.json — their persistence form is
/// host.env itself (the service's environment, ACL-locked).
pub(crate) const WG_ENV_KEYS: [&str; 3] = [
    "YUNHUAN_NATIVE_RELAY",
    "YUNHUAN_NATIVE_RELAY_TOKEN",
    "YUNHUAN_NATIVE_DIRECTORY",
];

/// Configuration from one parsed client-windows-settings.json (pure — tests drive this).
fn config_from_value(v: &serde_json::Value) -> Option<ReportConfig> {
    config_from(|k| {
        let json_key = JSON_KEYS.iter().find(|(env, _)| *env == k)?.1;
        v.get(json_key)?.as_str().map(str::to_string)
    })
}

/// The settings files to try, in order: the canonical per-user one first, then the
/// machine-wide one the LocalSystem service can see.
fn json_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA") {
        out.push(PathBuf::from(appdata).join(r"yunhuan\client-windows-settings.json"));
    }
    out.push(pf_paths::config_dir().join("client-windows-settings.json"));
    out
}

/// Configuration from the first readable settings file carrying `report_url`.
fn from_json() -> Option<ReportConfig> {
    json_candidates().iter().find_map(|path| {
        let text = std::fs::read_to_string(path).ok()?;
        let v = serde_json::from_str::<serde_json::Value>(&text).ok()?;
        config_from_value(&v)
    })
}

/// The effective configuration: environment wins (deliberate override), then the settings
/// JSON. No environment mutation — `serve` calls this from a threaded process.
pub fn resolve() -> Option<ReportConfig> {
    from_env().or_else(from_json)
}

// ── report.env bootstrap (the platform drops it next to the installer) ──────────────────────

/// Parse a KEY=VALUE env file (`#` comments, optional quotes), keeping only the
/// YUNHUAN_REPORT_* keys — the platform's per-host bootstrap file may carry anything else
/// it fancies; the rest is none of our business. The [`WG_ENV_KEYS`] set is kept
/// too (see there); everything else stays out.
pub(crate) fn parse_env_file(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (k, v) = line.split_once('=')?;
            let (k, v) = (k.trim(), v.trim().trim_matches('"'));
            (JSON_KEYS.iter().any(|(env, _)| *env == k) || WG_ENV_KEYS.contains(&k))
                .then(|| (k.to_string(), v.to_string()))
        })
        .collect()
}

/// The hub-registration pair from a parsed env file: `Some((hub addr:port, token?))` when
/// `YUNHUAN_NATIVE_RELAY` is present and non-empty (a bare key with no value means "no hub",
/// like its absence). Consumed by `setup`'s host.env convergence — the values become the
/// serve command's `--wg-register`/`--wg-register-token` flags.
pub(crate) fn wg_register_from_vars(vars: &[(String, String)]) -> Option<(String, Option<String>)> {
    let addr = vars
        .iter()
        .find(|(k, v)| k == WG_ENV_KEYS[0] && !v.is_empty())?
        .1
        .clone();
    let token = vars
        .iter()
        .find(|(k, v)| k == WG_ENV_KEYS[1] && !v.is_empty())
        .map(|(_, v)| v.clone());
    Some((addr, token))
}

/// [`wg_register_from_vars`] straight from the file's text.
pub(crate) fn wg_register_from_env_text(text: &str) -> Option<(String, Option<String>)> {
    wg_register_from_vars(&parse_env_file(text))
}

pub(crate) fn wg_directory_from_env_text(text: &str) -> Option<String> {
    parse_env_file(text)
        .into_iter()
        .find(|(k, v)| k == "YUNHUAN_NATIVE_DIRECTORY" && !v.is_empty())
        .map(|(_, v)| v)
}

/// The settings file the service reads back on every `serve` start.
fn settings_json_path() -> PathBuf {
    pf_paths::config_dir().join("client-windows-settings.json")
}

/// Persist report config into client-windows-settings.json — a MERGE: every other key
/// (today's or a future client's) survives untouched. Called with the env-file vars so the
/// bootstrap file itself can be deleted right after install.
fn persist_to_settings_json(path: &Path, vars: &[(String, String)]) -> anyhow::Result<()> {
    let mut v: serde_json::Value = match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
            tracing::warn!(error = %e, path = %path.display(), "settings JSON unreadable — starting fresh");
            serde_json::json!({})
        }),
        Err(_) => serde_json::json!({}),
    };
    if !v.is_object() {
        v = serde_json::json!({});
    }
    let obj = v.as_object_mut().expect("object");
    for (k, val) in vars {
        if let Some((_, json_key)) = JSON_KEYS.iter().find(|(env, _)| env == k) {
            obj.insert(json_key.to_string(), serde_json::Value::String(val.clone()));
        }
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, serde_json::to_vec_pretty(&v)?)?;
    Ok(())
}

/// The host's WireGuard public key: `<wg-key>.pub`, written by `pf-native-link genkey --out`.
fn public_key_for(native_cert: &Path) -> std::io::Result<String> {
    use base64::Engine as _;
    let cert = std::fs::read_to_string(native_cert)?;
    let fingerprint = yunhuan_core::quic::endpoint::fingerprint_of_pem(&cert)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(fingerprint))
}

/// The egress NIC's IPv4 — the "private" address behind NAT. A UDP connect picks the source
/// address without sending a single packet (AliDNS stands in as the route target).
fn private_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind(("0.0.0.0", 0)).ok()?;
    sock.connect(("223.5.5.5", 80)).ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(v4) => Some(v4.to_string()),
        std::net::IpAddr::V6(_) => None,
    }
}

/// The public IPv4 this host's traffic egresses from, via the first answering echo endpoint.
fn public_ip(agent: &ureq::Agent) -> Option<String> {
    for url in PUBLIC_IP_ENDPOINTS {
        let Ok(mut resp) = agent.get(*url).call() else {
            continue;
        };
        let Ok(text) = resp.body_mut().read_to_string() else {
            continue;
        };
        let ip = text.trim();
        if ip.parse::<std::net::Ipv4Addr>().is_ok() {
            return Some(ip.to_string());
        }
    }
    None
}

/// The report body. Empty strings when an IP/MAC could not be resolved — the platform keeps
/// the previously reported value for a blank field rather than dropping the device.
/// `mg` mode's contract is the MiGu endpoint's: mac_address (12 lowercase hex, no
/// separators) + the WG public key, nothing else.
fn build_body(
    mode: ReportMode,
    hostname: &str,
    public_ip: &str,
    private_ip: &str,
    mac_address: &str,
    public_key: &str,
) -> String {
    match mode {
        ReportMode::Sw => serde_json::json!({
            "hostname": hostname,
            "public_ip": public_ip,
            "private_ip": private_ip,
            "public_key": public_key,
        }),
        ReportMode::Mg => serde_json::json!({
            "mac_address": mac_address,
            "public_key": public_key,
        }),
    }
    .to_string()
}

/// The egress NIC's MAC in MiGu's 12-lower-hex form — the same NIC private_ip() picks, so
/// the address pair the platform sees belongs to one interface. Empty when no NIC yields a
/// MAC (a virtual-only box); the platform treats a blank field as "keep the old value".
fn mac_address_for(private_ip: &str) -> String {
    let ip = private_ip
        .parse::<std::net::IpAddr>()
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    crate::wol::wake_macs(ip)
        .first()
        .map(|m| m.replace(':', ""))
        .unwrap_or_default()
}

fn agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .build();
    ureq::Agent::new_with_config(config)
}

/// The outcome of one report attempt, for logging.
pub struct ReportOutcome {
    pub request_body: String,
    pub status: u16,
    pub response: String,
}

/// POST one device report. ureq already turns non-2xx into `Err`, which the callers log.
/// Request and response bodies are logged at INFO — the serve path's tracing lands in
/// host.log, and `run()` prints the same lines for the install script's redirect.
pub fn report(cfg: &ReportConfig, native_cert: &Path) -> anyhow::Result<ReportOutcome> {
    let agent = agent();
    let public_key = public_key_for(native_cert)
        .with_context(|| format!("WG public key next to {}", native_cert.display()))?;
    let hostname = crate::gamestream::machine_hostname();
    let public_ip = public_ip(&agent).unwrap_or_default();
    let private_ip = private_ip().unwrap_or_default();
    let mac_address = mac_address_for(&private_ip);
    let body = build_body(
        cfg.mode,
        &hostname,
        &public_ip,
        &private_ip,
        &mac_address,
        &public_key,
    );
    tracing::info!(url = %cfg.url, request = %body, "device report: sending");
    let mut req = agent
        .post(&cfg.url)
        .header("Content-Type", "application/json");
    if let Some(token) = &cfg.token {
        req = req.header(&cfg.header, token);
    }
    let mut resp = req.send(body.as_str()).context("POST device report")?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    tracing::info!(url = %cfg.url, status, response = %text.trim(), "device report: answered");
    Ok(ReportOutcome {
        request_body: body,
        status,
        response: text,
    })
}

/// `yunhuan-host report [--native-cert FILE] [--env-file FILE]` — the install script's entry
/// point (its output is redirected into host.log there). Exit 0 with a skip line when no
/// URL is configured.
///
/// `--env-file`: the platform's per-host bootstrap (a `report.env` dropped next to the
/// installer). Its YUNHUAN_REPORT_* values take top priority AND are persisted into
/// client-windows-settings.json first — the file itself is deleted by the install script
/// right after, and every later `serve` start re-reads the JSON.
pub fn run(args: &[String]) -> anyhow::Result<()> {
    let mut native_cert = pf_paths::config_dir().join("native-cert.pem");
    let mut env_file: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--native-cert" => {
                native_cert = PathBuf::from(it.next().context("--native-cert needs a file")?);
            }
            "--env-file" => {
                env_file = Some(PathBuf::from(it.next().context("--env-file needs a file")?));
            }
            other => anyhow::bail!("report: unknown argument {other}"),
        }
    }
    let file_vars = match &env_file {
        Some(p) => {
            let text = std::fs::read_to_string(p)
                .with_context(|| format!("read env file {}", p.display()))?;
            let vars = parse_env_file(&text);
            // Persist BEFORE the POST: even a failed report leaves the service's
            // serve-start re-report armed.
            persist_to_settings_json(&settings_json_path(), &vars)
                .context("persist report config")?;
            vars
        }
        None => Vec::new(),
    };
    let cfg = config_from(|k| {
        file_vars
            .iter()
            .find(|(fk, _)| fk == k)
            .map(|(_, v)| v.clone())
    })
    .or_else(resolve);
    let Some(cfg) = cfg else {
        println!("report: no report_url in client-windows-settings.json — skipping");
        return Ok(());
    };
    let out = report(&cfg, &native_cert).with_context(|| format!("POST {}", cfg.url))?;
    // The install script redirects these into host.log (standalone runs have no tracing).
    println!("report: request  {}", out.request_body);
    println!(
        "report: response HTTP {} {}",
        out.status,
        out.response.trim()
    );
    Ok(())
}

/// The `serve` startup hook: with a report URL configured AND a WG gate key at hand (the
/// public key is what the platform keys the device on), report once in the background. No-op
/// otherwise; a non-WG host has no host-generated public key to report.
pub fn spawn_on_serve(native_cert: Option<PathBuf>) {
    let (Some(cfg), Some(key)) = (resolve(), native_cert) else {
        return;
    };
    let spawn = std::thread::Builder::new()
        .name("device-report".into())
        .spawn(move || match report(&cfg, &key) {
            // The request/response bodies are logged inside report() itself.
            Ok(out) => {
                tracing::info!(url = %cfg.url, status = out.status, "device report: platform notified")
            }
            Err(e) => tracing::warn!(
                url = %cfg.url,
                error = %format!("{e:#}"),
                "device report failed (retries on the next serve start)"
            ),
        });
    if let Err(e) = spawn {
        tracing::warn!(error = %e, "device report thread did not spawn");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_needs_a_url_and_defaults_the_header() {
        assert!(config_from(|_| None).is_none());
        let cfg = config_from(|k| (k == "YUNHUAN_REPORT_URL").then(|| " http://x/report ".into()))
            .expect("url set");
        assert_eq!(cfg.url, "http://x/report");
        assert_eq!(cfg.header, DEFAULT_TOKEN_HEADER);
        assert_eq!(cfg.token, None);
        let cfg = config_from(|k| match k {
            "YUNHUAN_REPORT_URL" => Some("http://x/report".into()),
            "YUNHUAN_REPORT_TOKEN" => Some(" tok ".into()),
            "YUNHUAN_REPORT_HEADER" => Some("X-Device-Auth".into()),
            _ => None,
        })
        .expect("url set");
        assert_eq!(cfg.token.as_deref(), Some("tok"));
        assert_eq!(cfg.header, "X-Device-Auth");
    }

    #[test]
    fn config_reads_the_settings_json_keys() {
        let v = serde_json::json!({
            "report_url": " http://x/report ",
            "report_token": " tok ",
            "report_header": "X-Device-Auth",
            // The real file's other keys are simply not our business.
            "bitrate_kbps": 40000
        });
        let cfg = config_from_value(&v).expect("report_url set");
        assert_eq!(cfg.url, "http://x/report");
        assert_eq!(cfg.token.as_deref(), Some("tok"));
        assert_eq!(cfg.header, "X-Device-Auth");
        // No report_url in the JSON = not configured.
        assert!(config_from_value(&serde_json::json!({})).is_none());
    }

    #[test]
    fn body_carries_the_four_contract_fields() {
        let body = build_body(
            ReportMode::Sw,
            "PC-001",
            "1.2.3.4",
            "10.0.0.5",
            "c87f54c57faa",
            "PUBKEY",
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["hostname"], "PC-001");
        assert_eq!(v["public_ip"], "1.2.3.4");
        assert_eq!(v["private_ip"], "10.0.0.5");
        assert_eq!(v["public_key"], "PUBKEY");
        // sw mode never leaks the mg-only field.
        assert!(v.get("mac_address").is_none());
    }

    #[test]
    fn mg_body_is_mac_and_key_only() {
        let body = build_body(
            ReportMode::Mg,
            "PC-001",
            "1.2.3.4",
            "10.0.0.5",
            "c87f54c57faa",
            "PUBKEY",
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["mac_address"], "c87f54c57faa");
        assert_eq!(v["public_key"], "PUBKEY");
        // The MiGu contract is exactly two fields — no hostname/IPs.
        assert_eq!(v.as_object().unwrap().len(), 2);
    }

    #[test]
    fn mg_mode_has_a_builtin_url_sw_does_not() {
        // No URL anywhere: sw skips, mg falls back to the fixed MiGu endpoint.
        assert!(config_from(|_| None).is_none());
        let cfg = config_from(|k| (k == "YUNHUAN_REPORT_MODE").then(|| "mg".into()))
            .expect("mg arms on its default URL");
        assert_eq!(cfg.url, MG_DEFAULT_URL);
        assert_eq!(cfg.mode, ReportMode::Mg);
        // An explicit URL always wins over the mode default.
        let cfg = config_from(|k| match k {
            "YUNHUAN_REPORT_MODE" => Some("mg".into()),
            "YUNHUAN_REPORT_URL" => Some("http://x/custom".into()),
            _ => None,
        })
        .expect("explicit url");
        assert_eq!(cfg.url, "http://x/custom");
        // Unknown mode degrades to sw (which then needs a URL).
        assert!(config_from(|k| (k == "YUNHUAN_REPORT_MODE").then(|| "bogus".into())).is_none());
    }

    #[test]
    fn public_key_reads_the_dot_pub_sibling() {
        let dir = std::env::temp_dir().join(format!("yh-report-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("native-cert.pem");
        let (cert, _) = yunhuan_core::quic::endpoint::generate_identity().unwrap();
        std::fs::write(&key, cert).unwrap();
        assert!(!public_key_for(&key).unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn env_file_parses_only_report_keys() {
        let vars = parse_env_file(
            "# platform bootstrap\n\
             YUNHUAN_REPORT_URL=http://x/report\n\
             YUNHUAN_REPORT_TOKEN=\"tok\"  \n\
             YUNHUAN_ENCODER=auto\n\
             \n\
             YUNHUAN_REPORT_HEADER=X-Device-Auth\n",
        );
        assert_eq!(
            vars,
            vec![
                (
                    "YUNHUAN_REPORT_URL".to_string(),
                    "http://x/report".to_string()
                ),
                ("YUNHUAN_REPORT_TOKEN".to_string(), "tok".to_string()),
                (
                    "YUNHUAN_REPORT_HEADER".to_string(),
                    "X-Device-Auth".to_string()
                ),
            ]
        );
    }

    /// The hub-registration pair rides the env file too — kept by the parser, extracted by
    /// the setup convergence helper, and NEVER mapped into the settings JSON (JSON_KEYS has
    /// no entry for them).
    #[test]
    fn env_file_hub_registration_pair() {
        let text = "YUNHUAN_REPORT_URL=http://x/report\n\
                    YUNHUAN_NATIVE_RELAY=101.132.74.90:21999\n\
                    YUNHUAN_NATIVE_RELAY_TOKEN=\"tok-aaa\"\n\
                    YUNHUAN_NATIVE_DIRECTORY=http://101.132.74.90:22000\n\
                    YUNHUAN_NOISE=ignored\n";
        let (addr, token) = wg_register_from_env_text(text).expect("pair present");
        assert_eq!(addr, "101.132.74.90:21999");
        assert_eq!(token.as_deref(), Some("tok-aaa"));
        assert_eq!(
            wg_directory_from_env_text(text).as_deref(),
            Some("http://101.132.74.90:22000")
        );
        // Without the token key: register only.
        let (addr, token) = wg_register_from_env_text("YUNHUAN_NATIVE_RELAY=101.132.74.90:21999\n")
            .expect("addr present");
        assert_eq!(addr, "101.132.74.90:21999");
        assert_eq!(token, None);
        // Absent / empty means "no hub".
        assert!(wg_register_from_env_text("YUNHUAN_REPORT_URL=http://x\n").is_none());
        assert!(wg_register_from_env_text("YUNHUAN_NATIVE_RELAY=\n").is_none());
        // The persist mapping has no slot for them: JSON_KEYS cannot carry them.
        assert!(JSON_KEYS
            .iter()
            .all(|(env, _)| !WG_ENV_KEYS.contains(env)));
    }

    #[test]
    fn persist_merges_without_clobbering() {
        let dir = std::env::temp_dir().join(format!("yh-report-persist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("client-windows-settings.json");
        std::fs::write(&path, r#"{"bitrate_kbps":40000,"report_url":"http://old"}"#).unwrap();
        let vars = vec![
            ("YUNHUAN_REPORT_URL".to_string(), "http://new".to_string()),
            ("YUNHUAN_REPORT_TOKEN".to_string(), "tok".to_string()),
        ];
        persist_to_settings_json(&path, &vars).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        // Report keys updated…
        assert_eq!(v["report_url"], "http://new");
        assert_eq!(v["report_token"], "tok");
        // …and the client's own keys survive.
        assert_eq!(v["bitrate_kbps"], 40000);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
