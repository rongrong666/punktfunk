//! Device report to the middle platform (中台): POST this host's hostname, public/private IP
//! plus its WireGuard public key when the install script runs `yunhuan-host report`, and again
//! on every `serve` start — the IPs can drift under a reboot or a reassigned lease, and the
//! platform upserts by public key.
//!
//! Configuration lives in `client-windows-settings.json` — the one JSON the platform already
//! knows how to write; the client shells never clobber the keys (the Settings store carries
//! unknown keys through load→save). Lookup order:
//!   1. environment variables YUNHUAN_REPORT_URL / _TOKEN / _HEADER (an operator's one-off
//!      override, and how tests drive it),
//!   2. %APPDATA%\yunhuan\client-windows-settings.json   (the canonical, per-user location),
//!   3. %ProgramData%\yunhuan\client-windows-settings.json (where a host machine without the
//!      client installed gets it; the LocalSystem service reads it here).
//! JSON keys: "report_url" (absent = reporting is skipped), "report_token" (sent as a header;
//! absent = no header), "report_header" (header-name override, default `X-Device-Token`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;

/// Header the device token rides in, unless `YUNHUAN_REPORT_HEADER` overrides it.
const DEFAULT_TOKEN_HEADER: &str = "X-Device-Token";

/// Plain-text IPv4 echo endpoints, tried in order (China-reachable first).
const PUBLIC_IP_ENDPOINTS: &[&str] = &[
    "http://ip.3322.net",
    "https://api.ipify.org",
    "http://members.3322.org/dyndns/getip",
];

/// The resolved report configuration.
pub struct ReportConfig {
    pub url: String,
    pub token: Option<String>,
    pub header: String,
}

/// Configuration from a key lookup — `None` when the platform URL is not set.
fn config_from(get: impl Fn(&str) -> Option<String>) -> Option<ReportConfig> {
    let url = get("YUNHUAN_REPORT_URL")?.trim().to_string();
    if url.is_empty() {
        return None;
    }
    let non_empty = |s: String| (!s.trim().is_empty()).then(|| s.trim().to_string());
    Some(ReportConfig {
        url,
        token: get("YUNHUAN_REPORT_TOKEN").and_then(non_empty),
        header: get("YUNHUAN_REPORT_HEADER")
            .and_then(non_empty)
            .unwrap_or_else(|| DEFAULT_TOKEN_HEADER.to_string()),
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

/// The host's WireGuard public key: `<wg-key>.pub`, written by `pf-wgtunnel genkey --out`.
fn public_key_for(wg_key: &Path) -> std::io::Result<String> {
    let pub_path = PathBuf::from(format!("{}.pub", wg_key.display()));
    let text = std::fs::read_to_string(&pub_path)?;
    let key = text.trim();
    if key.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{}: empty public key file", pub_path.display()),
        ));
    }
    Ok(key.to_string())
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

/// The report body. Empty strings when an IP could not be resolved — the platform keeps the
/// previously reported value for a blank field rather than dropping the device.
fn build_body(hostname: &str, public_ip: &str, private_ip: &str, public_key: &str) -> String {
    serde_json::json!({
        "hostname": hostname,
        "public_ip": public_ip,
        "private_ip": private_ip,
        "public_key": public_key,
    })
    .to_string()
}

fn agent() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .build();
    ureq::Agent::new_with_config(config)
}

/// POST one device report. Returns the HTTP status and response body; ureq already turns
/// non-2xx into `Err`, which the callers log.
pub fn report(cfg: &ReportConfig, wg_key: &Path) -> anyhow::Result<(u16, String)> {
    let agent = agent();
    let public_key = public_key_for(wg_key)
        .with_context(|| format!("WG public key next to {}", wg_key.display()))?;
    let hostname = crate::gamestream::machine_hostname();
    let public_ip = public_ip(&agent).unwrap_or_default();
    let private_ip = private_ip().unwrap_or_default();
    let body = build_body(&hostname, &public_ip, &private_ip, &public_key);
    let mut req = agent
        .post(&cfg.url)
        .header("Content-Type", "application/json");
    if let Some(token) = &cfg.token {
        req = req.header(&cfg.header, token);
    }
    let mut resp = req.send(body.as_str()).context("POST device report")?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    Ok((status, text))
}

/// `yunhuan-host report [--wg-key FILE]` — the install script's entry point (its output is
/// redirected into host.log there). Exit 0 with a skip line when no URL is configured.
pub fn run(args: &[String]) -> anyhow::Result<()> {
    let mut wg_key = PathBuf::from("host.key");
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--wg-key" => {
                wg_key = PathBuf::from(it.next().context("--wg-key needs a file")?);
            }
            other => anyhow::bail!("report: unknown argument {other}"),
        }
    }
    let Some(cfg) = resolve() else {
        println!("report: no report_url in client-windows-settings.json — skipping");
        return Ok(());
    };
    let (status, text) = report(&cfg, &wg_key).with_context(|| format!("POST {}", cfg.url))?;
    println!("report: {} -> HTTP {status} {}", cfg.url, text.trim());
    Ok(())
}

/// The `serve` startup hook: with a report URL configured AND a WG gate key at hand (the
/// public key is what the platform keys the device on), report once in the background. No-op
/// otherwise; a non-WG host has no host-generated public key to report.
pub fn spawn_on_serve(wg_key: Option<PathBuf>) {
    let (Some(cfg), Some(key)) = (resolve(), wg_key) else {
        return;
    };
    let spawn = std::thread::Builder::new()
        .name("device-report".into())
        .spawn(move || match report(&cfg, &key) {
            Ok((status, _)) => {
                tracing::info!(url = %cfg.url, status, "device report: platform notified")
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
        let cfg = config_from(|k| {
            match k {
                "YUNHUAN_REPORT_URL" => Some("http://x/report".into()),
                "YUNHUAN_REPORT_TOKEN" => Some(" tok ".into()),
                "YUNHUAN_REPORT_HEADER" => Some("X-Device-Auth".into()),
                _ => None,
            }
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
        let body = build_body("PC-001", "1.2.3.4", "10.0.0.5", "PUBKEY");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["hostname"], "PC-001");
        assert_eq!(v["public_ip"], "1.2.3.4");
        assert_eq!(v["private_ip"], "10.0.0.5");
        assert_eq!(v["public_key"], "PUBKEY");
    }

    #[test]
    fn public_key_reads_the_dot_pub_sibling() {
        let dir = std::env::temp_dir().join(format!("yh-report-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("host.key");
        std::fs::write(dir.join("host.key.pub"), "  PUBKEY\n").unwrap();
        assert_eq!(public_key_for(&key).unwrap(), "PUBKEY");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
