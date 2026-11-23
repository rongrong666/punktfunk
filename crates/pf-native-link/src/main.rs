use std::collections::VecDeque;
use std::net::SocketAddr;
use std::process::ExitCode;

fn take(args: &mut VecDeque<String>, name: &str) -> Result<Option<String>, String> {
    let Some(pos) = args.iter().position(|arg| arg == name) else {
        return Ok(None);
    };
    args.remove(pos);
    Ok(Some(
        args.remove(pos)
            .ok_or_else(|| format!("missing {name} value"))?,
    ))
}

fn addr(args: &mut VecDeque<String>, name: &str) -> Result<Option<SocketAddr>, String> {
    take(args, name)?
        .map(|value| {
            value
                .parse()
                .map_err(|e| format!("{name}: invalid address: {e}"))
        })
        .transpose()
}

fn number<T: std::str::FromStr>(
    args: &mut VecDeque<String>,
    name: &str,
    default: T,
) -> Result<T, String> {
    take(args, name)?
        .map(|value| value.parse().map_err(|_| format!("{name}: invalid number")))
        .transpose()
        .map(|value| value.unwrap_or(default))
}

fn run() -> Result<(), String> {
    let mut args: VecDeque<String> = std::env::args().skip(1).collect();
    let command = args.pop_front().unwrap_or_default();
    if command != "relay" {
        return Err("usage: pf-relay relay --hub 0.0.0.0:21999 [--directory 0.0.0.0:22000] [--hub-admin 127.0.0.1:21998]".into());
    }
    let hub = addr(&mut args, "--hub")?;
    let directory = addr(&mut args, "--directory")?;
    let hub_admin = addr(&mut args, "--hub-admin")?;
    let hub_token = take(&mut args, "--hub-token")?
        .map(String::into_bytes)
        .or_else(|| {
            std::env::var("PUNKTFUNK_HUB_TOKEN")
                .ok()
                .map(String::into_bytes)
        });
    let hub_admin_token = take(&mut args, "--hub-admin-token")?
        .or_else(|| std::env::var("PUNKTFUNK_ADMIN_TOKEN").ok());
    let hub_rate = number(&mut args, "--hub-rate", 20)?;
    let hub_max_hosts = number(&mut args, "--hub-max-hosts", 256)?;
    if let Some(extra) = args.front() {
        return Err(format!("unexpected argument: {extra}"));
    }
    pf_native_link::relay::run(pf_native_link::relay::RelayConfig {
        hub,
        hub_token,
        hub_rate,
        hub_max_hosts,
        directory,
        hub_admin,
        hub_admin_token,
    })
    .map_err(|e| format!("relay: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pf-relay: {e}");
            ExitCode::FAILURE
        }
    }
}
