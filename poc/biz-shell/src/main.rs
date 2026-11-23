//! biz-shell — 业务侧集成 POC：演示"业务应用生成 spec + 拉起 yunhuan-session + 解析
//! stdout 契约"的最小闭环，无界面。覆盖两个目标场景：单机串流（connect）与屏幕墙
//! （wall）。
//!
//! 这是正式业务应用的集成层参考实现：登录/商品/计费在业务后端完成后，发放的就是
//! 这里 biz-hosts.json 里的东西——主机地址 + WG 凭据（凭据即权限：WG 隧道握手
//! 本身完成认证，host 侧 peers.txt 摘除即回收权限）。
//!
//! 配置文件 biz-hosts.json（--config 指定 > 当前目录 > exe 旁）：
//! ```json
//! {
//!   "session_bin": "C:/t2/release/yunhuan-session.exe",   // 可省，按规则自动找
//!   "hosts": [
//!     { "name": "whys-100-001", "addr": "111.4.255.126", "port": 16469,
//!       "fp_hex": "",                                     // WG 主机可空
//!       "wg": { "server_pub": "...", "client_key": "..." },
//!       "width": 960, "height": 540 }                     // 可省，仅 wall 用
//!   ]
//! }
//! ```
//! `biz-shell import` 可从官方客户端的 known-hosts 存储直接生成此文件。
//!
//! 子命令：
//!   biz-shell list                              列出配置的主机
//!   biz-shell import [--from <known-hosts.json>] [--out <path>]
//!   biz-shell connect <主机名> [--no-fullscreen] [--timeout SECS]
//!   biz-shell wall [主机名...] [--bitrate KBPS] [--tile WxH]
//!
//! 退出码跟随会话进程：0 正常结束 / 2 连接失败 / 3 信任被拒 / 4 渲染初始化失败。

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

use pf_client_core::orchestrate::{ResolvedSpec, WG_RELAY_PORT_CANDIDATES, alloc_relay_pair};
use pf_client_core::trust::Settings;

// ---------------------------------------------------------------------------
// 配置文件
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct BizConfig {
    /// yunhuan-session.exe 的路径；缺省按 exe 旁 → C:\t2\release 的顺序找。
    #[serde(default)]
    session_bin: Option<String>,
    hosts: Vec<BizHost>,
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
struct BizHost {
    name: String,
    addr: String,
    port: u16,
    /// 已钉住的证书指纹（非 WG 主机必填；WG 主机由隧道认证，可空）。
    #[serde(default)]
    fp_hex: String,
    #[serde(default)]
    wg: Option<BizWg>,
    /// wall 模式下该瓦片向主机请求的流分辨率（省去 N 路全分辨率的解码/带宽开销）。
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
}

#[derive(Clone, serde::Deserialize, serde::Serialize)]
struct BizWg {
    server_pub: String,
    /// WG 客户端私钥（base64）。正式业务里由后端按订单下发，到期从 host 摘除。
    client_key: String,
}

fn load_config(path: &std::path::Path) -> Result<BizConfig, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("读配置 {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("解析配置 {}: {e}", path.display()))
}

fn default_config_path() -> PathBuf {
    let cwd = PathBuf::from("biz-hosts.json");
    if cwd.exists() {
        return cwd;
    }
    if let Ok(exe) = std::env::current_exe() {
        let beside = exe.with_file_name("biz-hosts.json");
        if beside.exists() {
            return beside;
        }
    }
    cwd // 不存在也返回它，让错误消息指向最自然的位置
}

fn session_bin(config: &BizConfig, flag: Option<&str>) -> Result<PathBuf, String> {
    if let Some(p) = flag {
        return Ok(PathBuf::from(p));
    }
    if let Some(p) = &config.session_bin {
        return Ok(PathBuf::from(p));
    }
    if let Ok(exe) = std::env::current_exe() {
        let beside = exe.with_file_name("yunhuan-session.exe");
        if beside.exists() {
            return Ok(beside);
        }
    }
    let dev = PathBuf::from(r"C:\t2\release\yunhuan-session.exe");
    if dev.exists() {
        return Ok(dev);
    }
    Err("找不到 yunhuan-session.exe——用 --session 或配置的 session_bin 指定".into())
}

// ---------------------------------------------------------------------------
// 子进程托管 + stdout 契约解析（业务应用要照抄的就是这一段）
// ---------------------------------------------------------------------------

/// 读取会话进程的 stdout 契约行并翻译成人话。`tile_names` 用于把墙的
/// `{"tile":N,…}` 映射回主机名。返回 (见过 ready, 见过 error)。
fn pump_stdout(child: &mut std::process::Child, tile_names: &[String]) -> (bool, bool) {
    let stdout = child.stdout.take().expect("piped stdout");
    let mut ready = false;
    let mut errored = false;
    for line in BufReader::new(stdout).lines() {
        let Ok(line) = line else { break };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            println!("  {line}"); // stats: 行等非 JSON 输出原样透传
            continue;
        };
        let prefix = v
            .get("tile")
            .and_then(|t| t.as_u64())
            .map(|i| {
                tile_names
                    .get(i as usize)
                    .map(|n| format!("[瓦片 {i} {n}]"))
                    .unwrap_or_else(|| format!("[瓦片 {i}]"))
            })
            .unwrap_or_else(|| "[会话]".to_string());
        if v.get("ready").is_some() {
            ready = true;
            println!("{prefix} 已出画面 (ready)");
        } else if let Some(e) = v.get("error") {
            errored = true;
            println!("{prefix} 错误: {}", e.as_str().unwrap_or(&e.to_string()));
        } else if let Some(e) = v.get("ended") {
            println!("{prefix} 结束: {}", e.as_str().unwrap_or(&e.to_string()));
        } else {
            println!("{prefix} {line}");
        }
    }
    (ready, errored)
}

/// 拉起子进程、泵 stdout 到结束、按会话退出码映射进程退出码。
fn run_child(mut cmd: Command, tile_names: &[String]) -> ExitCode {
    cmd.stdout(Stdio::piped()).stderr(Stdio::inherit());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("拉起会话进程失败: {e}");
            return ExitCode::from(2);
        }
    };
    let (_ready, _errored) = pump_stdout(&mut child, tile_names);
    match child.wait() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1).clamp(0, 255) as u8),
        Err(e) => {
            eprintln!("等待会话进程失败: {e}");
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------------------
// connect —— 单机串流
// ---------------------------------------------------------------------------

fn connect(host: &BizHost, bin: &std::path::Path, fullscreen: bool, timeout: Option<u64>) -> ExitCode {
    // 业务层解析好的"生效配置"——这里直接用当前出厂默认（HEVC/40Mbps/统计关/桌面鼠标…），
    // 正式应用可以按用户购买的商品档位改 Settings 再序列化。
    let spec = ResolvedSpec {
        settings: Settings::default(),
        // 与推荐默认一致：共享剪贴板两端默认开（主机端未设 YUNHUAN_CLIPBOARD 时为文本级）。
        clipboard: true,
        profile: None,
        // 发送整形（paced delivery，v0.43.0）：出厂默认不整形（burst，行为与之前一致）；
        // 跨运营商/突发丢包链路可按主机写 Some(1)=Capped 或 Some(2)=Smooth。
        delivery: None,
        // 中继兜底（丢包探测自动切换）：中台按订单下发的列表（按序尝试），例如
        // vec!["101.132.74.90:47235".into()] 或 ["a:1","b:2"]；空 = 直连探测都不跑。
        relay_via: Vec::new(),
        route_mode: None,
    };
    let spec_path = match spec.write_temp() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("写 resolved spec 失败: {e}");
            return ExitCode::from(2);
        }
    };

    let mut args: Vec<String> = Vec::new();
    let dial;
    if let Some(wg) = &host.wg {
        // WG：会话拨号进程内 relay 的 loopback 端口，真实公网端点走 --wg-* 参数。
        let Some((lq, ld)) = alloc_relay_pair(&[]) else {
            eprintln!("没有可用的 WG relay 端口对（{} 对候选全被占）", WG_RELAY_PORT_CANDIDATES.len());
            return ExitCode::from(2);
        };
        dial = format!("127.0.0.1:{lq}");
        args.extend([
            "--wg-server".into(),
            format!("{}:{}", host.addr, host.port),
            "--wg-server-pub".into(),
            wg.server_pub.clone(),
            "--wg-client-key".into(),
            wg.client_key.clone(),
            "--wg-relay-listen".into(),
            format!("{lq}:{ld}"),
        ]);
    } else {
        dial = format!("{}:{}", host.addr, host.port);
        if host.fp_hex.len() != 64 {
            eprintln!("非 WG 主机必须带 64 位十六进制指纹（fp_hex）");
            return ExitCode::from(2);
        }
    }
    let mut argv = vec!["--connect".into(), dial];
    argv.extend(args);
    if !host.fp_hex.is_empty() {
        argv.extend(["--fp".into(), host.fp_hex.clone()]);
    }
    argv.extend(["--resolved-spec".into(), spec_path.to_string_lossy().into_owned()]);
    if fullscreen {
        argv.push("--fullscreen".into());
    }
    if let Some(secs) = timeout {
        argv.extend(["--connect-timeout".into(), secs.to_string()]);
    }

    println!("拉起 {} ({}:{}) ……", host.name, host.addr, host.port);
    let code = run_child(
        {
            let mut c = Command::new(bin);
            c.args(&argv);
            c
        },
        &[],
    );
    let _ = std::fs::remove_file(&spec_path);
    code
}

// ---------------------------------------------------------------------------
// wall —— 屏幕墙（--wall-spec）
// ---------------------------------------------------------------------------

/// 墙 spec 的序列化形状——与会话进程 `wall.rs` 的 WallSpec/WallHost/WallWg 逐字段对应。
#[derive(serde::Serialize)]
struct WallSpecOut {
    bitrate_kbps: u32,
    hosts: Vec<WallHostOut>,
}

#[derive(serde::Serialize)]
struct WallHostOut {
    name: String,
    addr: String,
    port: u16,
    fp_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    wg: Option<WallWgOut>,
    width: u32,
    height: u32,
}

#[derive(serde::Serialize)]
struct WallWgOut {
    server_pub: String,
    client_key: String,
    relay: [u16; 2],
}

fn wall(hosts: &[&BizHost], bin: &std::path::Path, bitrate: u32, tile: (u32, u32)) -> ExitCode {
    let mut used: Vec<(u16, u16)> = Vec::new();
    let mut out_hosts = Vec::new();
    let mut names = Vec::new();
    for host in hosts {
        let wg = match &host.wg {
            Some(wg) => {
                let Some(pair) = alloc_relay_pair(&used) else {
                    eprintln!("{}: WG relay 端口对耗尽，跳过", host.name);
                    continue;
                };
                used.push(pair);
                Some(WallWgOut {
                    server_pub: wg.server_pub.clone(),
                    client_key: wg.client_key.clone(),
                    relay: [pair.0, pair.1],
                })
            }
            None => None,
        };
        names.push(host.name.clone());
        out_hosts.push(WallHostOut {
            name: host.name.clone(),
            addr: host.addr.clone(),
            port: host.port,
            fp_hex: host.fp_hex.clone(),
            wg,
            width: host.width.unwrap_or(tile.0),
            height: host.height.unwrap_or(tile.1),
        });
    }
    if out_hosts.is_empty() {
        eprintln!("墙里一路都没有（检查配置里的主机名）");
        return ExitCode::from(2);
    }
    let spec = WallSpecOut {
        bitrate_kbps: bitrate,
        hosts: out_hosts,
    };
    let path = std::env::temp_dir().join(format!("biz-wall-spec-{}.json", std::process::id()));
    if let Err(e) = std::fs::write(&path, serde_json::to_vec_pretty(&spec).unwrap()) {
        eprintln!("写 wall spec 失败: {e}");
        return ExitCode::from(2);
    }
    println!("拉起屏幕墙：{} 路（{}）……", names.len(), names.join("、"));
    let mut cmd = Command::new(bin);
    cmd.arg("--wall-spec").arg(&path);
    let code = run_child(cmd, &names);
    let _ = std::fs::remove_file(&path);
    code
}

// ---------------------------------------------------------------------------
// import —— 从官方客户端的 known-hosts 存储生成 biz-hosts.json
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct KnownHostsFile {
    hosts: Vec<KnownHostIn>,
}

#[derive(serde::Deserialize)]
struct KnownHostIn {
    name: String,
    addr: String,
    port: u16,
    #[serde(default)]
    fp_hex: String,
    #[serde(default)]
    wg: Option<KnownWgIn>,
}

#[derive(serde::Deserialize)]
struct KnownWgIn {
    server_pub: String,
    client_priv: String,
}

fn import(from: &std::path::Path, out: &std::path::Path) -> ExitCode {
    let text = match std::fs::read_to_string(from) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("读 {}: {e}", from.display());
            return ExitCode::from(2);
        }
    };
    let known: KnownHostsFile = match serde_json::from_str(&text) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("解析 {}: {e}", from.display());
            return ExitCode::from(2);
        }
    };
    let hosts: Vec<BizHost> = known
        .hosts
        .into_iter()
        .map(|h| BizHost {
            name: h.name,
            addr: h.addr,
            port: h.port,
            fp_hex: h.fp_hex,
            wg: h.wg.map(|w| BizWg {
                server_pub: w.server_pub,
                client_key: w.client_priv,
            }),
            width: None,
            height: None,
        })
        .collect();
    let cfg = serde_json::json!({ "hosts": hosts });
    match std::fs::write(out, serde_json::to_vec_pretty(&cfg).unwrap()) {
        Ok(()) => {
            println!("已写出 {}（{} 台主机）", out.display(), cfg["hosts"].as_array().unwrap().len());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("写 {}: {e}", out.display());
            ExitCode::from(2)
        }
    }
}

// ---------------------------------------------------------------------------
// 参数解析（POC 从简：手工解析，不引 clap）
// ---------------------------------------------------------------------------

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].as_str())
}

fn positional(args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut skip = false;
    for (i, a) in args.iter().enumerate() {
        if skip {
            skip = false;
            continue;
        }
        if a.starts_with("--") {
            // 带值的选项吃掉下一个参数
            if matches!(
                a.as_str(),
                "--config" | "--session" | "--timeout" | "--bitrate" | "--tile" | "--from" | "--out"
            ) {
                skip = true;
            }
            continue;
        }
        if i > 0 {
            out.push(a.as_str());
        }
    }
    out
}

fn parse_tile(s: &str) -> Option<(u32, u32)> {
    let (w, h) = s.split_once(['x', 'X', '×'])?;
    Some((w.parse().ok()?, h.parse().ok()?))
}

fn usage() {
    println!(
        "biz-shell — 业务侧串流集成 POC\n\
         \n\
         biz-shell list                              列出配置的主机\n\
         biz-shell import [--from <json>] [--out <path>]   从 known-hosts 生成配置\n\
         biz-shell connect <主机名> [--no-fullscreen] [--timeout SECS]\n\
         biz-shell wall [主机名...] [--bitrate KBPS] [--tile WxH]\n\
         \n\
         通用选项：--config <path>（默认 ./biz-hosts.json 或 exe 旁）、--session <path>"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
        return ExitCode::from(2);
    };
    if matches!(cmd, "-h" | "--help" | "help") {
        usage();
        return ExitCode::SUCCESS;
    }

    let config_path = value(&args, "--config")
        .map(PathBuf::from)
        .unwrap_or_else(default_config_path);

    if cmd == "import" {
        let from = value(&args, "--from").map(PathBuf::from).unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("APPDATA").unwrap_or_default())
                .join(r"yunhuan\client-known-hosts.json")
        });
        let out = value(&args, "--out")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("biz-hosts.json"));
        return import(&from, &out);
    }

    let config = match load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}\n（可先用 `biz-shell import` 从官方客户端的 known-hosts 生成）");
            return ExitCode::from(2);
        }
    };
    let bin = match session_bin(&config, value(&args, "--session")) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };

    match cmd {
        "list" => {
            for h in &config.hosts {
                println!(
                    "{}  {}:{}  {}",
                    h.name,
                    h.addr,
                    h.port,
                    if h.wg.is_some() { "WG" } else { "直连" }
                );
            }
            ExitCode::SUCCESS
        }
        "connect" => {
            let Some(name) = positional(&args).first().copied() else {
                usage();
                return ExitCode::from(2);
            };
            let Some(host) = config
                .hosts
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name))
            else {
                eprintln!("配置里没有主机「{name}」（biz-shell list 看列表）");
                return ExitCode::from(2);
            };
            let fullscreen = !flag(&args, "--no-fullscreen");
            let timeout = value(&args, "--timeout").and_then(|v| v.parse().ok());
            connect(host, &bin, fullscreen, timeout)
        }
        "wall" => {
            let names = positional(&args);
            let hosts: Vec<&BizHost> = if names.is_empty() {
                config.hosts.iter().collect()
            } else {
                names
                    .iter()
                    .filter_map(|n| {
                        config
                            .hosts
                            .iter()
                            .find(|h| h.name.eq_ignore_ascii_case(n))
                            .or_else(|| {
                                eprintln!("配置里没有主机「{n}」，跳过");
                                None
                            })
                    })
                    .collect()
            };
            let bitrate = value(&args, "--bitrate")
                .and_then(|v| v.parse().ok())
                .unwrap_or(6_000);
            let tile = value(&args, "--tile")
                .and_then(parse_tile)
                .unwrap_or((960, 540));
            wall(&hosts, &bin, bitrate, tile)
        }
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}
