//! ToDesk-style peer connections: one app displays its own ID/password and connects by another's.

use super::connect::initiate;
use super::{AppCtx, Screen, Target};
use crate::trust::{KnownHost, KnownHosts};
use std::sync::Arc;
use windows_reactor::AsyncSetState;

pub(crate) const DIRECTORY_URL: &str = "http://8.159.152.27:22000";
pub(crate) const RELAY_ADDR: &str = "8.159.152.27";
pub(crate) const RELAY_PORT: u16 = 21999;

pub(crate) struct LocalPeer {
    pub(crate) id: String,
    pub(crate) password: String,
}

fn install_dir() -> std::path::PathBuf {
    let current = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files\yunhuan"));
    if current.join("native-cert.pem").exists() {
        return current;
    }
    let installed = std::path::PathBuf::from(r"C:\Program Files\yunhuan");
    if installed.join("native-cert.pem").exists() {
        installed
    } else {
        current
    }
}

pub(crate) fn local_peer() -> Result<LocalPeer, String> {
    let dir = install_dir();
    let cert = std::fs::read_to_string(dir.join("native-cert.pem"))
        .map_err(|e| format!("本机设备身份尚未就绪：{e}"))?;
    let identity = yunhuan_core::quic::endpoint::fingerprint_of_pem(&cert)
        .map_err(|e| format!("本机设备身份无效：{e}"))?;
    let password = std::fs::read_to_string(dir.join("access-password"))
        .map_err(|e| format!("本机访问密码尚未就绪：{e}"))?;
    let password = password.trim_end().to_string();
    pf_native_link::identity::validate_password(&password)
        .map_err(|e| format!("本机访问密码无效：{e}"))?;
    Ok(LocalPeer {
        id: pf_native_link::identity::device_id(&identity),
        password,
    })
}

pub(crate) fn refresh_local_password() -> Result<String, String> {
    let dir = install_dir();
    let password = pf_native_link::identity::generate_password();
    std::fs::write(dir.join("access-password"), format!("{password}\n"))
        .map_err(|e| format!("刷新密码需要管理员权限：{e}"))?;
    let mut command = std::process::Command::new(dir.join("yunhuan-host.exe"));
    command.args(["service", "restart"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(0x0800_0000);
    }
    let status = command
        .status()
        .map_err(|e| format!("密码已写入，但重启后台服务失败：{e}"))?;
    if !status.success() {
        return Err("密码已写入，但后台服务重启失败".into());
    }
    Ok(password)
}

fn pair_peer(
    addr: &str,
    port: u16,
    target: [u8; 32],
    password: &str,
) -> Result<[u8; 32], String> {
    let identity = crate::trust::load_or_create_identity()
        .map_err(|e| format!("本机身份初始化失败：{e}"))?;
    let relay: std::net::SocketAddr = format!("{RELAY_ADDR}:{RELAY_PORT}").parse().unwrap();
    let direct: std::net::SocketAddr = format!("{addr}:{port}").parse().unwrap();
    let retarget = pf_native_link::client::RetargetHandle::new(direct);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (lq, ld) = pf_client_core::orchestrate::alloc_relay_pair(&[])
        .ok_or_else(|| "没有可用的本地会话端口".to_string())?;
    let worker = {
        let stop_worker = stop.clone();
        let retarget_worker = retarget.clone();
        std::thread::spawn(move || {
            let _ = pf_native_link::client::run_client_stoppable(
                pf_native_link::client::ClientConfig {
                    server: direct,
                    coordination: Some(relay),
                    retarget: Some(retarget_worker),
                    target,
                    listen_quic: ([127, 0, 0, 1], lq).into(),
                    listen_data: ([127, 0, 0, 1], ld).into(),
                    data_target_port: 9778,
                    relay_data_port: pf_native_link::native::RELAY_DATA_PORT,
                },
                stop_worker,
            );
        })
    };
    let pair = || {
        yunhuan_core::client::NativeClient::pair(
            "127.0.0.1",
            lq,
            (&identity.0, &identity.1),
            password,
            "电鳗云电脑",
            std::time::Duration::from_secs(12),
        )
        .map_err(|e| format!("对方密码验证失败或设备不可达：{e:?}"))
    };
    let mut result = pair();
    if result.is_err() && direct != relay {
        retarget.set(relay);
        std::thread::sleep(std::time::Duration::from_millis(300));
        result = pair();
    }
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = worker.join();
    let fingerprint = result?;
    if fingerprint != target {
        return Err("对方身份与设备 ID 不匹配".into());
    }
    Ok(fingerprint)
}

pub(crate) fn connect_by_id(
    ctx: &Arc<AppCtx>,
    id: String,
    password: String,
    set_screen: &AsyncSetState<Screen>,
    set_status: &AsyncSetState<String>,
) {
    if !pf_native_link::identity::validate_device_id(&id) {
        set_status.call("对方设备 ID 必须是 9 位数字".into());
        return;
    }
    if let Err(e) = pf_native_link::identity::validate_password(&password) {
        set_status.call(format!("对方密码格式无效：{e}"));
        return;
    }
    set_status.call("正在查找对方设备…".into());
    let ctx = ctx.clone();
    let (ss, st) = (set_screen.clone(), set_status.clone());
    std::thread::spawn(move || {
        let device = match pf_native_link::directory::lookup(DIRECTORY_URL, &id) {
            Ok(device) => device,
            Err(e) => {
                st.call(format!("找不到对方设备或对方不在线：{e}"));
                return;
            }
        };
        let (peer_addr, peer_port) = match device.endpoint.as_deref() {
            Some(endpoint) => match endpoint.parse::<std::net::SocketAddr>() {
                Ok(addr) => (addr.ip().to_string(), addr.port()),
                Err(_) => {
                    st.call("对方设备的直连地址无效".into());
                    return;
                }
            },
            None => (RELAY_ADDR.into(), RELAY_PORT),
        };
        let target = match pf_native_link::identity::parse_identity(&device.pubkey) {
            Ok(target) => target,
            Err(e) => {
                st.call(format!("对方身份无效：{e}"));
                return;
            }
        };
        st.call("正在验证对方密码…".into());
        let fingerprint = match pair_peer(&peer_addr, peer_port, target, &password) {
            Ok(fingerprint) => fingerprint,
            Err(e) => {
                st.call(e);
                return;
            }
        };
        let fingerprint = crate::trust::hex(&fingerprint);
        let record_id = format!("peer-{id}");
        let result = KnownHosts::update(|known| {
            if let Some(host) = known
                .hosts
                .iter_mut()
                .find(|host| host.id.as_deref() == Some(record_id.as_str()))
            {
                host.wg = None;
                host.fp_hex = fingerprint.clone();
                host.paired = true;
                host.addr = peer_addr.clone();
                host.port = peer_port;
                host.relay_via = vec![format!("{RELAY_ADDR}:{RELAY_PORT}")];
            } else {
                known.hosts.push(KnownHost {
                    name: format!("设备 {id}"),
                    addr: peer_addr.clone(),
                    port: peer_port,
                    fp_hex: fingerprint.clone(),
                    paired: true,
                    id: Some(record_id.clone()),
                    relay_via: vec![format!("{RELAY_ADDR}:{RELAY_PORT}")],
                    ..Default::default()
                });
            }
            true
        });
        if let Err(e) = result {
            st.call(format!("无法保存对方设备：{e}"));
            return;
        }
        initiate(
            &ctx,
            Target {
                name: format!("设备 {id}"),
                addr: peer_addr.clone(),
                port: peer_port,
                fp_hex: Some(fingerprint),
                wg: false,
                ..Default::default()
            },
            &ss,
            &st,
        );
    });
}
