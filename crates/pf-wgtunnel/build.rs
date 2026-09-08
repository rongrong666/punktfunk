//! Embed the Windows version-info + icon resources into `pf-wgtunnel.exe`, so Explorer /
//! Task Manager show the branded icon instead of the generic default. Same winresource
//! pattern as clients/session (cfg(windows) = build HOST; CARGO_CFG_WINDOWS = TARGET).
fn main() {
    #[cfg(windows)]
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let icon = "../../packaging/windows/branding/punktfunk.ico";
        println!("cargo:rerun-if-changed={icon}");
        winresource::WindowsResource::new()
            .set_icon_with_id(icon, "1")
            .set("FileDescription", "云环云电脑 WireGuard Tunnel")
            .set("ProductName", "云环云电脑")
            .compile()
            .expect("embed windows icon/version resources");
    }
}
