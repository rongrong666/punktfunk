//! The OS "Open Files" dialog for the stream menu's 发送文件 action (GetOpenFileNameW,
//! multi-select — no COM, no extra crates). Windows only; other platforms get an empty
//! list so the menu action is a no-op.

#[cfg(windows)]
pub fn pick_files() -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_ALLOWMULTISELECT, OFN_EXPLORER, OFN_FILEMUSTEXIST, OPENFILENAMEW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

    // Filter: 所有文件 (*.*) — two NULs after the filter, two after the description.
    let mut filter: Vec<u16> = "所有文件 (*.*)\0*.*\0\0".encode_utf16().collect();
    let mut buf = vec![0u16; 64 * 1024];
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: filter.as_mut_ptr(),
        lpstrFile: buf.as_mut_ptr(),
        nMaxFile: buf.len() as u32,
        Flags: OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST,
        ..Default::default()
    };
    ofn.hwndOwner = unsafe { GetForegroundWindow() };
    // SAFETY: `filter`/`buf` are live, correctly-sized locals for the whole call; `ofn`
    // borrows them by pointer, and nothing outlives the call.
    if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
        return Vec::new(); // cancelled
    }
    // Multi-select form: "dir\0file1\0file2\0\0"; single select is one full path.
    let mut parts: Vec<String> = Vec::new();
    let mut start = 0usize;
    for i in 0..buf.len() {
        if buf[i] == 0 {
            if i == start {
                break; // double NUL = end of the list
            }
            parts.push(String::from_utf16_lossy(&buf[start..i]));
            start = i + 1;
        }
    }
    if parts.is_empty() {
        return Vec::new();
    }
    if parts.len() == 1 {
        return vec![PathBuf::from(&parts[0])];
    }
    let dir = parts.remove(0);
    parts
        .into_iter()
        .map(|f| PathBuf::from(&dir).join(f))
        .collect()
}

#[cfg(not(windows))]
pub fn pick_files() -> Vec<std::path::PathBuf> {
    Vec::new()
}
