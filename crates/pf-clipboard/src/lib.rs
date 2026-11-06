//! Shared clipboard, host side (plan §W6 shape; `design/clipboard-and-file-transfer.md` §4).
//!
//! The wire protocol and the client half live in `punktfunk-core` (`yunhuan_core::quic` +
//! `yunhuan_core::clipboard`); this crate drives the **host's** real session clipboard through
//! the per-OS backends in [`host`] and bridges it to the QUIC clipboard plane through the
//! [`host::session`] coordinator.
//!
//! The orchestrator consumes only this portable facade — [`policy`] / [`enabled`] /
//! [`cap_advertised`], the [`ClipCoordCmd`] channel vocabulary, [`start`], and
//! [`spawn_decline_loop`] — so its control loop compiles unchanged on every host platform; the
//! platform split lives entirely behind [`start`].

// Unsafe-proof program: every `unsafe` block in any backend carries a `// SAFETY:` proof,
// enforced workspace-wide by `[workspace.lints]` — a new backend under `host/` is covered on
// creation.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use yunhuan_core::quic::ClipOffer;

/// The per-OS backends (`ext-data-control-v1` / Mutter direct / Win32) behind one
/// `HostClipboard`, plus the backend-agnostic [`host::session`] coordinator.
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub mod host;

/// Operator clipboard policy from `YUNHUAN_CLIPBOARD` (`design/clipboard-and-file-transfer.md`
/// §4.2). Returns `None` when clipboard is off (the host neither advertises the cap nor accepts
/// fetch streams); otherwise the permitted-format [`yunhuan_core::quic::CLIP_POLICY_TEXT`] /
/// `CLIP_POLICY_FILES` bitfield.
///
/// The variable UNSET means ON at text level — shared clipboard defaults on at both ends,
/// and text/RTF/HTML/image is the conservative tier (no file transfers). An explicit
/// `off` / `0` / `false` (or a set-but-empty value) keeps the whole feature dark;
/// `text-only` / `no-files` / `text` pins the text tier; `on` / `1` / any other truthy value
/// permits text + files.
///
/// The policy gates the advertised capability and whether the [`host::session`] coordinator
/// starts. `off` keeps the whole feature dark.
pub fn policy() -> Option<u8> {
    policy_from(std::env::var("YUNHUAN_CLIPBOARD").ok().as_deref())
}

/// The pure mapping behind [`policy`], split out so the table is testable without touching
/// the process-wide env (tests run in parallel threads; an env-driven test would race them).
fn policy_from(value: Option<&str>) -> Option<u8> {
    use yunhuan_core::quic::{CLIP_POLICY_FILES, CLIP_POLICY_TEXT};
    match value {
        // Unset: the feature defaults ON at text level. Only an explicit off stays off.
        None => Some(CLIP_POLICY_TEXT),
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "" | "0" | "off" | "false" => None,
            "text-only" | "no-files" | "text" => Some(CLIP_POLICY_TEXT),
            _ => Some(CLIP_POLICY_TEXT | CLIP_POLICY_FILES), // "on" / "1" / anything truthy
        },
    }
}

/// Whether the shared clipboard is enabled at all for this host (policy not `off`).
pub fn enabled() -> bool {
    policy().is_some()
}

/// Whether the host should advertise `HOST_CAP_CLIPBOARD` in the `Welcome`: the operator policy
/// enables it AND this platform has a backend (Linux data-control / Mutter, or the Win32
/// clipboard) — the client greys the toggle out otherwise. A Linux host whose compositor lacks
/// data-control still advertises it and answers a later enable with `BACKEND_UNAVAILABLE`, so the
/// client can surface *why* it's unavailable.
pub fn cap_advertised() -> bool {
    enabled() && cfg!(any(target_os = "linux", target_os = "windows"))
}

/// A command from the session control loop into the host clipboard coordinator
/// ([`host::session`]). Defined here — portable — so the control loop compiles on every host
/// platform; the coordinator that consumes it exists only where a backend does.
pub enum ClipCoordCmd {
    /// The client toggled sync. When enabled, the coordinator (re)announces the current host
    /// clipboard; when disabled, it drops any selection it owns and stops forwarding host copies.
    SetEnabled(bool),
    /// The client copied: install its offered wire MIMEs as a lazy host selection (empty = clear).
    RemoteOffer { seq: u32, mimes: Vec<String> },
}

pub type CommandHandlerFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = ()> + Send + 'static>,
>;
pub type CommandHandler = fn(quinn::SendStream, quinn::RecvStream) -> CommandHandlerFuture;

/// Handle to the host clipboard coordinator, held by the session control loop.
pub struct ClipCoord {
    /// Whether a real backend is live. `false` on gamescope / older GNOME / an unsupported
    /// platform; the control loop then answers an enable request with
    /// `CLIP_REASON_BACKEND_UNAVAILABLE` and [`spawn_decline_loop`] handles any stray fetch stream.
    pub available: bool,
    pub cmd_tx: tokio::sync::mpsc::UnboundedSender<ClipCoordCmd>,
    /// Host-copy announcements from the coordinator → control loop → client.
    pub offer_rx: tokio::sync::mpsc::UnboundedReceiver<ClipOffer>,
}

/// Open the host clipboard backend (when the operator policy allows it, this session mirrors a
/// real compositor, and the platform has a backend) and spawn its coordinator, returning a handle.
/// Otherwise the handle is inert (`available = false`, channels dropped) so the caller's control
/// loop stays platform-agnostic. `has_compositor` is false for the synthetic protocol-test source,
/// which has no display/clipboard to share — keeping it out of the real session clipboard.
pub async fn start(
    conn: quinn::Connection,
    clip_enabled: Arc<AtomicBool>,
    has_compositor: bool,
    command_handler: CommandHandler,
) -> ClipCoord {
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
    let (offer_tx, offer_rx) = tokio::sync::mpsc::unbounded_channel();
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    let available = if has_compositor && enabled() {
        host::session::start(conn, clip_enabled, cmd_rx, offer_tx, command_handler).await
    } else {
        drop((conn, clip_enabled, cmd_rx, offer_tx, command_handler));
        false
    };
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let available = {
        let _ = (conn, clip_enabled, cmd_rx, offer_tx, has_compositor, command_handler);
        false
    };
    ClipCoord {
        available,
        cmd_tx,
        offer_rx,
    }
}

/// Clipboard fetch-stream accept loop, fallback flavor (`design/clipboard-and-file-transfer.md`
/// §3.3, §4.2). When a backend is live the coordinator (spawned by [`start`]) owns `accept_bi` and
/// serves real host clipboard bytes. This is for the other case: the operator allowed the cap but
/// no backend bound (gamescope / older GNOME / a not-yet-implemented platform), so a stray or
/// hostile fetch stream is answered `CLIP_FETCH_UNAVAILABLE` instead of hanging. Exactly one
/// `accept_bi` consumer runs (this OR the coordinator). The control stream is the FIRST bi-stream
/// (already accepted at the handshake); later streams are clipboard fetches or command tasks.
/// The loop dies with the connection.
pub fn spawn_decline_loop(conn: quinn::Connection, command_handler: CommandHandler) {
    tokio::spawn(async move {
        use yunhuan_core::quic::{clipstream, commandstream, ClipFetchHdr, CLIP_FETCH_UNAVAILABLE};
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            tokio::spawn(async move {
                // Validate the stream header + request; a malformed/unknown stream is dropped.
                match clipstream::read_stream_header(&mut recv).await {
                    Ok(k) if k == clipstream::CLIP_STREAM_KIND_FETCH => {}
                    Ok(k) if k == commandstream::COMMAND_STREAM_KIND => {
                        command_handler(send, recv).await;
                        return;
                    }
                    _ => {
                        let _ = send.reset(clipstream::cancelled_code());
                        return;
                    }
                }
                if clipstream::read_fetch(&mut recv).await.is_err() {
                    return;
                }
                let _ = clipstream::write_fetch_hdr(
                    &mut send,
                    &ClipFetchHdr {
                        status: CLIP_FETCH_UNAVAILABLE,
                        total_size: 0,
                    },
                )
                .await;
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::policy_from;
    use yunhuan_core::quic::{CLIP_POLICY_FILES, CLIP_POLICY_TEXT};

    /// The default flipped ON: `YUNHUAN_CLIPBOARD` unset now means text-level sharing, and
    /// only an explicit off keeps the feature dark. The truthy/text mappings are unchanged.
    #[test]
    fn policy_defaults_on_at_text_level_unless_explicitly_off() {
        assert_eq!(policy_from(None), Some(CLIP_POLICY_TEXT), "unset → text");
        for off in ["", "0", "off", "false", " OFF "] {
            assert_eq!(policy_from(Some(off)), None, "{off:?} keeps the feature dark");
        }
        for text in ["text", "text-only", "no-files", "TEXT"] {
            assert_eq!(policy_from(Some(text)), Some(CLIP_POLICY_TEXT), "{text:?}");
        }
        for on in ["on", "1", "yes"] {
            assert_eq!(
                policy_from(Some(on)),
                Some(CLIP_POLICY_TEXT | CLIP_POLICY_FILES),
                "{on:?} permits text + files"
            );
        }
    }
}
