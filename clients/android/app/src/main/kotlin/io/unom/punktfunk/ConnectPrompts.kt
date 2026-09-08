package io.unom.punktfunk

import androidx.compose.runtime.Composable
import io.unom.punktfunk.kit.security.KnownHost

/**
 * Everything `ConnectScreen` puts ON TOP of the home. WireGuard-only build: the trust/pairing
 * ceremony, the parked "waiting for approval", the speed test, the wake wait and the
 * local-network rationale are all GONE (no LAN surface left) — what remains is the edit-host
 * form and the connect takeover.
 *
 * Only the state each prompt reads comes in; every action goes back out as a callback, because they
 * all end in the connect engine or in the host store, which the screen owns. Nothing in here
 * decides anything — it decides only what is visible.
 */
@Composable
internal fun ConnectPrompts(
    // ---- edit host ---------------------------------------------------------------------------
    editTarget: KnownHost?,
    profiles: List<StreamProfile>,
    onSaveHost: (KnownHost) -> Unit,
    onDismissEdit: () -> Unit,
    // ---- the connect takeover ----------------------------------------------------------------
    connectingHostName: String?,
    onCancelConnect: () -> Unit,
) {
    editTarget?.let { kh ->
        EditHostDialog(
            target = kh,
            suggestedMacs = emptyList(),
            profiles = profiles,
            onSave = onSaveHost,
            onDismiss = onDismissEdit,
        )
    }

    // Topmost: the full-screen connect takeover — instant "Connecting…" feedback on any dial.
    ConnectOverlay(
        connectingHostName = connectingHostName,
        onCancelConnect = onCancelConnect,
    )
}
