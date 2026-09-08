package io.unom.punktfunk

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.foundation.layout.size
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties

/**
 * Which phase of the connect flow to draw — the pure view model [ConnectOverlay] resolves from the
 * live dial state, so [ConnectModal] can render (and be screenshot-tested) statelessly.
 *
 * WireGuard-only build: the Waking phases went away with WoL (a magic packet is LAN-only) — the
 * dial is the whole flow.
 */
internal sealed interface ConnectPhase {
    val hostName: String

    /** The dial is in flight (shown the instant a host is picked). */
    data class Connecting(override val hostName: String) : ConnectPhase
}

/** Per-phase copy. */
private data class ConnectCopy(
    val title: String,
    val subtitle: String,
    val cancelLabel: String,
)

private fun connectCopy(phase: ConnectPhase): ConnectCopy = when (phase) {
    is ConnectPhase.Connecting -> ConnectCopy(
        "正在连接 ${phase.hostName}", "正在建立安全连接…", "取消",
    )
}

/**
 * The "getting you connected" feedback: shown the instant a host is picked, so a host that takes a
 * beat to answer no longer looks like nothing happened.
 *
 * Presentation is mode-aware (mirrors the Apple client): in the **console / gamepad** UI the shell
 * draws its own takeover; in the **default touch** UI it's a Material [ConnectModal] over the host
 * grid, matching the app's other dialogs.
 */
@Composable
fun ConnectOverlay(
    connectingHostName: String?,
    onCancelConnect: () -> Unit,
) {
    val phase = when {
        connectingHostName != null -> ConnectPhase.Connecting(connectingHostName)
        else -> return
    }

    // System Back / pad B (remapped) cancels the dial in flight.
    ConnectModal(phase = phase, onCancel = onCancelConnect)
}

/**
 * The default-UI presentation: a Material dialog over the host grid, matching the app's other touch
 * dialogs. A spinner sits above the title; the scrim is inert so a stray tap can't drop a connect in
 * flight — only the button or system Back cancel.
 */
@Composable
internal fun ConnectModal(
    phase: ConnectPhase,
    onCancel: () -> Unit,
) {
    val copy = connectCopy(phase)
    AlertDialog(
        onDismissRequest = onCancel,
        properties = DialogProperties(dismissOnClickOutside = false),
        icon = {
            CircularProgressIndicator(modifier = Modifier.size(28.dp), strokeWidth = 3.dp)
        },
        title = { Text(copy.title, textAlign = TextAlign.Center) },
        text = {
            Text(copy.subtitle, textAlign = TextAlign.Center)
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onCancel) { Text(copy.cancelLabel) }
        },
    )
}
