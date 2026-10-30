package io.unom.punktfunk

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import io.unom.punktfunk.models.PendingTrust

// The touch UI's prompts, each described once — a title, a list of [DialogAction]s (primary
// first) and a body — and drawn as a Material `AlertDialog`.
//
// History: these used to be drawn a second way, as the Compose console's glass card, and the two
// renderers drifted by hand until the descriptions were shared here. The Compose console is gone
// (the console is the Skia shell now — design/android-skia-console-port.md — and it draws its own
// pairing/trust screens), so only the touch renderer remains; the shared-description shape stays
// because it is the right shape regardless.

/** One button of a prompt. [primary] lifts it into the confirm slot; the rest lay out beside. */
class DialogAction(
    val label: String,
    val primary: Boolean = false,
    val enabled: Boolean = true,
    val onClick: () -> Unit,
)

/**
 * One prompt. [actions] is ordered PRIMARY FIRST — the first (or the one flagged primary) becomes
 * `confirmButton`, the rest lay out beside it.
 */
@Composable
fun PunktfunkDialog(
    title: String,
    onDismiss: () -> Unit,
    actions: List<DialogAction>,
    /**
     * False pins the prompt open against a stray tap outside it — for a dialog sitting over work
     * in flight, where a mis-tap would abandon it. Console-side there is no outside to tap, so
     * this only reaches the touch renderer.
     */
    dismissOnOutsideTap: Boolean = true,
    body: @Composable ColumnScope.() -> Unit,
) {
    val primary = actions.firstOrNull { it.primary } ?: actions.firstOrNull()
    val rest = actions.filter { it !== primary }
    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(dismissOnClickOutside = dismissOnOutsideTap),
        title = { Text(title) },
        text = { Column(verticalArrangement = Arrangement.spacedBy(10.dp)) { body() } },
        confirmButton = {
            primary?.let { a ->
                TextButton(onClick = a.onClick, enabled = a.enabled) { Text(a.label) }
            }
        },
        dismissButton = {
            if (rest.isNotEmpty()) {
                Row {
                    rest.forEach { a ->
                        TextButton(onClick = a.onClick, enabled = a.enabled) { Text(a.label) }
                    }
                }
            }
        },
    )
}

/** A prompt's body paragraph, dimmed to sit under the title. */
@Composable
private fun PromptText(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

/** First connection to a host that advertised pair=optional: offer TOFU, but pitch PIN pairing. */
@Composable
fun TrustNewHostPrompt(
    pt: PendingTrust,
    onTrust: () -> Unit,
    onPairInstead: () -> Unit,
    onDismiss: () -> Unit,
) {
    PunktfunkDialog(
        title = "信任这台主机？",
        onDismiss = onDismiss,
        actions = listOf(
            DialogAction("信任（TOFU）", primary = true, onClick = onTrust),
            DialogAction("使用 PIN 配对…", onClick = onPairInstead),
            DialogAction("取消", onClick = onDismiss),
        ),
    ) {
        PromptText("首次连接 ${pt.host}:${pt.port}。")
        pt.advertisedFp?.let { PromptText("指纹 ${it.take(16)}…") }
        PromptText(
            "该主机允许首次使用即信任（TOFU），但这无法区分冒名者与真实主机。使用 PIN 配对" +
                "更安全——它能同时验证双方。",
        )
    }
}

/** The pinned fingerprint no longer matches — force re-pairing (never a silent re-trust). */
@Composable
fun FingerprintChangedPrompt(
    pt: PendingTrust,
    onRepair: () -> Unit,
    onDismiss: () -> Unit,
) {
    PunktfunkDialog(
        title = "主机身份已变更",
        onDismiss = onDismiss,
        actions = listOf(
            DialogAction("重新配对", primary = true, onClick = onRepair),
            DialogAction("取消", onClick = onDismiss),
        ),
    ) {
        PromptText(
            "为 ${pt.host} 保存的指纹与其现在广播的指纹不一致。可能是主机重装——也可能是" +
                "冒名者。请使用主机显示的 PIN 重新配对后再继续。",
        )
    }
}

/**
 * A fresh pair=required (or manual/unknown-policy) host: offer the two ways in. "Request access" is
 * the no-PIN path — connect and wait for the operator to click Approve in the host's console;
 * "Use a PIN…" switches to the SPAKE2 ceremony.
 */
@Composable
fun RequestAccessPrompt(
    pt: PendingTrust,
    onRequestAccess: () -> Unit,
    onUsePin: () -> Unit,
    onDismiss: () -> Unit,
) {
    PunktfunkDialog(
        title = "需要配对",
        onDismiss = onDismiss,
        actions = listOf(
            DialogAction("申请访问", primary = true, onClick = onRequestAccess),
            DialogAction("使用 PIN…", onClick = onUsePin),
            DialogAction("取消", onClick = onDismiss),
        ),
    ) {
        PromptText("${pt.host}:${pt.port} 要求先配对才能串流。")
        PromptText(
            "可申请访问并在主机控制台（或网页界面）批准本设备——无需 PIN。也可以输入主机显示的" +
                " 4 位 PIN 进行配对。",
        )
    }
}

/**
 * The no-PIN "request access" wait: the connect is parked on the host until the operator approves
 * this device. Cancel returns the UI immediately — the caller trips the per-attempt flag so a late
 * approval is torn down silently (see ConnectScreen.requestAccess) and resumes discovery.
 *
 * Outside taps are ignored: a connect is parked on the host, and a stray tap beside the card is not
 * a decision to abandon it.
 */
@Composable
fun AwaitingApprovalPrompt(hostLabel: String, onCancel: () -> Unit) {
    PunktfunkDialog(
        title = "等待批准",
        onDismiss = onCancel,
        actions = listOf(DialogAction("取消", primary = true, onClick = onCancel)),
        dismissOnOutsideTap = false,
    ) {
        // MUST be the name the connect actually knocked with (`HostConnect`), or this sends the
        // user looking for a row the console does not show.
        val label = deviceName(LocalContext.current)
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            CircularProgressIndicator(
                modifier = Modifier.size(20.dp),
                strokeWidth = 2.dp,
                color = MaterialTheme.colorScheme.primary,
            )
            Text(
                "请在 $hostLabel 上批准本设备。",
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
        PromptText(
            "打开主机的控制台（或网页界面），批准“$label”。批准后会自动连接——无需 PIN。",
        )
    }
}

/**
 * Android 17+ Local Network Protection rationale: ACCESS_LOCAL_NETWORK was denied, so discovery and
 * every connect are dead — offer the system prompt again and a settings deep link (a permanently-
 * denied request returns instantly without ever showing the prompt, so "Allow" alone isn't enough).
 */
@Composable
fun LocalNetworkPrompt(
    onAllow: () -> Unit,
    onSettings: () -> Unit,
    onDismiss: () -> Unit,
) {
    PunktfunkDialog(
        title = "允许本地网络访问",
        onDismiss = onDismiss,
        actions = listOf(
            DialogAction("允许", primary = true, onClick = onAllow),
            DialogAction("打开设置", onClick = onSettings),
            DialogAction("暂不", onClick = onDismiss),
        ),
    ) {
        PromptText(
            "安卓阻止电鳗云电脑与局域网设备通信，授权之前无法发现或连接任何主机。",
        )
        PromptText(
            "如果允许后没有弹出授权框，请在系统设置中为电鳗云电脑开启“附近的设备”权限。",
        )
    }
}

/**
 * The link measurement and what to do with the result. A TV box on a powerline adapter is exactly
 * the machine whose link is worth measuring, so this belongs on the couch surface too — and so
 * does [speedTestTargetNote], which the console used to omit, leaving a console user to guess
 * which layer Apply would write to.
 */
@Composable
fun SpeedTestPrompt(
    hostName: String,
    target: SpeedTestTarget,
    phase: SpeedTestPhase,
    onApply: (toProfile: Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    val done = phase as? SpeedTestPhase.Done
    PunktfunkDialog(
        title = "网络测速",
        onDismiss = onDismiss,
        // Measuring bursts traffic for two seconds; a tap outside must not abandon it midway.
        dismissOnOutsideTap = phase !is SpeedTestPhase.Measuring,
        actions = buildList {
            if (done != null) {
                add(
                    DialogAction(
                        when (target) {
                            SpeedTestTarget.Global -> "应用"
                            is SpeedTestTarget.Profile -> "应用到“${target.profile.name}”"
                            is SpeedTestTarget.Ask -> "设置到“${target.profile.name}”"
                        },
                        primary = true,
                    ) { onApply(true) },
                )
                if (target is SpeedTestTarget.Ask) {
                    add(DialogAction("设为默认") { onApply(false) })
                }
            }
            add(DialogAction("关闭", primary = done == null, onClick = onDismiss))
        },
    ) {
        PromptText(hostName)
        when (phase) {
            SpeedTestPhase.Connecting -> PromptText("正在连接…")
            SpeedTestPhase.Measuring ->
                PromptText(
                    "正在测速——主机将持续两秒发送测试流量。",
                )
            is SpeedTestPhase.Failed -> Text(
                phase.message,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
            is SpeedTestPhase.Done -> {
                Text(
                    "实测 %.0f Mbit/s · 丢包 %.1f %%".format(phase.measuredMbps, phase.lossPct),
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                PromptText(
                    "建议码率：%.0f Mbit/s".format(phase.recommendedMbps),
                )
                PromptText(speedTestTargetNote(target))
            }
        }
    }
}

/** One line saying which layer an Apply will write to, and why that one. */
private fun speedTestTargetNote(target: SpeedTestTarget): String = when (target) {
    SpeedTestTarget.Global ->
        "该主机使用默认设置，码率将写入默认设置。"
    is SpeedTestTarget.Profile ->
        "该主机以“${target.profile.name}”串流，该方案自带码率——实际读取的就是这个覆盖值。"
    is SpeedTestTarget.Ask ->
        "该主机以“${target.profile.name}”串流，当前继承默认码率。设置到方案中只影响该主机的" +
            "此方案；设为默认则影响所有继承默认值的配置。"
}
