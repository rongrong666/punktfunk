package io.unom.punktfunk

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import io.unom.punktfunk.kit.NativeBridge
import io.unom.punktfunk.kit.security.ClientIdentity
import io.unom.punktfunk.kit.security.KnownHost
import io.unom.punktfunk.kit.security.KnownHostStore
import io.unom.punktfunk.models.PendingTrust
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The "Add host" bottom sheet: optional name + address + port, then connect at [modeLabel]. Field
 * state stays hoisted in ConnectScreen so a dismissed sheet keeps its half-typed values.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun AddHostSheet(
    hostName: String,
    onHostNameChange: (String) -> Unit,
    host: String,
    onHostChange: (String) -> Unit,
    port: String,
    onPortChange: (String) -> Unit,
    wgPub: String,
    onWgPubChange: (String) -> Unit,
    connecting: Boolean,
    modeLabel: String,
    onDismiss: () -> Unit,
    onConnect: (host: String, port: Int, name: String, wgPub: String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState()
    // This device's own WG public key, shown here (same block as EditHostDialog) because adding a
    // host is exactly when the user needs to hand it to the host admin — minted on first read and
    // stable afterwards, so showing it can't surprise-rotate it.
    val context = LocalContext.current
    val clipboardManager = LocalClipboardManager.current
    val wgClientPub = remember {
        runCatching { NativeBridge.nativeWgClientPubkey(context.filesDir.absolutePath) }
            .getOrDefault("")
    }
    var wgCopied by remember { mutableStateOf(false) }
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp)
                .padding(bottom = 32.dp),
        ) {
            Text("添加主机", style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(4.dp))
            Text(
                "输入主机地址。首次连接时需要输入主机上显示的 PIN 完成配对。",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(20.dp))
            OutlinedTextField(
                value = hostName,
                onValueChange = onHostNameChange,
                label = { Text("名称（可选）") },
                placeholder = { Text("例如：客厅电脑") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(16.dp))
            OutlinedTextField(
                value = host,
                onValueChange = onHostChange,
                label = { Text("主机地址") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(16.dp))
            OutlinedTextField(
                value = port,
                onValueChange = { v -> onPortChange(v.filter { it.isDigit() }.take(5)) },
                label = { Text("端口") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(16.dp))
            // WireGuard is the ONLY connect path: the gate's public key is required. The port
            // above is the WireGuard port.
            OutlinedTextField(
                value = wgPub,
                onValueChange = onWgPubChange,
                label = { Text("WireGuard 服务器公钥（必填）") },
                placeholder = { Text("主机端 host.key.pub 的内容") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            if (wgClientPub.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("本机的 WireGuard 公钥", style = MaterialTheme.typography.bodyLarge)
                        Text(
                            "将其添加到主机的 WireGuard 对等列表",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    TextButton(onClick = {
                        clipboardManager.setText(AnnotatedString(wgClientPub))
                        wgCopied = true
                    }) { Text(if (wgCopied) "已复制" else "复制") }
                }
            }
            Spacer(Modifier.height(20.dp))
            Button(
                enabled = !connecting && host.isNotBlank() && port.isNotBlank() && wgPub.isNotBlank(),
                onClick = {
                    val h = host.trim()
                    val p = port.toIntOrNull() ?: 9777
                    val n = hostName
                    val w = wgPub.trim()
                    scope.launch { sheetState.hide() }.invokeOnCompletion {
                        onDismiss()
                        onConnect(h, p, n, w)
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("连接（$modeLabel）") }
        }
    }
}

/**
 * The SPAKE2 PIN ceremony dialog. Runs [NativeBridge.nativePair] off the UI thread itself (the
 * pin/name/error state is dialog-local); on success hands the host's verified fingerprint to
 * [onPaired], which saves + connects. Dismissal is blocked while a pair attempt is in flight.
 */
@Composable
internal fun PairPinDialog(
    pt: PendingTrust,
    identity: ClientIdentity?,
    onPaired: (fpHex: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var pin by remember(pt) { mutableStateOf("") }
    val context = LocalContext.current
    var name by remember(pt) { mutableStateOf(deviceName(context)) }
    var pairing by remember(pt) { mutableStateOf(false) }
    var err by remember(pt) { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = { if (!pairing) onDismiss() },
        title = { Text("输入 PIN 配对") },
        text = {
            Column {
                Text("输入主机上显示的 4 位 PIN。")
                OutlinedTextField(
                    value = pin,
                    onValueChange = { v -> pin = v.filter { it.isDigit() }.take(4) },
                    label = { Text("PIN") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                )
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("本机名称") },
                    singleLine = true,
                )
                err?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !pairing && pin.length == 4 && identity != null,
                onClick = {
                    val id = identity
                    if (id != null) {
                        pairing = true
                        err = null
                        scope.launch {
                            val fp = withContext(Dispatchers.IO) {
                                // WG-only host: bring the tunnel up first and pair through its
                                // loopback listener — the record the key lives on may not exist
                                // yet, so it rides the PendingTrust. A start failure reads as ""
                                // with the "wg" last-error token, rendered by pairMessage below.
                                val dial = wgDialTarget(
                                    context, pt.host, pt.port,
                                    pt.wgServerPub.takeIf { it.isNotEmpty() },
                                ) ?: return@withContext ""
                                val result = NativeBridge.nativePair(
                                    dial.host, dial.port, id.certPem, id.privateKeyPem, pin, name,
                                )
                                if (dial.tunnelUp) NativeBridge.nativeWgStop()
                                result
                            }
                            pairing = false
                            if (fp.isNotEmpty()) {
                                onPaired(fp) // verified host fp — caller saves + connects
                            } else {
                                // Cause-specific: wrong PIN vs not-armed vs unreachable.
                                err = ConnectErrors.pairMessage(NativeBridge.nativeTakeLastError())
                            }
                        }
                    }
                },
            ) { Text(if (pairing) "正在配对…" else "配对") }
        },
        dismissButton = {
            TextButton(enabled = !pairing, onClick = onDismiss) { Text("取消") }
        },
    )
}

/**
 * Edit a saved host: name, address, port, the Wake-on-LAN MAC, and the per-host settings the record
 * owns — shared clipboard (a trust decision about THIS machine, so it was never really a global).
 * The MAC is auto-learned from the host's mDNS advert while it's online, but this is where you can
 * enter or correct it (e.g. to wake a host you've only ever reached by address). [suggestedMacs]
 * prefills the field from the live advert when nothing's been learned yet. Keyed by the host so
 * reopening resets the fields. Mirrors the Apple client's edit form.
 */
@Composable
internal fun EditHostDialog(
    target: KnownHost,
    suggestedMacs: List<String>,
    profiles: List<StreamProfile>,
    onSave: (KnownHost) -> Unit,
    onDismiss: () -> Unit,
) {
    var name by remember(target) { mutableStateOf(target.name) }
    var address by remember(target) { mutableStateOf(target.address) }
    var port by remember(target) { mutableStateOf(target.port.toString()) }
    var mac by remember(target) {
        mutableStateOf(target.mac.ifEmpty { suggestedMacs }.joinToString(", "))
    }
    var clipboard by remember(target) { mutableStateOf(target.clipboardSync) }
    var wgPub by remember(target) { mutableStateOf(target.wgServerPub) }
    // This device's own WG public key, for the user to add to the host's peer list — minted on
    // first read and stable afterwards, so showing it here can't surprise-rotate it.
    val context = LocalContext.current
    val clipboardManager = LocalClipboardManager.current
    val wgClientPub = remember(target) {
        runCatching { NativeBridge.nativeWgClientPubkey(context.filesDir.absolutePath) }
            .getOrDefault("")
    }
    var wgCopied by remember(target) { mutableStateOf(false) }
    // A binding whose profile was deleted reads as "Default settings" (which is what it already
    // resolves to) and is cleaned off the record on the next save — never an error state.
    var boundId by remember(target, profiles) {
        mutableStateOf(target.profileId?.takeIf { id -> profiles.any { it.id == id } })
    }
    var pins by remember(target) { mutableStateOf(target.pinnedProfileIds) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("编辑主机") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("名称") },
                    placeholder = { Text(target.address) },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = address,
                    onValueChange = { address = it },
                    label = { Text("地址") },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = port,
                    onValueChange = { v -> port = v.filter { it.isDigit() }.take(5) },
                    label = { Text("端口") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                )
                OutlinedTextField(
                    value = mac,
                    onValueChange = { mac = it },
                    label = { Text("网络唤醒 MAC") },
                    placeholder = { Text("发现主机后自动填充") },
                    singleLine = true,
                )
                // WireGuard is the only connect path: the gate's public key is required (the
                // address/port above name the WG gate).
                OutlinedTextField(
                    value = wgPub,
                    onValueChange = { wgPub = it },
                    label = { Text("WireGuard 服务器公钥（必填）") },
                    placeholder = { Text("主机端 host.key.pub 的内容") },
                    singleLine = true,
                )
                if (wgClientPub.isNotEmpty()) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("本机的 WireGuard 公钥", style = MaterialTheme.typography.bodyLarge)
                            Text(
                                "将其添加到主机的 WireGuard 对等列表",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        TextButton(onClick = {
                            clipboardManager.setText(AnnotatedString(wgClientPub))
                            wgCopied = true
                        }) { Text(if (wgCopied) "已复制" else "复制") }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("共享剪贴板", style = MaterialTheme.typography.bodyLarge)
                        Text(
                            "在此复制的文本可粘贴到该主机，反之亦然",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(checked = clipboard, onCheckedChange = { clipboard = it })
                }
                if (profiles.isNotEmpty()) {
                    HostProfileBinding(
                        profiles = profiles,
                        boundId = boundId,
                        onBind = { boundId = it },
                        pins = pins,
                        onTogglePin = { id ->
                            pins = if (id in pins) pins - id else pins + id
                        },
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = address.isNotBlank() && wgPub.isNotBlank(),
                onClick = {
                    onSave(
                        target.copy(
                            name = name.trim().ifEmpty { target.address },
                            address = address.trim(),
                            port = port.toIntOrNull() ?: target.port,
                            mac = KnownHostStore.parseMacs(mac),
                            clipboardSync = clipboard,
                            profileId = boundId,
                            pinnedProfileIds = pins,
                            wgServerPub = wgPub.trim(),
                        ),
                    )
                },
            ) { Text("保存") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        },
    )
}
