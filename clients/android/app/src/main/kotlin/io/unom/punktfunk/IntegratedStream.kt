package io.unom.punktfunk

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import io.unom.punktfunk.kit.NativeBridge
import io.unom.punktfunk.kit.StreamKit
import io.unom.punktfunk.kit.StreamLaunchConfig
import io.unom.punktfunk.kit.StreamState
import io.unom.punktfunk.kit.security.IdentityStore
import io.unom.punktfunk.kit.security.obtainIdentity
import io.unom.punktfunk.models.ActiveSession
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive

@Composable
fun IntegratedStream(config: StreamLaunchConfig) {
    val context = LocalContext.current
    val activity = context as? MainActivity
    var session by remember(config) { mutableStateOf<ActiveSession?>(null) }
    var error by remember(config) { mutableStateOf<String?>(null) }

    LaunchedEffect(config) {
        config.validationError()?.let {
            error = it
            StreamKit.emit(StreamState.ERROR, it)
            return@LaunchedEffect
        }
        StreamKit.emit(StreamState.CONNECTING)
        val settings = Settings(
            width = config.width,
            height = config.height,
            hz = config.refreshHz,
            bitrateKbps = config.bitrateKbps,
            renderScale = config.renderScale,
            hdrEnabled = config.hdrEnabled,
            codec = config.codec,
            statsVerbosity = if (config.statsEnabled) StatsVerbosity.COMPACT else StatsVerbosity.OFF,
            mouseMode = if (config.mouseMode == "capture") MouseMode.CAPTURE else MouseMode.DESKTOP,
            presentPriority = config.presentPriority,
            smoothBuffer = config.smoothBuffer,
            audioChannels = config.audioChannels,
            micEnabled = config.micEnabled,
            gamepadForwarding = config.gamepadForwarding,
            lowLatencyMode = config.lowLatencyMode,
        )
        val handle = try {
            val identity = obtainIdentity(IdentityStore(context))
            val (host, port) = config.endpoint()
            connectToHost(
                context = context,
                settings = settings,
                identity = identity,
                host = host,
                port = port,
                pinHex = "",
                launch = null,
                wgServerPub = config.wgServerPub,
                wgClientKey = config.wgClientKey,
            )
        } catch (e: Exception) {
            val message = e.message ?: e.javaClass.simpleName
            error = message
            StreamKit.emit(StreamState.ERROR, message)
            0L
        }
        if (handle == 0L) {
            if (error == null) {
                val message = ConnectErrors.connectMessage(
                    NativeBridge.nativeTakeLastError(), requestAccess = false,
                )
                error = message
                StreamKit.emit(StreamState.ERROR, message)
            }
            return@LaunchedEffect
        }
        if (!currentCoroutineContext().isActive) {
            NativeBridge.nativeClose(handle)
            return@LaunchedEffect
        }
        session = ActiveSession(handle, settings, clipboardSync = config.clipboardSync)
        StreamKit.emit(StreamState.READY)
    }

    session?.let { active ->
        StreamScreen(active) { reason ->
            StreamKit.emit(StreamState.ENDED, reason.name)
            activity?.finish()
        }
    } ?: Column(
        modifier = Modifier.fillMaxSize(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        if (error == null) {
            CircularProgressIndicator()
            Text("正在连接云电脑")
        } else {
            Text(error ?: "")
            Button(onClick = { activity?.finish() }) { Text("返回") }
        }
    }
}
