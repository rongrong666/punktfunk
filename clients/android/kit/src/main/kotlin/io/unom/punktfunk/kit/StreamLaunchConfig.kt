package io.unom.punktfunk.kit

import java.io.Serializable

data class StreamLaunchConfig(
    val wgServer: String,
    val wgServerPub: String,
    val wgClientKey: String,
    val deviceName: String? = null,
    val width: Int = 0,
    val height: Int = 0,
    val refreshHz: Int = 0,
    val bitrateKbps: Int = 40_000,
    val renderScale: Double = 1.0,
    val codec: String = "hevc",
    val hdrEnabled: Boolean = false,
    val statsEnabled: Boolean = false,
    val clipboardSync: Boolean = true,
    val mouseMode: String = "desktop",
    val presentPriority: String = "latency",
    val smoothBuffer: Int = 0,
    val audioChannels: Int = 2,
    val micEnabled: Boolean = false,
    val gamepadForwarding: Boolean = true,
    val lowLatencyMode: Boolean = true,
) : Serializable {
    fun validationError(): String? = when {
        wgServer.isBlank() -> "wgServer 不能为空"
        wgServerPub.isBlank() -> "wgServerPub 不能为空"
        wgClientKey.isBlank() -> "wgClientKey 不能为空"
        bitrateKbps <= 0 -> "bitrateKbps 必须大于 0"
        renderScale <= 0.0 -> "renderScale 必须大于 0"
        codec !in setOf("auto", "h264", "hevc", "av1") -> "不支持的 codec: $codec"
        mouseMode !in setOf("desktop", "capture") -> "不支持的 mouseMode: $mouseMode"
        presentPriority !in setOf("latency", "smooth") -> "不支持的 presentPriority: $presentPriority"
        smoothBuffer !in 0..3 -> "smoothBuffer 必须在 0..3"
        audioChannels !in setOf(2, 6, 8) -> "audioChannels 只支持 2/6/8"
        else -> null
    }

    fun endpoint(): Pair<String, Int> {
        val bracket = wgServer.lastIndexOf(']')
        if (wgServer.startsWith('[') && bracket > 0 && wgServer.getOrNull(bracket + 1) == ':') {
            val port = wgServer.substring(bracket + 2).toIntOrNull()
            if (port in 1..65535) return wgServer.substring(1, bracket) to port!!
        }
        val colon = wgServer.lastIndexOf(':')
        require(colon > 0) { "wgServer 必须是 host:port" }
        val port = wgServer.substring(colon + 1).toIntOrNull()
        require(port != null && port in 1..65535) { "wgServer 端口无效" }
        return wgServer.substring(0, colon) to port
    }
}
