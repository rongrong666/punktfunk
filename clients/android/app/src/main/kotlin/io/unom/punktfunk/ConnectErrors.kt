package io.unom.punktfunk

import io.unom.punktfunk.kit.NativeBridge

/**
 * Cause-specific user-facing messages for failed pair/connect attempts, keyed on the stable
 * machine token from [NativeBridge.nativeTakeLastError]. One vocabulary for both the PIN
 * ceremony and the request-access (delegated approval) path, so a dead network path is never
 * reported as "wrong PIN" and an operator denial is never reported as a timeout — the exact
 * collapse behind more than one support thread.
 */
object ConnectErrors {
    /** Message for a failed SPAKE2 PIN ceremony ([NativeBridge.nativePair] returned `""`). */
    fun pairMessage(token: String): String = when (token) {
        "crypto" -> "PIN 错误——请核对主机“配对”页上显示的 PIN 后重试。"
        else -> shared(token) ?: transport(token)
    }

    /**
     * Message for a failed connect / request-access ([NativeBridge.nativeConnect] returned `0`).
     * [requestAccess] tunes the fallback wording for the delegated-approval path.
     */
    fun connectMessage(token: String, requestAccess: Boolean): String =
        shared(token) ?: when (token) {
            "crypto" ->
                "主机身份与已保存的指纹不一致——请删除该主机后重新添加。"
            "timeout", "io", "" ->
                if (requestAccess) {
                    "请求未到达主机，或无人及时批准——请检查网络路径与主机的控制台。"
                } else {
                    transport(token)
                }
            else -> "连接失败——请检查主机地址/端口和 logcat。"
        }

    /** The host's typed rejection reasons — identical wording across every punktfunk client. */
    private fun shared(token: String): String? = when (token) {
        "not-armed" ->
            "主机未开启配对——请在主机的“配对”页开启配对后重试。"
        "bound-other" ->
            "主机的配对窗口绑定的是另一台设备——请改为绑定本机。"
        "rate-limited" -> "配对尝试过于频繁——请稍等几秒后重试。"
        "identity-required" ->
            "该主机要求配对——请先配对本设备（PIN 或申请访问）。"
        "denied" -> "主机拒绝了本设备的请求。"
        "approval-timeout" ->
            "主机上无人及时批准请求——请在主机控制台或网页界面批准本设备后重新申请访问。"
        "superseded" ->
            "本设备发起了更新的请求，已取代此请求——请在主机上批准最新的一条。"
        "wire-version" -> "客户端与主机版本不一致——请将两端更新到同一版本。"
        "busy" -> "主机正忙于另一个会话。"
        "access-expired" ->
            "您对该主机的访问权限已过期——请主机所有者重新授权。"
        "launch-not-permitted" ->
            "本设备的权限不包含启动游戏——请连接桌面，或联系主机所有者。"
        // Not a host rejection: the local WireGuard relay never came up, so nothing was dialed.
        "wg" ->
            "无法启动 WireGuard 隧道——请检查服务器公钥，以及主机的 WireGuard 端口是否可达" +
                "（详见 logcat）。"
        else -> null
    }

    /** Transport-level causes (nothing typed arrived from the host). */
    private fun transport(token: String): String = when (token) {
        "timeout" ->
            "主机未响应——请检查公网地址与端口可达（路由器/防火墙放行该 UDP 端口），" +
                "以及 WireGuard 配置无误。"
        "io" ->
            "无法连接主机——请检查公网地址与端口可达（路由器/防火墙放行该 UDP 端口），" +
                "以及 WireGuard 配置无误。"
        else -> "配对失败——主机未响应或关闭了连接（详见 logcat）。"
    }
}
