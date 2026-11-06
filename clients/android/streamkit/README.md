# streamkit · k3 安卓集成

`streamkit-release.aar` 将现有 WG 隧道、QUIC 串流、解码、音频和输入封装为一个 `StreamActivity`。Activity 仅当前 App 内部可启动（`exported=false`），无需安装第二个 APK。

## 1. 引入 AAR

将 AAR 放到 k3 App 的 `app/libs/streamkit-release.aar`：

```kotlin
dependencies {
    implementation(files("libs/streamkit-release.aar"))

    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    val composeBom = platform("androidx.compose:compose-bom:2026.05.01")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.19.0")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.10.0")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("io.coil-kt:coil-compose:2.7.0")
    implementation("dev.chrisbanes.haze:haze:1.6.0")
}
```

宿主 App 需要 `minSdk >= 28`、`compileSdk >= 37`、JDK 21，并启用 Compose。AAR 已含 arm64-v8a、armeabi-v7a、x86_64 原生库，权限声明会由 Android Manifest Merger 合并。

如果 k3 使用源码集成，可将本仓库的 `:streamkit` 模块放入其 Gradle 构建，然后使用 `implementation(project(":streamkit"))`，无需手工维护上面的依赖列表。

## 2. 启动串流

```kotlin
import io.unom.punktfunk.kit.StreamLaunchConfig
import io.unom.punktfunk.streamkit.StreamActivity

val config = StreamLaunchConfig(
    wgServer = "36.147.33.114:16001",
    wgServerPub = "<host 当前 WG 公钥>",
    wgClientKey = "<中台分配给该用户的 WG 私钥>",
    bitrateKbps = 40_000,
    codec = "hevc",
    hdrEnabled = false,
)
startActivity(StreamActivity.createIntent(this, config))
```

`wgServer` 必须是 `host:port`，IPv6 使用 `[addr]:port`。三个 WG 字段均为必填；每次连接使用中台下发的最新值，不需要使用本地已保存的主机记录。

私钥仅用于当前连接，不写日志。不要将启动参数放到对外公开的 URL 或 exported Activity 中。

## 3. 配置选项（与 PC 对应）

k3 的配置页保存这些字段，每次启动时构造新的 `StreamLaunchConfig`。不需要改动 AAR 内部设置，也不依赖原 App 的 SharedPreferences。

| 配置 | 字段 / 默认值 | 说明 |
|---|---|---|
| 全屏开始串流 | 无需字段 | `StreamActivity` 默认全屏、隐藏系统栏 |
| 统计浮层 | `statsEnabled = false` | 开为紧凑模式，关为不显示 |
| 分辨率 | `width = 0, height = 0` | 0 表示跟随设备原生模式；也可显式传 1920×1080 |
| 刷新率 | `refreshHz = 0` | 0 表示原生；60/90/120/144 为请求值 |
| 渲染比例 | `renderScale = 1.0` | 1.0 为原生，0.5/0.75 等降低渲染分辨率 |
| 码率 | `bitrateKbps = 40_000` | 40 Mbps |
| 视频编码器 | `codec = "hevc"` | 支持 `auto`、`h264`、`hevc`、`av1`；实际仍受设备解码能力限制 |
| HDR | `hdrEnabled = false` | 仅在配置开启且屏幕支持 HDR 时启用 |
| 鼠标输入 | `mouseMode = "desktop"` | 游戏需要锁定鼠标时用 `capture` |
| 优先策略 | `presentPriority = "latency"` | 最低延迟；平滑模式用 `smooth` |
| 平滑缓冲 | `smoothBuffer = 0` | 0 自动，1–3 帧，仅平滑模式使用 |
| 音频声道 | `audioChannels = 2` | 支持 2/6/8 |
| 麦克风 | `micEnabled = false` | 开启后仍需 Android 录音运行时权限 |
| 剪贴板 | `clipboardSync = true` | 是否同步文本剪贴板 |
| 手柄转发 | `gamepadForwarding = true` | 是否转发本机手柄 |
| 低延迟管线 | `lowLatencyMode = true` | 安卓解码/传输低延迟优化总开关 |

PC 特有选项的处理：

- **视频解码器**：安卓固定由 MediaCodec 自动选择，不暴露 FFmpeg/Vulkan 等 PC 选项。
- **V-Sync、跟随可变刷新率**：由 Android SurfaceFlinger 和显示模式管理，没有独立开关。
- **全色度**：由当前编解码与设备能力协商，不提供人工开关。
- **主机合成器**：默认自动，不需要 k3 额外配置。

扩展示例：

```kotlin
val config = StreamLaunchConfig(
    wgServer = device.wgServer,
    wgServerPub = device.publicKey,
    wgClientKey = user.wgPrivateKey,
    width = 0,
    height = 0,
    refreshHz = 0,
    bitrateKbps = 40_000,
    renderScale = 1.0,
    codec = "hevc",
    hdrEnabled = false,
    statsEnabled = false,
    mouseMode = "desktop",
    presentPriority = "latency",
    clipboardSync = true,
    gamepadForwarding = true,
)
```

## 4. 接收状态

```kotlin
import io.unom.punktfunk.kit.StreamKit
import io.unom.punktfunk.kit.StreamState

val removeListener = StreamKit.addListener { event ->
    when (event.state) {
        StreamState.CONNECTING -> showConnecting()
        StreamState.READY -> showStreaming()
        StreamState.ENDED -> showEnded(event.reason)
        StreamState.ERROR -> showError(event.reason)
    }
}
```

在宿主页面销毁时调用 `removeListener()`。`ENDED` 的 `reason` 是 `SessionEndReason` 的枚举名；`ERROR` 的 `reason` 是可展示的错误文本。

- 用户返回、断开或 App 进入后台时，Activity 会结束并释放当前会话。
- 当前版本是单会话模型，不包含屏幕墙、多路群控或命令输入界面。
- AAR 不需要签名；最终 APK/AAB 使用 k3 自己的 Release 签名即可。

## 5. 全屏与“画面缩在左上角”修正

新版 AAR 在 `surfaceCreated` 和每次 `surfaceChanged` 时，将 SurfaceView 的实际显示尺寸传给原生渲染层；后续帧会按新尺寸输出，不再沿用旧的 buffer 尺寸。

k3 侧只需：

- 使用新版 AAR，不自行嵌套一个固定尺寸的 SurfaceView。
- `width/height/refreshHz` 使用 0 表示原生，不要为了消除黑边而拉伸画面。
- 串流按原始宽高比居中，剩余区域为黑边；这是保持正确比例和输入坐标的预期行为。
- 若设备仍异常，抓取 logcat 中的 `asc: layer created, dest …` 和 `asc: destination resized …`，这两项用于确认原生层实际收到的显示尺寸。

## 6. 屏幕虚拟手柄与鼠标键

新版 AAR 自带触屏控制层，k3 不需要单独实现或传入开关：

- **浮球**：可拖动；点按展开/收起虚拟手柄，长按拉起手机输入法键盘。
- **虚拟手柄**：双摇杆、方向键、A/B/X/Y、LB/RB、LT/RT、开始和选择键。
- **鼠标左右键**：手柄收起时显示在右下角；展开手柄后自动隐藏，避免遮挡游戏按键。
- 虚拟手柄使用独立的手柄槽位，与实体手柄并存；收起或退出串流时释放按键和槽位。

k3 验收时应覆盖：浮球拖动、点按、长按键盘、摇杆多方向输入、游戏按键按下/松开、鼠标左右键，以及实体手柄与虚拟手柄同时使用。

## 7. 构建与验收

在本仓库 `clients/android` 下：

```bash
gradlew.bat :streamkit:assembleRelease :kit:testDebugUnitTest
```

产物：`streamkit/build/outputs/aar/streamkit-release.aar`。

k3 验收重点：

1. 点击设备后进入 Activity，WG + QUIC 连接成功并出画面。
2. 触摸、键盘、音频和手柄正常。
3. 中台更换 WG 私钥后，下次启动使用新值，不读旧主机记录。
4. 返回键、断线和后台切换均能释放会话并触发回调。
5. 宿主页面销毁后不再收到事件，避免监听器泄漏。
6. 分辨率、码率、编码器等配置在下次启动时生效；配置值无需依赖原 App 的本地设置。
7. 串流画面按宽高比全屏居中，旋转或窗口尺寸变化后不会缩在左上角。
