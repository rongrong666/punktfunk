package io.unom.punktfunk

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import io.unom.punktfunk.kit.Gamepad
import io.unom.punktfunk.kit.NativeBridge
import io.unom.punktfunk.kit.discovery.DiscoveredHost
import io.unom.punktfunk.kit.discovery.HostDiscovery
import io.unom.punktfunk.kit.link.DeepLinkResult
import io.unom.punktfunk.kit.link.DeepLinks
import io.unom.punktfunk.kit.link.HostResolution
import io.unom.punktfunk.kit.link.LinkError
import io.unom.punktfunk.kit.link.LinkRoute
import io.unom.punktfunk.kit.security.ClientIdentity
import io.unom.punktfunk.kit.security.IdentityStore
import io.unom.punktfunk.kit.security.KnownHost
import io.unom.punktfunk.kit.security.KnownHostStore
import io.unom.punktfunk.kit.security.obtainIdentity
import io.unom.punktfunk.models.ActiveSession
import io.unom.punktfunk.models.PendingTrust
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Handshake budget for the no-PIN "request access" connect. Must exceed the host's approval-park
 * window (~180 s) so a slow operator approval still lands on this same parked connection rather than
 * timing the client out first. Mirrors the Linux client's 185 s.
 */
private const val REQUEST_ACCESS_TIMEOUT_MS = 185_000

/**
 * A plain dial in flight — [hostName] labels the unified [ConnectOverlay]'s "Connecting…" phase, and
 * [cancelled] lets its Cancel abort. The native connect is a blocking call with no abort, so Cancel
 * returns the UI immediately and a late-arriving handle is torn down silently rather than navigating
 * into a session the user already backed out of.
 */
private class ConnectAttempt(val hostName: String) {
    val cancelled = AtomicBoolean(false)
}

/**
 * The connect screen — the trust store and the dial itself.
 *
 * WireGuard is the ONLY connect path in this build: no mDNS discovery, no LAN direct dial, no
 * WoL, no PIN ceremony. A host is added manually (address + the host's WG server public key),
 * the first connect trusts on first use and pins the fingerprint the host presents, and every
 * later connect is a pinned reconnect through the tunnel. `wgDialTarget` (HostConnect.kt) is
 * the dial path; native `discovery`/`wol` entry points still exist but are never called.
 */
@Composable
fun ConnectScreen(
    settings: Settings,
    onConnected: (ActiveSession) -> Unit,
    // Writes the global defaults back. Only the speed test uses it — that is the one action on this
    // screen that can land in the defaults layer (design/client-settings-profiles.md §5.3).
    onSettingsChange: (Settings) -> Unit = {},
    // (host, pinned profile id) — a pinned host+profile card opens ITS shelf, and the id is the
    // one-off every launch off that shelf runs with (design §5.2a). Null = the host's own tile.
    // Raised by "Browse library…" in a card's overflow.
    onOpenLibrary: (KnownHost, String?) -> Unit = { _, _ -> },
    // A `punktfunk://` URL to route (design/client-deep-links.md §3). This screen owns it because
    // it owns the connect path — trust decisions, the local-network grant, wake-and-retry — and a
    // link must go through all of them, not around them.
    deepLink: String? = null,
    onDeepLinkHandled: () -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var host by remember { mutableStateOf("") }
    var hostName by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("9777") }
    // The Add-host sheet's optional WireGuard server key — hoisted like the other sheet fields.
    var wgPub by remember { mutableStateOf("") }
    var connecting by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }
    // A confirmation, as opposed to [status]'s failures — "75 Mbit/s set in “Travel”". Separate
    // state because the two read completely differently: an error banner is red on purpose, and a
    // successful write dressed as one is a small lie every time it appears.
    var notice by remember { mutableStateOf<String?>(null) }
    // A plain dial in flight (drives the "Connecting…" phase of the full-screen ConnectOverlay); null
    // when idle or when the request-access / wake flows own the screen instead.
    var attempt by remember { mutableStateOf<ConnectAttempt?>(null) }
    // The host streams at exactly this mode; "Native" settings resolve from the device display.
    val (w, h, hz) = settings.effectiveMode(context)

    val identityStore = remember { IdentityStore(context) }
    val knownHostStore = remember { KnownHostStore(context) }
    var savedHosts by remember { mutableStateOf(knownHostStore.all()) }
    // The settings-profile catalog. Read here (not in the settings screen's copy) because this is
    // where profiles are USED: to resolve what a tap connects with, to offer the one-offs, and to
    // render the pinned cards. Re-read on entry, since Settings may have changed it in between.
    val profileStore = remember { ProfileStore(context) }
    var profiles by remember { mutableStateOf(profileStore.all()) }
    // Mint-once on genuine first run; an Unrecoverable store (decrypt failure) surfaces here and
    // refuses to connect — never silently shadow-minting a new identity (which would force re-pair).
    var identity by remember { mutableStateOf<ClientIdentity?>(null) }
    LaunchedEffect(Unit) {
        runCatching { withContext(Dispatchers.IO) { obtainIdentity(identityStore) } }
            .onSuccess { identity = it }
            .onFailure { status = "身份不可用：${it.message}——可能需要重新配对" }
    }
    // A saved host being edited (name / address / port / WG server key).
    var editTarget by remember { mutableStateOf<KnownHost?>(null) }

    // Issue the native connect. A plain desktop connect (no library launch) — the library launcher
    // calls [connectToHost] with an id.
    suspend fun connectNative(
        id: ClientIdentity,
        targetHost: String,
        targetPort: Int,
        pinHex: String,
        timeoutMs: Int,
        profile: StreamProfile?,
        launch: String?,
        // WG key override for the trust-detour legs (see connectToHost); null = the record's.
        wgServerPub: String? = null,
    ): Long = connectToHost(
        context, settings.effectiveFor(profile), id, targetHost, targetPort, pinHex,
        launch = launch, timeoutMs = timeoutMs, wgServerPub = wgServerPub,
    )

    // What the stream screen is handed: the settings this connect actually used, plus the HOST's
    // clipboard decision (a property of the record, not a global). A host we never saved — a
    // connect that failed to pin — falls back to the on default the setting always had.
    fun session(handle: Long, record: KnownHost?, profile: StreamProfile?): ActiveSession {
        // The session's own Welcome carries where this host serves its library. Save it now: this
        // is the only source that does not need an mDNS advert, so it is what makes a host that
        // moved off 47990 browsable over a VPN or when it was added by address. 0 = not
        // advertised, and learnMgmtPort ignores it.
        if (record != null) {
            NativeBridge.nativeHostMgmtPort(handle).takeIf { it > 0 }?.let {
                knownHostStore.learnMgmtPort(record.address, record.port, it)
            }
        }
        return ActiveSession(
            handle,
            settings.effectiveFor(profile),
            clipboardSync = record?.clipboardSync ?: true,
            profileName = profile?.name,
            hostId = record?.id,
        )
    }

    // The actual dial (identity already ready). On a TOFU connect (pinHex null), pin the fingerprint
    // the host presented (as an unpaired known host) so the next connect goes straight through and it
    // appears in the saved-hosts list.
    fun doConnectDirect(
        targetHost: String,
        targetPort: Int,
        name: String,
        pinHex: String?,
        profile: StreamProfile?,
        launch: String? = null,
        // First connect of a just-added host: no record exists to look the key up in yet.
        wgServerPub: String? = null,
    ) {
        val id = identity ?: run {
            status = "身份尚未就绪——请稍候再试"
            return
        }
        val thisAttempt = ConnectAttempt(name)
        attempt = thisAttempt // shows the ConnectOverlay's "Connecting…" phase immediately
        connecting = true
        status = null
        notice = null
        scope.launch {
            val handle =
                connectNative(
                    id, targetHost, targetPort, pinHex ?: "", CONNECT_TIMEOUT_MS, profile, launch,
                    wgServerPub = wgServerPub,
                )
            // Cancelled mid-dial: the UI's already been returned by cancelConnect — drop the
            // just-opened session silently rather than navigating into it.
            if (thisAttempt.cancelled.get()) {
                if (handle != 0L) withContext(Dispatchers.IO) { NativeBridge.nativeClose(handle) }
                return@launch
            }
            attempt = null
            connecting = false
            if (handle != 0L) {
                var record = knownHostStore.get(targetHost, targetPort)
                if (pinHex == null) { // TOFU: pin what we observed (unpaired)
                    val fp = NativeBridge.nativeHostFingerprint(handle)
                    if (fp.isNotEmpty()) {
                        record = knownHostStore.trust(targetHost, targetPort, name, fp, paired = false)
                        // The WG key the sheet collected lands on the record now — the next
                        // reconnect finds it by lookup. Never written as empty.
                        if (!wgServerPub.isNullOrEmpty() && record.wgServerPub != wgServerPub) {
                            record = record.copy(wgServerPub = wgServerPub)
                            knownHostStore.save(record)
                        }
                        savedHosts = knownHostStore.all()
                    }
                }
                onConnected(session(handle, record, profile))
            } else {
                status = ConnectErrors.connectMessage(
                    NativeBridge.nativeTakeLastError(),
                    requestAccess = false,
                )
            }
        }
    }

    // Cancel a plain dial in flight (the overlay's "Connecting…" phase, B / Cancel). The native
    // connect can't be aborted, so flag this attempt (a late handle is closed silently in
    // doConnectDirect) and return the UI now.
    fun cancelConnect() {
        attempt?.cancelled?.set(true)
        attempt = null
        connecting = false
    }

    // The dial, resolving the profile layer for it. (WoL went away with the LAN features: a magic
    // packet only works on a local network, and WireGuard is the only connect path now.)
    fun doConnect(
        targetHost: String,
        targetPort: Int,
        name: String,
        pinHex: String?,
        oneOffProfile: String?,
        launch: String? = null,
        wgServerPub: String? = null,
    ) {
        if (identity == null) {
            status = "身份尚未就绪——请稍候再试"
            return
        }
        val kh = knownHostStore.get(targetHost, targetPort)
        // Latched here, not per dial attempt: the "applies from the next session" footers stay
        // truthful.
        val profile = profileStore.resolveFor(kh, oneOffProfile)
        doConnectDirect(targetHost, targetPort, name, pinHex, profile, launch, wgServerPub)
    }

    // Decide the dial: a saved WG host reconnects with its pinned fingerprint (or TOFUs again when
    // it never pinned); a freshly-added one TOFUs with the sheet's server key. WireGuard is the
    // only path, so anything without a WG server key is refused with a pointer at the fix.
    fun connect(
        targetHost: String,
        targetPort: Int,
        manualName: String? = null,
        // A one-off "Connect with ▸" pick. `null` = follow the host's binding (a plain tap);
        // `""` = force the global defaults, which is a real choice on a bound host and must
        // therefore survive as a value rather than collapsing into "unset". NEVER rebinds.
        oneOffProfile: String? = null,
        // A library id the host should boot straight into (`launch=` on a link).
        launch: String? = null,
        // The Add-host sheet's WireGuard server key — the first connect dials before any record
        // exists to look it up in.
        manualWgPub: String = "",
    ) {
        val known = knownHostStore.get(targetHost, targetPort)
        // A saved host keeps its (possibly user-renamed) name; else the sheet's name; else the
        // bare address.
        val name = known?.name ?: manualName?.trim()?.takeIf { it.isNotEmpty() } ?: targetHost
        val wgPub = known?.wgServerPub?.takeIf { it.isNotEmpty() } ?: manualWgPub.trim()
        if (wgPub.isEmpty()) {
            status = "该主机缺少 WireGuard 服务器公钥——请删除后重新添加（公钥必填）。"
            return
        }
        if (known != null) {
            // Pinned reconnect once TOFU has landed; empty fp = saved before connecting.
            doConnect(
                targetHost, targetPort, known.name, known.fpHex.ifEmpty { null },
                oneOffProfile, launch,
            )
        } else {
            // First connect: TOFU — the tunnel authenticates both ends, and the host's TLS
            // fingerprint is pinned from the session it presents (doConnectDirect saves it).
            doConnect(targetHost, targetPort, name, null, oneOffProfile, launch, wgPub)
        }
    }

    // Toggle a host+profile pin. Presentation only: it never touches the profile itself and never
    // changes the host's default binding.
    fun togglePin(kh: KnownHost, profile: StreamProfile) {
        val pins = if (profile.id in kh.pinnedProfileIds) {
            kh.pinnedProfileIds - profile.id
        } else {
            kh.pinnedProfileIds + profile.id
        }
        knownHostStore.save(kh.copy(pinnedProfileIds = pins))
        savedHosts = knownHostStore.all()
    }

    // "Copy link" — the self-emitted form every other client already hands out
    // (design/client-deep-links.md §4): the host's STABLE id first, with `host=` and `fp=` alongside,
    // so a link written today still lands on the right box after the host changes address or this
    // client is reinstalled. A PINNED card copies its own profile with it, because that combination
    // is the thing being copied; a host card copies no profile at all and so keeps honouring the
    // host's binding, exactly like a tap on it does.
    fun copyLink(kh: KnownHost, pin: StreamProfile?) {
        val url = DeepLinks.forHost(kh, profile = pin?.id).toUrl()
        val copied = putLinkOnClipboard(context, url)
        val message = linkCopyMessage(copied) ?: return
        // A success dressed as an error banner is a small lie: the notice line for a copy, the
        // status line for a failure.
        if (copied) notice = message else status = message
    }

    // ---- punktfunk:// routing (design/client-deep-links.md §3) --------------------------------
    //
    // The invariant: a URL may only ever do what a click on an existing card could do, MINUS trust
    // decisions. So it never pairs, never trusts on its own, and carries references rather than
    // values. Everything below is either "do exactly what the card does" or "refuse and say why" —
    // a shortcut that can't honour its reference must say so, because streaming with the wrong
    // settings is worse than an explanatory notice.
    LaunchedEffect(deepLink, identity, savedHosts) {
        val url = deepLink ?: return@LaunchedEffect
        // Wait for the identity rather than refusing: it arrives a beat after first composition and
        // the effect re-runs when it does.
        if (identity == null) return@LaunchedEffect
        onDeepLinkHandled()
        val parsed = DeepLinks.parse(url)
        if (parsed is DeepLinkResult.Refused) {
            // A link for someone else's scheme is not our business to complain about.
            if (parsed.error != LinkError.NOT_OUR_SCHEME) status = parsed.message()
            return@LaunchedEffect
        }
        val link = (parsed as DeepLinkResult.Parsed).link
        if (link.route != LinkRoute.CONNECT) {
            // `wake` and `browse` are reserved in the grammar and parse today; a front-end that
            // hasn't implemented them refuses with a notice rather than silently connecting.
            status = "安卓版云环云电脑暂不支持“${link.route.word}”链接。"
            return@LaunchedEffect
        }
        // A profile reference that can't be honoured refuses: a "Work" shortcut streaming with the
        // wrong settings is worse than an error naming what failed.
        val profileRef = link.profile
        if (profileRef != null) {
            val (_, resolution) = profileStore.resolve(profileRef)
            if (resolution != ProfileResolution.FOUND) {
                status = if (resolution == ProfileResolution.AMBIGUOUS) {
                    "名为“$profileRef”的配置方案不止一个——请重命名其中之一后重试。"
                } else {
                    "该链接要求名为“$profileRef”的配置方案，本机上不存在。"
                }
                return@LaunchedEffect
            }
        }
        when (val resolved = DeepLinks.resolveHost(link, savedHosts)) {
            // Known AND pinned is the one-click contract: do exactly what tapping its card does.
            is HostResolution.Known -> {
                // A pin that contradicts the stored one is the link being stale or lying. Hard
                // refusal: this is the one case where doing what the card does would be wrong.
                if (link.pinConflict(resolved.host)) {
                    status = "该链接的指纹与为" +
                        "${resolved.host.name}保存的指纹不一致——链接已过期，或指向的不是该主机。"
                    return@LaunchedEffect
                }
                // Saved but never pinned (a WG record added by address): the tunnel authenticates,
                // and the connect TOFU-pins what the host presents — exactly what tapping its
                // card does.
                connect(
                    resolved.host.address, resolved.host.port,
                    oneOffProfile = profileRef, launch = link.launch,
                )
            }
            // Unknown: a link may not establish trust, and there is no pairing flow left —
            // the host must be added by hand (its WG server key is required).
            is HostResolution.Unknown ->
                status = "该链接指向的主机本机不认识——WireGuard 为唯一连接方式，" +
                    "请先在“添加主机”中手动添加（需要服务器公钥）。"
            HostResolution.Ambiguous ->
                status = "名为“${link.hostRef}”的已保存主机不止一台——" +
                    "请重命名其一，或改用地址。"
            HostResolution.Unresolvable ->
                status = "该链接指向的主机本机不认识。"
        }
    }

    var showManualSheet by remember { mutableStateOf(false) }

    fun forgetHost(kh: KnownHost) {
        knownHostStore.remove(kh)
        // A forgotten host leaves no list of what somebody plays, and no record of what they were
        // playing, behind on the device. Its record id is the key both are filed under, so this is
        // the last moment either can be found.
        io.unom.punktfunk.kit.library.LibraryCache.standard(context.cacheDir).forget(kh.id)
        LibraryPosition.forget(context, kh.id)
        savedHosts = knownHostStore.all()
    }

    ConnectGrid(
        savedHosts = savedHosts,
        profiles = profiles,
        pinsFor = profileStore::pinsFor,
        connecting = connecting,
        notice = notice,
        status = status,
        onConnect = { kh, oneOff -> connect(kh.address, kh.port, oneOffProfile = oneOff) },
        onForget = { kh -> forgetHost(kh) },
        onEdit = { kh -> editTarget = kh },
        onCopyLink = { kh, pin -> copyLink(kh, pin) },
        onTogglePin = { kh, p -> togglePin(kh, p) },
        libraryEnabled = settings.libraryEnabled,
        onBrowseLibrary = { kh, pin -> onOpenLibrary(kh, pin?.id) },
        onAddHost = { showManualSheet = true },
    )

    // Add Host stayed behind while the other modals moved into ConnectPrompts: its form fields are
    // remembered HERE, on purpose, so a half-typed address survives the sheet being dismissed and
    // reopened. Moving the block without moving that state would quietly change what a dismiss
    // costs; moving both is a separate decision from this one.
    if (showManualSheet) {
        AddHostSheet(
            hostName = hostName,
            onHostNameChange = { hostName = it },
            host = host,
            onHostChange = { host = it },
            port = port,
            onPortChange = { port = it },
            wgPub = wgPub,
            onWgPubChange = { wgPub = it },
            connecting = connecting,
            modeLabel = "$w×$h@$hz",
            onDismiss = { showManualSheet = false },
            onConnect = { h2, p, n, w -> connect(h2, p, manualName = n, manualWgPub = w) },
        )
    }

    // Everything that floats above the home, in one place and in one order — see ConnectPrompts.kt.
    ConnectPrompts(
        editTarget = editTarget,
        profiles = profiles,
        onSaveHost = { updated ->
            knownHostStore.save(updated)
            savedHosts = knownHostStore.all()
            editTarget = null
        },
        onDismissEdit = { editTarget = null },
        connectingHostName = attempt?.hostName,
        onCancelConnect = { cancelConnect() },
    )
}

/**
 * One entry in the saved-hosts grid: a host's own card ([pin] null), or one of its pinned
 * host+profile cards. Pins are additive presentation state on the host record — never duplicated
 * host entries, which would fork pairing, trust and renames (design §5.2a).
 */
internal data class HostCardEntry(val host: KnownHost, val pin: StreamProfile?) {
    val key: String get() = "card-${host.id}-${pin?.id ?: "primary"}"
}

/**
 * True when a saved host and a discovered advert are the same machine — matched by certificate
 * fingerprint when both carry it, else by address:port. (The console shell still consumes
 * adverts; the touch UI no longer browses mDNS.)
 */
internal fun KnownHost.matches(dh: DiscoveredHost): Boolean {
    val advFp = dh.fingerprint?.lowercase()
    if (!advFp.isNullOrEmpty() && fpHex.isNotEmpty() && fpHex.lowercase() == advFp) return true
    return address == dh.host && port == dh.port
}

