package io.unom.punktfunk

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.unom.punktfunk.components.EmptyHostsState
import io.unom.punktfunk.components.HostCard
import io.unom.punktfunk.components.HostMenuItem
import io.unom.punktfunk.components.SectionLabel
import io.unom.punktfunk.kit.security.KnownHost
import io.unom.punktfunk.models.HostStatus

/**
 * The touch home: the saved-host grid with the Add-host FAB over it — everything `ConnectScreen`
 * draws when the console UI is off.
 *
 * WireGuard-only build: no mDNS discovery section, no reachability pips, no WoL, no speed test
 * (a WG host's QUIC port only exists inside the tunnel). Adding a host by address + server key is
 * the one way in.
 *
 * Pure display: every action arrives as a callback, because they all end in state the screen owns
 * (a dial in flight, the host store). What this file DOES own is the arrangement — which sections
 * exist, in what order, and which actions a given card offers — and the two rules that are easy to
 * get wrong from the outside: a pinned card is a shortcut and so withholds the host's destructive
 * actions, and every card in a section reserves the profile chip's space as soon as one of them
 * needs it.
 */
@Composable
internal fun ConnectGrid(
    savedHosts: List<KnownHost>,
    profiles: List<StreamProfile>,
    pinsFor: (KnownHost) -> List<StreamProfile>,
    connecting: Boolean,
    /** A confirmation ("已设置为 75 Mbit/s"); [status] is the failure line. Never the same thing. */
    notice: String?,
    status: String?,
    /**
     * Dial a saved host. The second argument is `connect`'s one-off profile reference: null follows
     * the host's binding (a plain tap), a profile id forces that profile, and the empty string
     * forces the global defaults — a real, different action on a bound host, which is why it has to
     * survive as a value rather than collapsing into "unset".
     */
    onConnect: (KnownHost, String?) -> Unit,
    onForget: (KnownHost) -> Unit,
    onEdit: (KnownHost) -> Unit,
    onCopyLink: (KnownHost, StreamProfile?) -> Unit,
    onTogglePin: (KnownHost, StreamProfile) -> Unit,
    /** The experimental game-library toggle — off hides "Browse library…" everywhere. */
    libraryEnabled: Boolean,
    /**
     * Open this card's game library. The second argument is the shelf's pinned profile id, exactly
     * as [onConnect] takes the card's one-off: browsing IS this card's connect with a title picked
     * first, so a pinned card's shelf launches with that card's profile.
     */
    onBrowseLibrary: (KnownHost, StreamProfile?) -> Unit,
    onAddHost: () -> Unit,
) {
    // The profile rows a card's overflow menu grows. With no profiles at all it stays empty — a
    // user who never wants this feature sees no new clutter anywhere but the settings scope chips.
    // "Connect with" is a ONE-OFF on every card: it never rebinds the host, which is why rebinding
    // lives in the Edit sheet instead.
    fun hostMenu(kh: KnownHost, pin: StreamProfile?): List<HostMenuItem> = buildList {
        // Browsing IS a connect-shaped action — this card's connect with a title picked first — so
        // a PINNED card offers it too, and its shelf launches with that card's profile. Without it
        // the touch home had no route to the library at all: the console shell reaches it with Y
        // from a tile, and a finger has no Y.
        if (libraryEnabled) {
            add(HostMenuItem("浏览游戏库…") { onBrowseLibrary(kh, pin) })
        }
        add(HostMenuItem("复制链接") { onCopyLink(kh, pin) })
        if (profiles.isEmpty()) return@buildList
        if (pin != null) {
            add(HostMenuItem("取消固定卡片", startsSection = true) { onTogglePin(kh, pin) })
        }
        add(
            HostMenuItem("连接方式：默认设置", startsSection = true) {
                // The empty reference is "force the defaults", not "unset" — on a bound host that
                // is a real, different action from a plain tap.
                onConnect(kh, "")
            },
        )
        profiles.forEach { p ->
            add(HostMenuItem("连接方式：${p.name}") { onConnect(kh, p.id) })
        }
        if (pin == null) {
            profiles.forEachIndexed { i, p ->
                val pinned = p.id in kh.pinnedProfileIds
                add(
                    HostMenuItem(
                        if (pinned) "取消固定卡片：${p.name}" else "固定为卡片：${p.name}",
                        startsSection = i == 0,
                    ) { onTogglePin(kh, p) },
                )
            }
        }
    }

    // The saved-hosts grid: each host's own card, then one card per profile it has pinned, so a
    // pinned combination is a plain one-click connect instead of a trip through a menu.
    val savedCards = savedHosts.flatMap { kh ->
        listOf(HostCardEntry(kh, null)) + pinsFor(kh).map { HostCardEntry(kh, it) }
    }
    // Cards in one grid row must be the same height (the grid won't stretch them), so as soon as
    // ANY saved card carries a profile chip, they all reserve its space. Nobody who doesn't use
    // profiles ever sees the gap.
    val anyProfileChip = savedCards.any { it.pin != null || it.host.profileId != null }

    Box(Modifier.fillMaxSize()) {
        LazyVerticalGrid(
            columns = GridCells.Adaptive(minSize = 160.dp),
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            item(span = { GridItemSpan(maxLineSpan) }) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Spacer(Modifier.height(8.dp))
                    Text("电鳗云电脑", style = MaterialTheme.typography.headlineLarge)
                    Text(
                        "串流远程桌面",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(24.dp))

                    notice?.let {
                        Surface(
                            color = MaterialTheme.colorScheme.secondaryContainer,
                            shape = MaterialTheme.shapes.medium,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                it,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                            )
                        }
                        Spacer(Modifier.height(16.dp))
                    }

                    status?.let {
                        // In-flight progress (connecting) is the full-screen ConnectOverlay's job,
                        // so `status` only ever carries a result/error here — a filled error
                        // container reads as a real failure banner, not just red text lost in the
                        // layout.
                        Surface(
                            color = MaterialTheme.colorScheme.errorContainer,
                            shape = MaterialTheme.shapes.medium,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                it,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                            )
                        }
                        Spacer(Modifier.height(16.dp))
                    }
                }
            }

            if (savedHosts.isEmpty()) {
                item(span = { GridItemSpan(maxLineSpan) }) {
                    EmptyHostsState()
                }
            }

            if (savedHosts.isNotEmpty()) {
                item(span = { GridItemSpan(maxLineSpan) }) {
                    SectionLabel("已保存的主机")
                }
                items(savedCards, key = { it.key }) { entry ->
                    val kh = entry.host
                    val pin = entry.pin
                    val bound = kh.profileId?.let { id -> profiles.firstOrNull { it.id == id } }
                    HostCard(
                        name = kh.name,
                        address = "${kh.address}:${kh.port}",
                        status = if (kh.paired) HostStatus.PAIRED else HostStatus.TOFU,
                        // No presence pip: a WG host's QUIC port only exists inside the tunnel,
                        // so nothing outside a dial could ever light it.
                        online = null,
                        os = kh.os,
                        enabled = !connecting,
                        // A pinned card connects with ITS profile; the host's own card follows the
                        // binding, which is exactly what its chip says it will do.
                        onConnect = { onConnect(kh, pin?.id) },
                        // Edit / Forget live on the host's own card only: a pinned card is a
                        // shortcut, not a second host, and offering destructive host actions on it
                        // would blur exactly that.
                        onForget = if (pin != null) null else ({ onForget(kh) }),
                        onEdit = if (pin != null) null else ({ onEdit(kh) }),
                        profileLabel = pin?.name ?: bound?.name,
                        profileProminent = pin != null,
                        accent = accentColor(pin?.accent ?: bound?.accent),
                        menuItems = hostMenu(kh, pin),
                        reserveProfileSlot = anyProfileChip,
                    )
                }
            }

            item(span = { GridItemSpan(maxLineSpan) }) {
                Spacer(Modifier.height(96.dp))
            }
        }

        ExtendedFloatingActionButton(
            onClick = onAddHost,
            icon = { Icon(Icons.Filled.Add, contentDescription = null) },
            text = { Text("添加主机") },
            expanded = !connecting,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(20.dp),
        )
    }
}
