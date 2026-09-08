package io.unom.punktfunk

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.SportsEsports
import androidx.compose.material.icons.filled.TouchApp
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.Tv
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import io.unom.punktfunk.kit.DeviceGyro
import io.unom.punktfunk.kit.VideoDecoders
import io.unom.punktfunk.kit.deviceBodyVibrator
import io.unom.punktfunk.kit.security.KnownHostStore

/**
 * Stream settings, organised as an iOS-Settings / Android-system-settings style list of category
 * subpages. On a phone the category list pushes to a full-screen detail; on a tablet / large screen
 * it becomes a two-pane list-detail (the list stays on the left, the detail on the right). Edits
 * persist immediately; [onBack] returns to the connect screen.
 *
 * **Structure mirrors the desktop/Apple settings revamp** ([SettingsCategory], and the Windows
 * client's `app/settings.rs`), so every client reads the same way: General = session/app behaviour,
 * Display = everything about the picture, Input = touch/keyboard/mouse, Audio, Controllers, About.
 * Each field carries its explanation DIRECTLY under it (the `described()` idiom — see
 * [SettingDropdown]'s `caption` and [ToggleRow]'s `subtitle`) rather than as loose paragraphs
 * floating between controls; the only form-level notes are the "applies from the next session"
 * footers, one per affected category.
 *
 * **One settings UI, not two.** The scope switcher on top edits either the global defaults
 * ([onChange], the base layer every profile inherits from) or one profile's overrides — the same
 * rows either way, so a profile can never drift from the surface it overrides. In profile scope
 * only profileable settings render, every row shows the EFFECTIVE value, and a row the profile
 * overrides carries a marker and a reset. See [SettingsOverlay] for the model.
 */
@Composable
fun SettingsScreen(
    initial: Settings,
    onChange: (Settings) -> Unit,
    onBack: () -> Unit,
    /**
     * Seeds the pushed detail page. The live app always starts on the category list (null); the
     * screenshot harness passes a category to capture one, the way the GTK client's
     * `PUNKTFUNK_SHOT_SETTINGS_SCOPE` seeds its scope.
     */
    initialCategory: SettingsCategory? = null,
    /** Seeds the scope the same way, for a screenshot of a profile being edited. */
    initialProfileId: String? = null,
) {
    var globals by remember { mutableStateOf(initial) }
    val context = LocalContext.current
    val profileStore = remember { ProfileStore(context) }
    val hostStore = remember { KnownHostStore(context) }
    var profiles by remember { mutableStateOf(profileStore.all()) }
    // Which layer is being edited: null = the global defaults, else a profile id. Survives rotation
    // but not a trip out of Settings — coming back should land on the defaults, which is what the
    // host cards actually connect with unless they say otherwise.
    var scopeId by rememberSaveable { mutableStateOf(initialProfileId) }
    // A profile deleted from under the scope (or a store that never had it) falls back to defaults.
    val active = scopeId?.let { id -> profiles.firstOrNull { it.id == id } }
    if (scopeId != null && active == null) scopeId = null

    var showLicenses by remember { mutableStateOf(false) }
    var showControllers by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<EditIntent?>(null) }
    var deleting by remember { mutableStateOf<StreamProfile?>(null) }

    // Every row renders the EFFECTIVE value: the globals with this profile's overrides on top, so a
    // row the profile doesn't override reads as the live global — and keeps following it.
    val s = globals.effectiveFor(active)

    /**
     * The scope an edit writes to, resolved AT THE EDIT rather than closed over at composition.
     *
     * [update] and [resetField] reach the rows as `::update` / `::resetField` — callable references,
     * and two of those compare EQUAL however different the scope they captured. Compose therefore
     * sees an unchanged callback and skips [CategoryDetail] on a scope switch that doesn't move any
     * value on screen — which is the ordinary case, since a profile inherits the globals until it
     * overrides something. The row then kept calling the reference it was first handed and wrote
     * into the scope the user had just LEFT: edit a default, switch to a profile, edit the same row
     * — the globals move again and the profile records nothing; switch back and the next edit lands
     * on the profile. Reading the live state here is what makes the write follow the chips.
     */
    fun scopeProfile(): StreamProfile? = scopeId?.let { id -> profiles.firstOrNull { it.id == id } }

    fun update(next: Settings) {
        val profile = scopeProfile()
        if (profile == null) {
            globals = next
            onChange(next)
        } else {
            // `absorb` against what the control was SHOWING, so picking today's global value is
            // still recorded as an override (the pin) — see [SettingsOverlay.absorb]. A skipped row
            // shows what a fresh one would (that is WHY it skipped), so the effective settings
            // recomputed here are the same ones it rendered.
            val shown = globals.effectiveFor(profile)
            profileStore.save(profile.copy(overrides = profile.overrides.absorb(shown, next)))
            profiles = profileStore.all()
        }
    }

    fun resetField(field: String) {
        val profile = scopeProfile() ?: return
        profileStore.save(profile.copy(overrides = profile.overrides.clear(field)))
        profiles = profileStore.all()
    }

    // Mic uplink — turning it on requests RECORD_AUDIO; if denied, the toggle stays off.
    val micLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted -> update(s.copy(micEnabled = granted)) }
    val onMicChange: (Boolean) -> Unit = { on ->
        when {
            !on -> update(s.copy(micEnabled = false))
            ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) ==
                PackageManager.PERMISSION_GRANTED -> update(s.copy(micEnabled = true))
            else -> micLauncher.launch(Manifest.permission.RECORD_AUDIO)
        }
    }

    // Deep sub-screens replace the whole settings surface (they carry their own back).
    if (showLicenses) {
        LicensesScreen(onBack = { showLicenses = false })
        return
    }
    if (showControllers) {
        ControllersScreen(gamepadSetting = s.gamepad, onBack = { showControllers = false })
        return
    }

    // Selected category persists across rotation (stored by name — null = the bare list on a phone).
    var selectedName by rememberSaveable { mutableStateOf(initialCategory?.name) }
    val categories = SettingsCategory.entries.filter { active == null || it.profileable }
    val selected = selectedName
        ?.let { n -> categories.firstOrNull { it.name == n } }

    Column(Modifier.fillMaxSize()) {
        ProfileScopeChips(
            profiles = profiles,
            selectedId = active?.id,
            onSelect = { id ->
                scopeId = id
                // About has no profileable rows at all; don't strand the pane on it.
                if (id != null && selected?.profileable == false) selectedName = null
            },
            onNew = { editing = EditIntent.New(nextAccent(profiles)) },
            onEdit = { p -> editing = EditIntent.Existing(p) },
            onDuplicate = { p ->
                val copy = newProfile(uniqueName(profileStore, p.name), p.accent)
                    .copy(overrides = p.overrides)
                profileStore.save(copy)
                profiles = profileStore.all()
                scopeId = copy.id
            },
            onDelete = { p -> deleting = p },
            modifier = Modifier.padding(top = 12.dp),
        )
        if (active != null) {
            Text(
                "将为使用“${active.name}”的主机覆盖默认设置。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 20.dp, end = 20.dp, top = 10.dp),
            )
        }
        Spacer(Modifier.height(12.dp))
        HorizontalDivider()

        CompositionLocalProvider(
            LocalSettingsScope provides SettingsScopeState(
                profileScope = active != null,
                overridden = active?.overrides?.overridden() ?: emptySet(),
                onReset = ::resetField,
            ),
        ) {
            BoxWithConstraints(Modifier.fillMaxSize()) {
                val twoPane = maxWidth >= 640.dp
                // A two-column layout must never show an empty detail — land on the first category.
                LaunchedEffect(twoPane, categories) {
                    if (twoPane && selected == null) selectedName = categories.first().name
                }

                val detail: @Composable (SettingsCategory, (() -> Unit)?) -> Unit = { cat, back ->
                    // Keyed on the scope: switching chips rebuilds the page rather than recomposing
                    // it in place. Correctness no longer depends on it (see [scopeProfile]), but a
                    // row's own `remember` is per-scope state too — "Custom…" picked while editing
                    // a profile has no business still being picked over on the defaults.
                    key(active?.id) {
                        CategoryDetail(
                            category = cat,
                            settings = s,
                            onChange = ::update,
                            context = context,
                            onMicChange = onMicChange,
                            onOpenControllers = { showControllers = true },
                            onOpenLicenses = { showLicenses = true },
                            onBack = back,
                        )
                    }
                }

                if (twoPane) {
                    BackHandler(onBack = onBack)
                    Row(Modifier.fillMaxSize()) {
                        CategoryList(
                            categories = categories,
                            selected = selected,
                            twoPane = true,
                            onSelect = { selectedName = it.name },
                            modifier = Modifier.width(300.dp).fillMaxHeight(),
                        )
                        VerticalDivider()
                        Box(Modifier.weight(1f).fillMaxHeight()) {
                            // Cross-fade the detail pane as the selected category changes.
                            AnimatedContent(
                                targetState = selected ?: categories.first(),
                                transitionSpec = { fadeIn(tween(200)) togetherWith fadeOut(tween(200)) },
                                label = "SettingsPane",
                            ) { cat -> detail(cat, null) }
                        }
                    }
                } else {
                    // Compact: the category list pushes to a full-screen detail and back, like the
                    // iOS / Android system settings — a horizontal slide tracking the drill-in.
                    BackHandler { if (selected != null) selectedName = null else onBack() }
                    AnimatedContent(
                        targetState = selected,
                        transitionSpec = {
                            if (targetState != null) {
                                slideInHorizontally { it } + fadeIn() togetherWith
                                    slideOutHorizontally { -it } + fadeOut()
                            } else {
                                slideInHorizontally { -it } + fadeIn() togetherWith
                                    slideOutHorizontally { it } + fadeOut()
                            }
                        },
                        label = "SettingsPush",
                    ) { sel ->
                        if (sel == null) {
                            CategoryList(
                                categories = categories,
                                selected = null,
                                twoPane = false,
                                onSelect = { selectedName = it.name },
                                modifier = Modifier.fillMaxSize(),
                            )
                        } else {
                            detail(sel) { selectedName = null }
                        }
                    }
                }
            }
        }
    }

    editing?.let { intent ->
        val existing = (intent as? EditIntent.Existing)?.profile
        ProfileEditorDialog(
            title = if (existing == null) "新建配置方案" else "编辑配置方案",
            confirmLabel = if (existing == null) "创建" else "保存",
            initialName = existing?.name.orEmpty(),
            initialAccent = existing?.accent ?: (intent as? EditIntent.New)?.accent,
            creating = existing == null,
            taken = { profileStore.nameTaken(it, except = existing?.id) },
            onConfirm = { name, accent ->
                val saved = existing?.copy(name = name, accent = accent)
                    ?: newProfile(name, accent)
                profileStore.save(saved)
                profiles = profileStore.all()
                scopeId = saved.id
                editing = null
            },
            onDismiss = { editing = null },
        )
    }

    deleting?.let { profile ->
        val hosts = hostStore.all()
        DeleteProfileDialog(
            profile = profile,
            boundHosts = hosts.count { it.profileId == profile.id },
            pinnedCards = hosts.count { profile.id in it.pinnedProfileIds },
            onConfirm = {
                profileStore.delete(profile.id)
                profiles = profileStore.all()
                scopeId = null
                deleting = null
                // Bindings and pins are left dangling on purpose: they resolve to "no profile" and
                // to "no card", which is exactly right, and rewriting every host record here would
                // be a second write pass over data the user didn't ask us to touch.
            },
            onDismiss = { deleting = null },
        )
    }
}

/** What the profile editor is for — a fresh profile (with the colour creation picked out for it),
 * or one that already exists. */
private sealed interface EditIntent {
    data class New(val accent: String) : EditIntent
    data class Existing(val profile: StreamProfile) : EditIntent
}

/** "Work" → "Work 副本" → "Work 副本 2" — the first name Duplicate can actually save. */
private fun uniqueName(store: ProfileStore, base: String): String {
    val first = "$base 副本"
    if (!store.nameTaken(first)) return first
    var n = 2
    while (store.nameTaken("$first $n")) n++
    return "$first $n"
}

// ---- Scope plumbing ----------------------------------------------------------------------------

/**
 * What the rows need to know about the layer being edited. Carried as a composition local rather
 * than threaded through every category and row: the rows are the same rows in both scopes, and the
 * scope only decides whether tier-G rows render at all and whether a row wears an override marker.
 */
private class SettingsScopeState(
    val profileScope: Boolean,
    val overridden: Set<String>,
    val onReset: (String) -> Unit,
)

private val LocalSettingsScope = compositionLocalOf {
    SettingsScopeState(profileScope = false, overridden = emptySet(), onReset = {})
}

/**
 * Wraps rows that are facts about THIS DEVICE or this app rather than about a stream — the console
 * UI toggle, the library browser, auto-wake, the controller diagnostics, rumble mirroring, SC2
 * capture (design §3, tiers G and H). They never belong to a profile, so in profile scope they
 * simply don't render.
 */
@Composable
private fun DeviceScopeOnly(content: @Composable () -> Unit) {
    if (!LocalSettingsScope.current.profileScope) content()
}

/**
 * The accent marker and reset a row wears when the selected profile overrides it. Nothing renders
 * in the defaults scope, or on a row the profile inherits — an inherited row shows the live global
 * value in the ordinary quiet style, which is the whole point of inherit-by-default.
 */
@Composable
private fun OverrideBadge(field: String?) {
    val scope = LocalSettingsScope.current
    if (!scope.profileScope || field == null || field !in scope.overridden) return
    // One compact line. A `TextButton` here carried its own 48dp touch target and dwarfed both the
    // control it annotates and the caption under it; the reset keeps a generous padded hit area
    // instead, which is the right trade for a secondary action inside a dense settings list.
    Row(
        verticalAlignment = Alignment.CenterVertically,
        // No vertical padding of its own: this row is the FIRST thing in a card whose column
        // already pads 16dp, and anything added here reads as double the gap every other row has.
        // The bottom padding is the badge's tie to the control it annotates — deliberately tighter
        // than the gap down to the caption, so the marker groups upward with its own field.
        modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
    ) {
        AccentDot(MaterialTheme.colorScheme.primary, size = 6)
        Text(
            "已覆盖",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(start = 6.dp).weight(1f),
        )
        Text(
            "重置",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier
                .clip(RoundedCornerShape(6.dp))
                .clickable { scope.onReset(field) }
                .padding(horizontal = 10.dp, vertical = 2.dp),
        )
    }
}

// ---- Categories --------------------------------------------------------------------------------

/**
 * The top-level settings groups — each opens its own subpage (list on phone, split on tablet).
 * The map and its order are the cross-client one (Apple's `SettingsCategory`, the Windows
 * NavigationView, the GTK pages): General, Display, Input, Audio, Controllers, About.
 *
 * [profileable] is false for a category with no profileable rows at all — it isn't offered in
 * profile scope, rather than opening onto an empty page.
 */
enum class SettingsCategory(
    val title: String,
    val icon: ImageVector,
    internal val profileable: Boolean = true,
) {
    General("通用", Icons.Filled.Tune),
    Display("显示", Icons.Filled.Tv),
    Input("输入", Icons.Filled.TouchApp),
    Audio("音频", Icons.AutoMirrored.Filled.VolumeUp),
    Controllers("控制器", Icons.Filled.SportsEsports),
    About("关于", Icons.Filled.Info, profileable = false),
}

/** The category list — the settings root. Highlights the [selected] row when it drives a detail pane. */
@Composable
private fun CategoryList(
    categories: List<SettingsCategory>,
    selected: SettingsCategory?,
    twoPane: Boolean,
    onSelect: (SettingsCategory) -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 12.dp, vertical = 20.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(
            "设置",
            style = MaterialTheme.typography.headlineMedium,
            modifier = Modifier.padding(start = 8.dp, bottom = 12.dp),
        )
        categories.forEach { cat ->
            val highlighted = twoPane && selected == cat
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(if (highlighted) MaterialTheme.colorScheme.secondaryContainer else Color.Transparent)
                    .clickable { onSelect(cat) }
                    .padding(horizontal = 14.dp, vertical = 15.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    cat.icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(end = 16.dp),
                )
                Text(cat.title, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                if (!twoPane) {
                    Icon(
                        Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

/** One category's controls. [onBack] non-null (phone push) shows a back arrow; null (tablet pane) hides it. */
@Composable
private fun CategoryDetail(
    category: SettingsCategory,
    settings: Settings,
    onChange: (Settings) -> Unit,
    context: android.content.Context,
    onMicChange: (Boolean) -> Unit,
    onOpenControllers: () -> Unit,
    onOpenLicenses: () -> Unit,
    onBack: (() -> Unit)?,
) {
    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (onBack != null) {
                IconButton(onClick = onBack, modifier = Modifier.padding(end = 4.dp)) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                }
            }
            Text(category.title, style = MaterialTheme.typography.headlineMedium)
        }
        when (category) {
            SettingsCategory.General -> GeneralSettings(settings, onChange)
            SettingsCategory.Display -> DisplaySettings(settings, onChange, context)
            SettingsCategory.Input -> InputSettings(settings, onChange)
            SettingsCategory.Audio -> AudioSettings(settings, onChange, onMicChange)
            SettingsCategory.Controllers -> ControllerSettings(settings, onChange, onOpenControllers)
            SettingsCategory.About -> AboutSettings(context, onOpenLicenses)
        }
    }
}

@Composable
private fun GeneralSettings(s: Settings, update: (Settings) -> Unit) {
    DeviceScopeOnly {
        SettingsGroup("会话") {
            ToggleRow(
                title = "连接时自动唤醒",
                subtitle = "连接前唤醒休眠的已保存主机。若 VPN 后的主机误显示为离线，" +
                    "可关闭此项。",
                checked = s.autoWakeEnabled,
                onCheckedChange = { on -> update(s.copy(autoWakeEnabled = on)) },
            )
        }
    }
    SettingsGroup("统计") {
        SettingDropdown(
            label = "统计浮层",
            options = STATS_VERBOSITY_OPTIONS,
            selected = s.statsVerbosity,
            field = "stats_verbosity",
            caption = "“简洁”为一行；“详细”会增加解码器与延迟分解。" +
                "串流中三指轻点或手柄 Select + X 可循环切换。",
        ) { v -> update(s.copy(statsVerbosity = v)) }
    }
    DeviceScopeOnly {
        SettingsGroup("游戏库") {
            ToggleRow(
                title = "游戏库",
                subtitle = "浏览已配对主机的游戏并直接启动。",
                checked = s.libraryEnabled,
                onCheckedChange = { on -> update(s.copy(libraryEnabled = on)) },
            )
        }
        SettingsGroup("界面") {
            ToggleRow(
                title = "手柄优化界面",
                subtitle = "将触屏主页换成控制台主页——主机轮播与手柄界面。" +
                    "电视始终使用控制台主页。",
                checked = s.gamepadUiEnabled,
                onCheckedChange = { on -> update(s.copy(gamepadUiEnabled = on)) },
            )
            // Only decides anything while the switch above is on, so it is HIDDEN rather than
            // dimmed when it isn't — a picker whose every option changes nothing is worse than
            // no picker, and this group is short enough that nothing jumps far.
            if (s.gamepadUiEnabled) {
                SettingDropdown(
                    label = "显示方式",
                    options = GAMEPAD_UI_MODE_OPTIONS,
                    selected = s.gamepadUiMode,
                    caption = "“连接手柄时”：最后一个手柄断开后恢复触屏主页。" +
                        "“始终”则一直保持控制台主页——适合长期连接电视的设备。",
                ) { v -> update(s.copy(gamepadUiMode = v)) }
            }
        }
    }
}

@Composable
private fun DisplaySettings(s: Settings, update: (Settings) -> Unit, context: android.content.Context) {
    val (nw, nh, nhz) = nativeDisplayMode(context)
    // The safe-area row carries its resolved size the same way the native row does. On a display with
    // no cutout and square corners this equals the native mode — the row stays, honestly showing that
    // it changes nothing here, rather than silently vanishing on some devices and not others.
    val (sw, sh, _) = safeDisplayMode(context)
    // "Custom…" picked while the stored size is still a preset — keeps the size fields visible
    // until an edit actually makes it custom (or a preset is re-picked). Custom itself is detected
    // from the stored size, never flagged (see [isCustomResolution]), so nothing new persists.
    var customPicked by remember { mutableStateOf(false) }
    val showCustom = customPicked || s.isCustomResolution()
    SettingsGroup("分辨率") {
        SettingDropdown(
            label = "分辨率",
            options = RESOLUTION_OPTIONS.map { (w, h, lbl) ->
                (w to h) to when (w) {
                    0 -> "$lbl（$nw × $nh）"
                    SAFE_AREA_MODE -> "$lbl（$sw × $sh）"
                    else -> lbl
                }
            } +
                // The (-1, -1) sentinel can't collide with a real size; once a custom size is
                // stored its label carries the live value, like the native row carries ($nw × $nh).
                ((-1 to -1) to if (s.isCustomResolution()) "自定义（${s.width} × ${s.height}）" else "自定义…"),
            selected = if (showCustom) -1 to -1 else s.width to s.height,
            field = SettingsOverlay.FIELD_RESOLUTION,
            caption = "主机会创建正好此尺寸的显示器——无缩放。“原生”跟随本机屏幕。",
        ) { (w, h) ->
            // ONLY -1 is "Custom…". The other negative value is the safe-area sentinel, which is a
            // stored mode like any preset — a blanket `w < 0` here would open the custom fields for it
            // and overwrite it with a concrete size.
            if (w == -1) {
                // Seed from the current *effective* size so the fields start from something
                // sensible (the resolved native mode, not the 0 × 0 placeholder).
                customPicked = true
                update(s.copy(width = if (s.width > 0) s.width else nw, height = if (s.height > 0) s.height else nh))
            } else {
                customPicked = false
                update(s.copy(width = w, height = h))
            }
        }
        if (showCustom) {
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ResolutionField(label = "宽度", value = s.width, modifier = Modifier.weight(1f)) { w ->
                    update(s.copy(width = w))
                }
                ResolutionField(label = "高度", value = s.height, modifier = Modifier.weight(1f)) { h ->
                    update(s.copy(height = h))
                }
            }
        }

        SettingDropdown(
            label = "刷新率",
            options = REFRESH_OPTIONS.map { (hz, lbl) -> hz to (if (hz == 0) "$lbl（$nhz Hz）" else lbl) },
            selected = s.hz,
            field = "refresh_hz",
            caption = "“原生”跟随本机刷新率。",
        ) { hz -> update(s.copy(hz = hz)) }
    }

    SettingsGroup("画质") {
        SettingDropdown(
            label = "渲染比例",
            options = RENDER_SCALE_OPTIONS,
            // Snap the stored value (a Float round-tripped to Double) to the nearest preset so the
            // exact Double keys match.
            selected = RenderScale.PRESETS.minByOrNull { kotlin.math.abs(it - s.renderScale) } ?: 1.0,
            field = "render_scale",
            caption = "高于原生更清晰，但占用带宽与解码资源；低于原生可减轻主机负担。",
        ) { scale -> update(s.copy(renderScale = scale)) }

        SettingDropdown(
            label = "码率",
            options = BITRATE_OPTIONS,
            selected = s.bitrateKbps,
            field = "bitrate_kbps",
            caption = "“自动”由主机决定。",
        ) { kbps -> update(s.copy(bitrateKbps = kbps)) }

        // Only codecs this device can actually decode are offered — a preference the client never
        // advertises would be a dead setting (see [codecOptionsFor]).
        val av1Capable = remember { VideoDecoders.pickDecoder("video/av01") != null }
        // Mirror the Automatic AV1 rule in HostConnect (hardware AV1 AND no partial-frame
        // support) so the picker says what "Automatic" actually does on THIS device.
        val autoPrefersAv1 = remember {
            VideoDecoders.decodableCodecBits() and 4 != 0 && !VideoDecoders.partialFrameCapable()
        }
        SettingDropdown(
            label = "视频编码",
            options = codecOptionsFor(s.codec, av1Capable),
            selected = s.codec,
            field = "codec",
            caption = if (autoPrefersAv1) {
                "仅为偏好——主机无法编码时会回退。本机的“自动”偏好 AV1。"
            } else {
                "仅为偏好——主机无法编码时会回退。"
            },
        ) { c -> update(s.copy(codec = c)) }

        // HDR is only meaningful on a panel that can present HDR10; on an SDR display the toggle is
        // disabled (and HDR is never advertised) so the host doesn't send PQ the panel mis-tone-maps.
        val hdrCapable = remember { displaySupportsHdr(context) }
        ToggleRow(
            title = "HDR",
            subtitle = if (hdrCapable) {
                "当主机有 HDR 内容可发送时，使用 10-bit HDR10。"
            } else {
                "此屏幕无法呈现 HDR10——串流将保持 SDR"
            },
            checked = s.hdrEnabled && hdrCapable,
            enabled = hdrCapable,
            field = "hdr_enabled",
            onCheckedChange = { on -> update(s.copy(hdrEnabled = on)) },
        )
    }

    // The desktop clients group their decoder and GPU pickers here, and keep them out of profiles —
    // they are facts about that machine's hardware. Android has neither choice (MediaCodec resolves
    // both), and the one knob it does have IS worth varying per host: a marginal link is exactly
    // where you want the plain decode path back (design §3 lists it as an Android-only profileable).
    SettingsGroup("解码") {
        ToggleRow(
            title = "低延迟模式",
            subtitle = "快速解码管线。若本机串流出现卡顿或花屏，请关闭。",
            checked = s.lowLatencyMode,
            field = "low_latency_mode",
            onCheckedChange = { on -> update(s.copy(lowLatencyMode = on)) },
        )
        // The timeline presenter's intent — the Apple client's "Prioritize" pair, same stored
        // values, so a profile written on one platform means the same thing here.
        SettingDropdown(
            label = "优先策略",
            options = PRESENT_PRIORITY_OPTIONS,
            selected = if (s.presentPriority == "smooth") "smooth" else "latency",
            field = "present_priority",
            caption = "“最低延迟”在帧可到达屏幕时立即显示；“流畅”会少量缓冲以吸收网络抖动。",
        ) { v -> update(s.copy(presentPriority = v)) }
        if (s.presentPriority == "smooth") {
            SettingDropdown(
                label = "流畅缓冲",
                options = smoothBufferOptions(if (s.hz > 0) s.hz else nhz),
                selected = if (s.smoothBuffer in 1..3) s.smoothBuffer else 0,
                field = "smooth_buffer",
                caption = "每缓冲一帧可吸收一个刷新周期的抖动，并增加等量显示延迟——" +
                    "所示代价以会话刷新率计。",
            ) { v -> update(s.copy(smoothBuffer = v)) }
        }
    }

    SettingsGroup("主机输出", footer = "显示更改从下次会话开始生效。") {
        SettingDropdown(
            label = "合成器",
            options = COMPOSITOR_OPTIONS.mapIndexed { i, lbl -> i to lbl },
            selected = s.compositor,
            field = "compositor",
            caption = "仅限 Linux 主机；不可用时回退为自动检测。",
        ) { c -> update(s.copy(compositor = c)) }
    }
}

@Composable
private fun InputSettings(s: Settings, update: (Settings) -> Unit) {
    SettingsGroup("触摸与指针") {
        SettingDropdown(
            label = "触摸输入",
            options = TOUCH_MODE_OPTIONS,
            selected = s.touchMode,
            field = "touch_mode",
            caption = "触控板模式以相对滑动移动光标；直接指针模式光标跳到手指位置；" +
                "直通模式发送真实多点触控。",
        ) { mode -> update(s.copy(touchMode = mode)) }
    }
    SettingsGroup("键盘与鼠标") {
        SettingDropdown(
            label = "鼠标输入",
            options = MOUSE_MODE_OPTIONS,
            selected = s.mouseMode,
            field = "mouse_mode",
            caption = "捕获模式将指针锁定到串流内（鼠标视角）；桌面模式保持自由。" +
                "Ctrl+Alt+Shift+Q 可实时切换。",
        ) { mode -> update(s.copy(mouseMode = mode)) }
        ToggleRow(
            title = "反转滚动方向",
            subtitle = "反转滚轮与双指滚动",
            checked = s.invertScroll,
            field = "invert_scroll",
            onCheckedChange = { on -> update(s.copy(invertScroll = on)) },
        )
        // "Shared clipboard" is NOT here: it is a trust decision about one host, so it lives on the
        // host record and is edited from that host's Edit sheet.
    }
}

@Composable
private fun AudioSettings(s: Settings, update: (Settings) -> Unit, onMicChange: (Boolean) -> Unit) {
    SettingsGroup(footer = "从下次会话开始生效。") {
        SettingDropdown(
            label = "声道",
            options = AUDIO_CHANNEL_OPTIONS,
            selected = s.audioChannels,
            field = "audio_channels",
            caption = "向主机请求；主机声道不足时会自动混音。",
        ) { ch -> update(s.copy(audioChannels = ch)) }
        // Offered at every channel count. It used to be hidden on 5.1/7.1, because a lossless
        // surround frame did not fit one QUIC datagram at the default MTU — but the frame ladder is
        // channel-aware, so a surround session negotiates a shorter frame instead of being refused,
        // and only the top of this list genuinely fits nothing. Which rows a given session can
        // actually have depends on the host, this device's output and the path MTU, none of which
        // this screen knows; the HUD's `audio lossless …` line is what reports the answer.
        SettingDropdown(
            label = "音频格式",
            options = AUDIO_FORMAT_OPTIONS,
            selected = s.audioFormat,
            field = "audio_format",
            caption = "无损会在视频之上发送未压缩音频——48 kHz 约 2.3 Mbps、96 kHz 约 4.6、" +
                "176.4 kHz 约 8.5——且最高档常被拒绝，环绕声尤其如此。主机有独立开关，" +
                "两边都开启才生效；否则会话保持 Opus（实际听感已接近透明）。" +
                "浮层会显示会话实际获得的格式。",
        ) { f -> update(s.copy(audioFormat = f)) }
        ToggleRow(
            title = "麦克风",
            subtitle = "将本机麦克风传输给主机",
            checked = s.micEnabled,
            field = "mic_enabled",
            onCheckedChange = onMicChange,
        )
        ToggleRow(
            title = "回声消除",
            subtitle = "从麦克风拾音中滤除串流本身的声音",
            checked = s.echoCancel,
            enabled = s.micEnabled,
            field = "echo_cancel",
            onCheckedChange = { on -> update(s.copy(echoCancel = on)) },
        )
    }
}

@Composable
private fun ControllerSettings(s: Settings, update: (Settings) -> Unit, onOpenControllers: () -> Unit) {
    SettingsGroup(footer = "从下次会话开始生效。") {
        // The master switch, above everything it governs. Profileable, so it shows in both
        // scopes: a "Work" profile can decline to forward what "Game" forwards.
        ToggleRow(
            title = "转发控制器",
            subtitle = "将本机控制器发送给主机。若你的手柄已通过其他方式到达主机——" +
                "如 VirtualHere 之类的 USB 透传，或直接插在主机上——请关闭，" +
                "避免游戏中出现两个手柄",
            checked = s.gamepadForwarding,
            field = "gamepad_forwarding",
            onCheckedChange = { on -> update(s.copy(gamepadForwarding = on)) },
        )
        SettingDropdown(
            label = "控制器类型",
            options = GAMEPAD_OPTIONS,
            selected = s.gamepad,
            field = "gamepad",
            enabled = s.gamepadForwarding,
            caption = "主机创建的虚拟手柄。“自动”匹配你的控制器；每个连接的手柄都作为" +
                "独立玩家转发。X-Box 类型无陀螺仪，需要体感请选择 DualSense 类型。",
        ) { g -> update(s.copy(gamepad = g)) }
        SettingDropdown(
            label = "向导键",
            options = SYSTEM_BUTTON_OPTIONS,
            selected = s.systemButtons,
            field = "system_buttons",
            enabled = s.gamepadForwarding,
            caption = "串流时向导键（Xbox/PS）与分享键的去向。“自动”在本机送达时" +
                "转发给主机。",
        ) { v -> update(s.copy(systemButtons = v)) }
        SettingDropdown(
            label = "长按 Select 作为向导键",
            options = GUIDE_GESTURE_OPTIONS,
            selected = s.guideGesture,
            field = "guide_gesture",
            enabled = s.gamepadForwarding,
            caption = "单独长按 Select 触发主机向导键——持续按住可呼出游戏模式主机的" +
                "快捷菜单。Select 点按仍会生效，略有延迟。适用于拦截真实向导键的设备。",
        ) { v -> update(s.copy(guideGesture = v)) }
        DeviceScopeOnly {
            ClickableRow(
                title = "已连接的控制器",
                subtitle = "查看应用检测到的手柄，并可实时测试输入",
                onClick = onOpenControllers,
            )
            // Rumble mirroring needs a body vibrator to mirror ONTO — a TV box has none, so the row
            // would be a silent no-op there.
            val context = LocalContext.current
            val hasBodyVibrator = remember { deviceBodyVibrator(context) != null }
            if (hasBodyVibrator) {
                ToggleRow(
                    title = "手机马达震动",
                    subtitle = "同时在手机马达上播放 1 号手柄的震动",
                    checked = s.rumbleOnPhone,
                    onCheckedChange = { on -> update(s.copy(rumbleOnPhone = on)) },
                )
            }
            // The rumble mirror's sibling, data flowing the other way: needs a gyroscope to
            // mirror FROM — a TV box has none, so the row would be a silent no-op there.
            val hasGyroscope = remember { DeviceGyro.available(context) }
            if (hasGyroscope) {
                ToggleRow(
                    title = "手机陀螺仪",
                    subtitle = "当手柄无陀螺仪时，将本机的运动传感器作为 1 号手柄的陀螺仪",
                    checked = s.gyroOnPhone,
                    onCheckedChange = { on -> update(s.copy(gyroOnPhone = on)) },
                )
            }
            // NOT gated on the vibrator: SC2 passthrough is a USB/BLE capture that has nothing to do
            // with rumbling this device's body, and the gate hid the toggle on exactly the machines
            // that most want it — TV boxes, where a Steam Controller 2 is the whole input story.
            ToggleRow(
                title = "Steam Controller 2 直通",
                subtitle = "将 Steam Controller 2 原样串流——主机上的 Steam 直接驱动其" +
                    "触控板、陀螺仪与触觉反馈",
                checked = s.sc2Capture,
                enabled = s.gamepadForwarding,
                onCheckedChange = { on -> update(s.copy(sc2Capture = on)) },
            )
            // Same no-vibrator-gate reasoning as the SC2 row: this capture renders feedback on
            // the CONTROLLER's own motors/LEDs, not this device's.
            ToggleRow(
                title = "DualSense / DualShock 直通（USB）",
                subtitle = "直接驱动 USB 连接的索尼手柄——任意手机均可震动，" +
                    "另有自适应扳机、灯条与陀螺仪",
                checked = s.dsCapture,
                enabled = s.gamepadForwarding,
                onCheckedChange = { on -> update(s.copy(dsCapture = on)) },
            )
            // Both only ever apply to a captured pad, so they follow that row and gate on it.
            ToggleRow(
                title = "手柄触觉反馈",
                subtitle = "在手柄上播放主机细粒度 DualSense 触觉反馈——" +
                    "不发送触觉反馈的游戏仍使用普通震动",
                checked = s.padHaptics,
                enabled = s.gamepadForwarding && s.dsCapture,
                onCheckedChange = { on -> update(s.copy(padHaptics = on)) },
            )
            // The one row here that is OFF by default (see Settings.padSpeaker for why), which
            // makes a silent pad speaker look exactly like broken hardware — the failure this
            // subtitle exists to pre-empt, after it cost a full evening of host-side measuring.
            // Say the default out loud rather than describing only what "on" does.
            ToggleRow(
                title = "手柄扬声器",
                subtitle = "播放游戏发送到手柄扬声器的音频——默认关闭，" +
                    "开启前手柄扬声器保持静音",
                checked = s.padSpeaker,
                enabled = s.gamepadForwarding && s.dsCapture,
                onCheckedChange = { on -> update(s.copy(padSpeaker = on)) },
            )
        }
    }
}

@Composable
private fun AboutSettings(context: android.content.Context, onOpenLicenses: () -> Unit) {
    // The app's own version, read from the installed package (the WinUI/Apple About convention:
    // identity first, then the legal rows). Empty on a harness with no real package info.
    val version = remember {
        runCatching {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(context.packageName, 0).versionName
        }.getOrNull().orEmpty()
    }
    SettingsGroup {
        Column {
            Text("云环云电脑", style = MaterialTheme.typography.titleLarge)
            if (version.isNotEmpty()) {
                Text(
                    "版本 $version",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        ClickableRow(
            title = "开源许可",
            subtitle = "第三方声明与致谢",
            onClick = onOpenLicenses,
        )
    }
}

// ---- Row / group primitives --------------------------------------------------------------------

/**
 * A group of settings rendered inside an outlined card, with an optional sub-section [header]
 * above it and an optional form-level [footer] beneath it. The header is what turns a long
 * category into the scannable sub-sections the desktop clients have ("Resolution", "Quality",
 * "Host output"); the footer carries the one "applies from the next session" note per category —
 * per-field guidance lives on the fields themselves.
 */
@Composable
private fun SettingsGroup(
    header: String? = null,
    footer: String? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (header != null) {
            Text(
                header.uppercase(),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary,
                letterSpacing = 1.2.sp,
                modifier = Modifier.padding(start = 4.dp),
            )
        }
        OutlinedCard(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
                content = content,
            )
        }
        if (footer != null) {
            Text(
                footer,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 4.dp),
            )
        }
    }
}

/**
 * A title + subtitle on the left, a Switch on the right. [enabled] greys out the whole row;
 * [field] is the overlay field this row writes, which is what its override marker keys on.
 */
@Composable
private fun ToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    enabled: Boolean = true,
    field: String? = null,
) {
    // Dim the labels when disabled so the row reads as inactive (the Switch dims itself).
    val labelAlpha = if (enabled) 1f else 0.38f
    Column {
        OverrideBadge(field)
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    title,
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = labelAlpha),
                )
                Text(
                    subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = labelAlpha),
                )
            }
            Switch(checked = checked, onCheckedChange = onCheckedChange, enabled = enabled)
        }
    }
}

/** A title + subtitle on the left; the whole row is clickable (opens a sub-screen). */
@Composable
private fun ClickableRow(title: String, subtitle: String, onClick: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Icon(
            Icons.AutoMirrored.Filled.KeyboardArrowRight,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(20.dp),
        )
    }
}

/**
 * A labelled read-only dropdown over [options] (value → label); calls [onSelect] on a pick.
 * [caption] is the field's own explanation, rendered directly under the control — the `described()`
 * idiom the other clients use, so a dropdown's guidance belongs to it instead of floating as a
 * loose paragraph between rows. [field] is the overlay field this row writes, which is what its
 * override marker keys on.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun <T> SettingDropdown(
    label: String,
    options: List<Pair<T, String>>,
    selected: T,
    field: String? = null,
    caption: String? = null,
    enabled: Boolean = true,
    onSelect: (T) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    val selectedLabel = options.firstOrNull { it.first == selected }?.second
        ?: options.firstOrNull()?.second.orEmpty()
    Column {
        OverrideBadge(field)
        ExposedDropdownMenuBox(
            expanded = expanded && enabled,
            onExpandedChange = { if (enabled) expanded = it },
        ) {
            OutlinedTextField(
                value = selectedLabel,
                onValueChange = {},
                readOnly = true,
                enabled = enabled,
                label = { Text(label) },
                trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded) },
                modifier = Modifier
                    .menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable)
                    .fillMaxWidth(),
            )
            ExposedDropdownMenu(
                expanded = expanded && enabled,
                onDismissRequest = { expanded = false },
            ) {
                options.forEach { (value, lbl) ->
                    DropdownMenuItem(
                        text = { Text(lbl) },
                        onClick = {
                            onSelect(value)
                            expanded = false
                        },
                    )
                }
            }
        }
        if (caption != null) {
            Text(
                caption,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 10.dp),
            )
        }
    }
}

/** One side of a custom resolution. Digits only; every usable keystroke commits — coerced even
 * (encoders reject odd dimensions) and capped at 8192, the HEVC/AV1 per-side ceiling (the host
 * clamps H.264's tighter 4096 itself) — while the field keeps the raw text so intermediate states
 * ("15" on the way to "1512") aren't rewritten mid-typing; it snaps to the committed value when
 * focus leaves. */
@Composable
private fun ResolutionField(
    label: String,
    value: Int,
    modifier: Modifier = Modifier,
    onCommit: (Int) -> Unit,
) {
    var text by remember { mutableStateOf(if (value > 0) value.toString() else "") }
    OutlinedTextField(
        value = text,
        onValueChange = { raw ->
            text = raw.filter { it.isDigit() }.take(4)
            val v = (text.toIntOrNull() ?: 0).let { it - it % 2 }.coerceAtMost(8192)
            if (v > 0) onCommit(v)
        },
        label = { Text(label) },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        modifier = modifier.onFocusChanged { if (!it.isFocused) text = if (value > 0) value.toString() else "" },
    )
}
