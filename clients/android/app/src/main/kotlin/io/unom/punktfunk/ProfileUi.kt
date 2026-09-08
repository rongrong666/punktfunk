package io.unom.punktfunk

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp

/**
 * The scope switcher: the one new settings concept. Selecting a profile puts the WHOLE settings
 * surface into that profile's scope — there is one settings UI, never a second parallel editor
 * that drifts from it. "默认设置" is the base layer every profile inherits from.
 *
 * A chips row rather than a menu, because on touch the scopes are worth seeing at a glance and
 * there are rarely more than a handful. Managing a profile lives ON its chip: the selected one
 * grows a chevron, and tapping it again opens Edit / Duplicate / Delete anchored under it. That
 * replaced a lone overflow button parked after the LAST chip — which meant scrolling past every
 * profile to reach an action that applied to one of them, with nothing on screen saying which.
 *
 * With no profiles at all the row is just "默认设置" and a "New profile" chip, which is
 * all the clutter a user who never wants this feature ever sees.
 */
@Composable
internal fun ProfileScopeChips(
    profiles: List<StreamProfile>,
    selectedId: String?,
    onSelect: (String?) -> Unit,
    onNew: () -> Unit,
    onEdit: (StreamProfile) -> Unit,
    onDuplicate: (StreamProfile) -> Unit,
    onDelete: (StreamProfile) -> Unit,
    modifier: Modifier = Modifier,
) {
    // Which chip's menu is open — one at a time, and it closes itself when the scope changes.
    var menuFor by remember { mutableStateOf<String?>(null) }
    Row(
        modifier = modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        FilterChip(
            selected = selectedId == null,
            onClick = { onSelect(null) },
            label = { Text("默认设置") },
        )
        profiles.forEach { p ->
            val isSelected = selectedId == p.id
            Box {
                FilterChip(
                    selected = isSelected,
                    // Tap to select; tap the selected one — the one wearing the chevron — to manage
                    // it. The action is on the object it acts on, which is the whole point.
                    onClick = { if (isSelected) menuFor = p.id else onSelect(p.id) },
                    // The dot and the chevron ride INSIDE the label, not in the `leadingIcon` /
                    // `trailingIcon` slots: those reserve an 18dp icon and shrink the chip's padding
                    // to suit, so a chip with an accent (or with the chevron) would sit differently
                    // from "默认设置" beside it. In the label every chip keeps the same
                    // padding and the spacing is ours to set.
                    label = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            accentColor(p.accent)?.let { dot ->
                                AccentDot(dot, size = 8)
                                Spacer(Modifier.width(8.dp))
                            }
                            Text(p.name)
                            if (isSelected) {
                                Spacer(Modifier.width(2.dp))
                                Icon(
                                    Icons.Filled.ArrowDropDown,
                                    contentDescription = "管理“${p.name}”",
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                        }
                    },
                )
                DropdownMenu(expanded = menuFor == p.id, onDismissRequest = { menuFor = null }) {
                    DropdownMenuItem(text = { Text("编辑…") }, onClick = { menuFor = null; onEdit(p) })
                    DropdownMenuItem(
                        text = { Text("创建副本") },
                        onClick = { menuFor = null; onDuplicate(p) },
                    )
                    DropdownMenuItem(text = { Text("删除…") }, onClick = { menuFor = null; onDelete(p) })
                }
            }
        }
        AssistChip(
            onClick = onNew,
            label = { Text("新建配置方案") },
            leadingIcon = {
                Icon(Icons.Filled.Add, contentDescription = null, Modifier.size(AssistChipDefaults.IconSize))
            },
        )
    }
}

/**
 * Create or edit a profile: its name and its colour, decided together. They were two flows —
 * a name dialog at creation, "Change colour…" afterwards — which meant every profile started
 * colourless-looking until the user went hunting for a menu item, and the accent is exactly the
 * signal that has to be there from the first moment (it is all a bound host card's chip and a
 * pinned card's tint have to go on).
 *
 * Names must be unique case-insensitively: two "Work" chips in a menu are ambiguous, and a
 * `punktfunk://…?profile=Work` link would have to refuse rather than guess. [taken] is the live
 * duplicate check, which lets an edit keep its own name (and change only its case).
 */
@Composable
internal fun ProfileEditorDialog(
    title: String,
    confirmLabel: String,
    initialName: String,
    initialAccent: String?,
    creating: Boolean,
    taken: (String) -> Boolean,
    onConfirm: (name: String, accent: String?) -> Unit,
    onDismiss: () -> Unit,
) {
    var name by remember { mutableStateOf(initialName) }
    var accent by remember { mutableStateOf(initialAccent) }
    val trimmed = name.trim()
    val duplicate = trimmed.isNotEmpty() && taken(trimmed)
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            ProfileEditorFields(
                name = name,
                accent = accent,
                duplicate = duplicate,
                creating = creating,
                onNameChange = { name = it },
                onAccentChange = { accent = it },
            )
        },
        confirmButton = {
            TextButton(
                enabled = trimmed.isNotEmpty() && !duplicate,
                onClick = { onConfirm(trimmed, accent) },
            ) { Text(confirmLabel) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } },
    )
}

/**
 * The editor's body. Extracted from [ProfileEditorDialog] so the screenshot harness can render
 * exactly these — a focused text field inside a Dialog window never reaches idle under Robolectric,
 * so the dialog itself is uncapturable, and an eyeballed-only layout is how this shipped once with
 * the field and its caption touching.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ProfileEditorFields(
    name: String,
    accent: String?,
    duplicate: Boolean,
    creating: Boolean,
    onNameChange: (String) -> Unit,
    onAccentChange: (String?) -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        OutlinedTextField(
            value = name,
            onValueChange = onNameChange,
            label = { Text("名称") },
            placeholder = { Text("例如：游戏、工作、出差") },
            singleLine = true,
            isError = duplicate,
        )
        Text(
            when {
                duplicate -> "已存在名为“${name.trim()}”的配置方案。"
                creating -> "新方案默认继承所有默认设置。选中它之后所做的修改都会成为覆盖项。"
                else -> "颜色用于在主机卡片上标记此方案（名称放不下时尤其有用）。"
            },
            style = MaterialTheme.typography.bodySmall,
            color = if (duplicate) {
                MaterialTheme.colorScheme.error
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
        )
        Text(
            "颜色",
            style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.padding(top = 4.dp),
        )
        // A fixed 4×2 grid rather than a flow: eight colours wrapping to whatever fits the dialog
        // landed 6-then-2, which reads as a mistake. Two even rows read as a palette. The order is
        // the hue sweep from PROFILE_ACCENTS, so it looks like a spectrum rather than a bag.
        //
        // Each row FILLS the width, its swatches sharing it equally, so the palette's edges line up
        // with the name field above it and every row is the same length. A fixed swatch size left
        // the rows short of the dialog's edge and wrapped unevenly, which read as the grid having
        // run out rather than as a deliberate block.
        Column(
            verticalArrangement = Arrangement.spacedBy(SWATCH_GAP),
            modifier = Modifier.fillMaxWidth(),
        ) {
            PROFILE_ACCENTS.chunked(SWATCHES_PER_ROW).forEach { row ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(SWATCH_GAP),
                ) {
                    row.forEach { hex ->
                        Swatch(
                            colour = accentColor(hex),
                            selected = accent?.equals(hex, ignoreCase = true) == true,
                            onClick = { onAccentChange(hex) },
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        }
        // "No colour" is a real choice, not only an initial state — the chip then falls back to the
        // theme's own accent, which is what a profile made before colours existed shows. It sits
        // apart from the grid and says so in words, rather than hiding as a ninth, colourless
        // circle that breaks the palette's rhythm.
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(10.dp))
                .clickable { onAccentChange(null) }
                .padding(vertical = 4.dp),
        ) {
            Swatch(colour = null, selected = accent == null, onClick = { onAccentChange(null) })
            Text(
                "无颜色",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 12.dp),
            )
        }
    }
}

/**
 * One colour choice. The selected one keeps its size and grows a ring OUTSIDE the disc with a gap
 * between the two, plus a check — a border drawn on the disc's own edge reads as a heavier circle
 * rather than as a selection, and colour-plus-check survives a reader who can't tell two of these
 * hues apart. The ring's space is always reserved, so picking never nudges the grid.
 *
 * `null` is "no colour": the surface's own variant, outlined so it reads as an empty slot rather
 * than a dark swatch.
 */
@Composable
internal fun Swatch(
    colour: Color?,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier.size(SWATCH_TOTAL),
) {
    val fill = colour ?: MaterialTheme.colorScheme.surfaceVariant
    Box(
        modifier = modifier
            .aspectRatio(1f)
            .clip(CircleShape)
            .then(
                if (selected) {
                    Modifier.border(2.dp, MaterialTheme.colorScheme.onSurface, CircleShape)
                } else {
                    Modifier
                },
            )
            .clickable(onClick = onClick)
            .semantics { contentDescription = if (colour == null) "无颜色" else "颜色" },
        contentAlignment = Alignment.Center,
    ) {
        Box(
            Modifier
                // Padding, not a fixed size: the disc has to scale with a swatch that shares its
                // row's width, while the gap that makes the selection ring read stays constant.
                .fillMaxSize()
                .padding(RING_GAP)
                .clip(CircleShape)
                .background(fill)
                .then(
                    if (colour == null) {
                        Modifier.border(1.dp, MaterialTheme.colorScheme.outline, CircleShape)
                    } else {
                        Modifier
                    },
                ),
            contentAlignment = Alignment.Center,
        ) {
            if (selected) {
                Icon(
                    Icons.Filled.Check,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                    // These hues are all light enough that a near-black check is the readable one;
                    // the empty slot is dark, so it takes the surface's foreground instead.
                    tint = if (colour == null) {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    } else {
                        Color(0xFF1B1633)
                    },
                )
            }
        }
    }
}

/**
 * The palette's geometry. [SWATCHES_PER_ROW] divides [PROFILE_ACCENTS] exactly — that is the whole
 * reason the palette has ten colours — so both rows are full. [SWATCH_TOTAL] is only the fallback
 * footprint for a swatch outside the grid (the "no colour" one); in the grid a swatch takes an
 * equal share of the row instead.
 */
private const val SWATCHES_PER_ROW = 5
private val SWATCH_TOTAL = 44.dp
private val RING_GAP = 5.dp
private val SWATCH_GAP = 10.dp

/**
 * Deleting a profile is not destructive to anything but the profile — a host bound to it falls
 * back to the default settings and a card pinned to it disappears, neither of which is an error.
 * The warning counts both so the consequence is stated rather than discovered.
 */
@Composable
internal fun DeleteProfileDialog(
    profile: StreamProfile,
    boundHosts: Int,
    pinnedCards: Int,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("删除“${profile.name}”？") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val consequences = buildList {
                    if (boundHosts > 0) {
                        add("$boundHosts 台主机将回退到默认设置")
                    }
                    if (pinnedCards > 0) {
                        add("$pinnedCards 张固定卡片将消失")
                    }
                }
                Text(
                    if (consequences.isEmpty()) {
                        "没有主机使用此方案。"
                    } else {
                        consequences.joinToString("，") + "。"
                    },
                )
                Text(
                    "它覆盖的设置不会丢失——默认设置保持原样。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = { TextButton(onClick = onConfirm) { Text("删除") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } },
    )
}

/**
 * The per-host half of profiles, inside the host's Edit sheet: which profile a plain tap uses
 * (the binding — the one thing that IS sticky; "Connect with ▸" on a card never rebinds), and which
 * profiles get their own card in the host list.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun HostProfileBinding(
    profiles: List<StreamProfile>,
    boundId: String?,
    onBind: (String?) -> Unit,
    pins: List<String>,
    onTogglePin: (String) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    val bound = profiles.firstOrNull { it.id == boundId }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { expanded = it }) {
            OutlinedTextField(
                value = bound?.name ?: "默认设置",
                onValueChange = {},
                readOnly = true,
                label = { Text("配置方案") },
                trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded) },
                modifier = Modifier
                    .menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable)
                    .fillMaxWidth(),
            )
            ExposedDropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                DropdownMenuItem(
                    text = { Text("默认设置") },
                    onClick = { onBind(null); expanded = false },
                )
                profiles.forEach { p ->
                    DropdownMenuItem(
                        text = { Text(p.name) },
                        onClick = { onBind(p.id); expanded = false },
                    )
                }
            }
        }
        Text(
            "点按此主机时使用的配置方案。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            "固定的卡片",
            style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.padding(top = 8.dp),
        )
        Text(
            "固定的方案会在此主机旁生成独立卡片——一键连接，无需进入菜单。" +
                "固定不会改变默认方案。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        profiles.forEach { p ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(p.name, modifier = Modifier.weight(1f))
                Checkbox(checked = p.id in pins, onCheckedChange = { onTogglePin(p.id) })
            }
        }
    }
}

/** The accent marker a profile's chip and its pinned cards wear. */
@Composable
internal fun AccentDot(color: Color, size: Int = 10) {
    Box(Modifier.size(size.dp).clip(CircleShape).background(color))
}

/** `#RRGGBB` → a Compose colour, or null when the stored string isn't one (never a crash). */
internal fun accentColor(hex: String?): Color? {
    val h = hex?.removePrefix("#") ?: return null
    if (h.length != 6 || !h.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) return null
    return runCatching { Color(h.toLong(16) or 0xFF000000L) }.getOrNull()
}
