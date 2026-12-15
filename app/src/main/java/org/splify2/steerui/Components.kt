package org.splify2.steerui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.*
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

@Composable
internal fun Label(text: String, modifier: Modifier = Modifier, style: TextStyle = type.body,
                   ink: Color = colors.text, lines: Int = Int.MAX_VALUE, center: Boolean = false) {
    Text(text, modifier, style = style, color = ink, maxLines = lines, overflow = TextOverflow.Ellipsis,
        textAlign = if (center) TextAlign.Center else TextAlign.Start)
}

@Composable
internal fun Heading(text: String, modifier: Modifier = Modifier) =
    Label(text, modifier, type.heading, lines = 2)

@Composable
internal fun Hint(text: String, modifier: Modifier = Modifier) =
    Label(text, modifier, type.small, colors.secondary)

@Composable
internal fun Code(text: String, modifier: Modifier = Modifier) =
    Label(text, modifier, type.code, colors.secondary)

@Composable
internal fun Glyph(id: Int, ink: Color = colors.secondary) =
    Icon(painterResource(id), null, Modifier.size(20.dp), tint = ink)

@Composable
internal fun Divider() = Box(Modifier.fillMaxWidth().height(1.dp).background(colors.border))

internal fun Modifier.tap(shape: Shape = An.control, enabled: Boolean = true,
                          role: Role = Role.Button, click: () -> Unit): Modifier = composed {
    var focus by remember { mutableStateOf(false) }
    this.clip(shape).onFocusChanged { focus = it.isFocused }
        .then(if (focus) Modifier.border(2.dp, An.accent, shape) else Modifier)
        .clickable(enabled = enabled, role = role, onClick = click)
        .sizeIn(minWidth = An.touch, minHeight = An.touch)
}

// Android 10 supports hardware shadow layers for round rects. Only floating
// elements get shadows. Cards stay flat, including the static glass verdict.
internal fun Modifier.floating(shadow: An.Shadow, radius: Int) = drawWithCache {
    val r = minOf(radius.dp.toPx(), size.height / 2)
    val paint = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
        setShadowLayer(shadow.blur.dp.toPx(), 0f, shadow.y.dp.toPx(), shadow.color.toArgb())
    }
    onDrawBehind {
        drawContext.canvas.nativeCanvas.drawRoundRect(0f, 0f, size.width, size.height, r, r, paint)
    }
}

@Composable
internal fun Card(modifier: Modifier = Modifier, glass: Boolean = false, content: @Composable ColumnScope.() -> Unit) {
    val g = colors.glass
    val surface = if (glass) Modifier.background(g.base, An.card).background(g.surface, An.card)
        .border(1.dp, g.border, An.card)
    else Modifier.background(colors.card, An.card).border(1.dp, colors.border, An.card)
    Column(modifier.fillMaxWidth().then(surface).padding(An.padCard),
        verticalArrangement = Arrangement.spacedBy(12.dp), content = content)
}

@Composable
internal fun ListRow(title: String, subtitle: String = "", index: Int? = null,
                     selected: Boolean = false, click: (() -> Unit)? = null,
                     actions: @Composable RowScope.() -> Unit = {}) {
    val bg by animateColorAsState(if (selected) colors.accentSoft else colors.card,
        tween(An.change, easing = An.ease), label = "row")
    val touch = if (click != null) Modifier.tap(An.panel, click = click) else Modifier
    Row(Modifier.fillMaxWidth().background(bg, An.panel)
        .border(1.dp, if (selected) An.accent else colors.border, An.panel).then(touch)
        .semantics { if (selected) this.selected = true }
        .padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically) {
        if (index != null) Code(index.toString(), Modifier.widthIn(min = 28.dp))
        Column(Modifier.weight(1f).padding(end = 4.dp, top = 4.dp, bottom = 4.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Label(title, style = type.body.copy(fontWeight = FontWeight.SemiBold), lines = 3)
            if (subtitle.isNotBlank()) Hint(subtitle)
        }
        actions()
    }
}

internal enum class Tone { Primary, Secondary, Ghost, Danger }

@Composable
internal fun Button(label: String, modifier: Modifier = Modifier, tone: Tone = Tone.Primary,
                    icon: Int? = null, enabled: Boolean = true, shape: Shape = An.control,
                    click: () -> Unit) {
    val ink = when (tone) {
        Tone.Primary -> An.accentOn
        Tone.Secondary -> colors.text
        Tone.Ghost -> colors.secondary
        Tone.Danger -> colors.dangerInk
    }
    val bg = when (tone) {
        Tone.Primary -> An.press
        Tone.Secondary -> colors.card
        else -> Color.Transparent
    }
    val line = when (tone) {
        Tone.Danger -> colors.dangerBorder
        Tone.Secondary -> colors.muted
        Tone.Primary -> if (colors.dark) An.accent else Color.Transparent
        else -> Color.Transparent
    }
    Row(modifier.alpha(if (enabled) 1f else .55f).background(bg, shape).border(1.dp, line, shape)
        .tap(shape, enabled, click = click).padding(horizontal = 12.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(An.inline, Alignment.CenterHorizontally),
        verticalAlignment = Alignment.CenterVertically) {
        if (icon != null) Glyph(icon, ink)
        Label(label, style = type.small.copy(fontWeight = FontWeight.Medium), ink = ink, center = true)
    }
}

@Composable
internal fun IconButton(icon: Int, label: String, enabled: Boolean = true, click: () -> Unit) {
    Box(Modifier.size(An.touch).semantics { contentDescription = label }
        .tap(enabled = enabled, click = click), contentAlignment = Alignment.Center) {
        Glyph(icon, if (enabled) colors.secondary else colors.knobOff)
    }
}

@Composable
internal fun Badge(text: String) {
    Label(text, Modifier.background(colors.field, An.badge).padding(horizontal = 8.dp, vertical = 4.dp),
        type.caption, colors.secondary)
}

@Composable
internal fun StatusDot(ready: Boolean, busy: Boolean = false) {
    Box(Modifier.size(12.dp).background(when {
        ready -> An.success
        busy -> An.warn
        else -> colors.knobOff
    }, An.dot))
}

@Composable
internal fun StatPair(label: String, value: String, modifier: Modifier = Modifier) {
    Column(modifier, verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Label(label, style = type.caption, ink = colors.secondary)
        Label(value, style = type.number)
    }
}

@Composable
internal fun Meter(fraction: Float) {
    val value = fraction.coerceIn(0f, 1f)
    Box(Modifier.fillMaxWidth().height(8.dp).clip(An.pill).background(colors.field)
        .semantics { progressBarRangeInfo = ProgressBarRangeInfo(value, 0f..1f) }) {
        Box(Modifier.fillMaxHeight().fillMaxWidth(value).background(An.accent, An.pill))
    }
}

@Composable
internal fun Skeleton() {
    Column(Modifier.semantics { contentDescription = "Загрузка" },
        verticalArrangement = Arrangement.spacedBy(An.row)) {
        repeat(3) { Box(Modifier.fillMaxWidth().height(68.dp).background(colors.skeleton, An.panel)) }
    }
}

@Composable
internal fun SegmentedControl(values: Map<String, String>, current: String, select: (String) -> Unit) {
    Row(Modifier.fillMaxWidth().background(colors.field, An.control).padding(4.dp)
        .height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        for ((key, text) in values) {
            val active = key == current
            Box(Modifier.weight(1f).fillMaxHeight().background(if (active) An.press else Color.Transparent, An.inner)
                .semantics { selected = active }.tap(An.inner, role = Role.RadioButton) { select(key) }
                .padding(4.dp), contentAlignment = Alignment.Center) {
                Label(text, style = type.small, ink = if (active) An.accentOn else colors.secondary, center = true)
            }
        }
    }
}

@Composable
internal fun Switch(label: String, checked: Boolean, enabled: Boolean = true, toggle: (Boolean) -> Unit) {
    val shift by animateFloatAsState(if (checked) 1f else 0f, tween(An.change, easing = An.ease), label = "knob")
    Row(Modifier.fillMaxWidth().semantics { toggleableState = ToggleableState(checked) }
        .tap(enabled = enabled, role = Role.Switch) { toggle(!checked) }, verticalAlignment = Alignment.CenterVertically) {
        Label(label, Modifier.weight(1f))
        Box(Modifier.size(48.dp, 28.dp).background(if (checked) An.press else colors.off, An.pill)
            .border(1.dp, if (checked) An.accent else colors.secondary, An.pill).padding(3.dp)) {
            Box(Modifier.offset(x = (20 * shift).dp).size(22.dp)
                .background(if (checked) Color.White else colors.secondary, An.dot))
        }
    }
}

@Composable
internal fun Field(label: String, value: String, lines: Int = 1, error: Boolean = false,
                   mono: Boolean = false, password: Boolean = false, change: (String) -> Unit) {
    var focus by remember { mutableStateOf(false) }
    val line = when {
        error -> colors.dangerInk
        focus -> An.accent
        else -> colors.muted
    }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Label(label, style = type.caption, ink = if (error) colors.dangerInk else colors.secondary)
        BasicTextField(value, change, Modifier.fillMaxWidth().onFocusChanged { focus = it.isFocused }
            .semantics { contentDescription = label }
            .background(colors.input, An.control).border(if (focus) 2.dp else 1.dp, line, An.control)
            .heightIn(min = An.touch).padding(12.dp),
            textStyle = (if (mono) type.code else type.body).copy(color = colors.text),
            cursorBrush = SolidColor(colors.selectedInk), singleLine = lines == 1,
            keyboardOptions = if (password) KeyboardOptions(keyboardType = KeyboardType.Password)
                else KeyboardOptions.Default,
            visualTransformation = if (password) PasswordVisualTransformation() else VisualTransformation.None,
            minLines = minOf(lines, 4), maxLines = lines)
    }
}

@Composable
internal fun Sheet(title: String, dismiss: () -> Unit, confirm: String, enabled: Boolean = true,
                   danger: Boolean = false, scroll: Boolean = true, closeOnly: Boolean = false, secure: Boolean = false, save: () -> Unit,
                   body: @Composable ColumnScope.() -> Unit) {
    Dialog(onDismissRequest = dismiss, properties = DialogProperties(usePlatformDefaultWidth = false,
        securePolicy = if (secure) SecureFlagPolicy.SecureOn else SecureFlagPolicy.Inherit)) {
        Box(Modifier.fillMaxSize().imePadding().padding(16.dp), contentAlignment = Alignment.Center) {
            Column(Modifier.widthIn(max = 520.dp).fillMaxWidth().floating(An.dialog, 16).background(colors.card, An.card)
                .border(1.dp, colors.border, An.card).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Label(title, style = type.title)
                Column(Modifier.weight(1f, fill = false).then(
                    if (scroll) Modifier.verticalScroll(rememberScrollState()) else Modifier),
                    verticalArrangement = Arrangement.spacedBy(12.dp), content = body)
                Row(horizontalArrangement = Arrangement.spacedBy(An.inline)) {
                    if (!closeOnly) Button("Отмена", Modifier.weight(1f), Tone.Ghost, click = dismiss)
                    Button(confirm, Modifier.weight(1f), if (danger) Tone.Danger else Tone.Primary,
                        enabled = enabled, click = save)
                }
            }
        }
    }
}

@Composable
internal fun ConfirmDelete(title: String, dismiss: () -> Unit, remove: () -> Unit) {
    Sheet("Удалить?", dismiss, "Удалить", danger = true, save = remove) { Label(title) }
}
