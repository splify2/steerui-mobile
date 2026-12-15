package org.splify2.steerui

import android.content.res.AssetManager
import android.graphics.Typeface
import android.graphics.fonts.Font
import android.graphics.fonts.FontFamily as AndroidFamily
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp

// CSS px map to dp for geometry and sp for type. Keep web token values
// separate from accessibility choices at the point of use.
internal object An {
    val spaces = listOf(2, 4, 6, 8, 10, 12, 14, 16, 20, 22, 28, 40).map { it.dp }
    val inline = 8.dp
    val row = 8.dp
    val block = 16.dp
    val section = 20.dp
    val padCard = PaddingValues(horizontal = 22.dp, vertical = 20.dp)
    val padBlock = PaddingValues(horizontal = 16.dp, vertical = 14.dp)
    val padRow = PaddingValues(horizontal = 16.dp, vertical = 12.dp)
    val controlSize = 40.dp
    val small = 34.dp
    val touch = maxOf(44.dp, 48.dp)
    val railWidth = 236.dp
    val card = RoundedCornerShape(16.dp)
    val panel = RoundedCornerShape(12.dp)
    val control = RoundedCornerShape(10.dp)
    val inner = RoundedCornerShape(9.dp)
    val badge = RoundedCornerShape(6.dp)
    val pill = RoundedCornerShape(9999.dp)
    val dot = CircleShape
    val ease = CubicBezierEasing(.4f, 0f, .2f, 1f)
    const val hover = 160
    const val change = 220
    const val enter = 260
    const val theme = 280
    const val collapse = 320
    val accent = Color(0xff5e72e4)
    val press = Color(0xff4453b8)
    val dnsAccent = Color(0xffc2410c) to Color(0xff9a3409)
    val violetAccent = Color(0xff7c5cff) to Color(0xff5f43d6)
    val accentOn = Color.White
    val accentLine = accent.copy(alpha = .45f)
    val focus = accent.copy(alpha = .55f)
    val success = Color(0xff2dce89)
    val warn = Color(0xffffc107)
    val danger = Color(0xfff5365c)
    val categories = listOf(accent, Color(0xff11cdef), success, Color(0xfffb6340),
        danger, Color(0xff8965e0), Color(0xff8898aa))

    data class Shadow(val y: Int, val blur: Int, val color: Color)
    val hoverShadow = Shadow(8, 20, accent.copy(alpha = .4f))
    val floating = Shadow(10, 28, Color.Black.copy(alpha = .22f))
    val dialog = Shadow(30, 70, Color(0xff0a0c14).copy(alpha = .35f))
    val toast = Shadow(10, 30, Color.Black.copy(alpha = .24f))
}

internal class Palette(val dark: Boolean) {
    private fun pair(light: Long, night: Long) = Color(if (dark) night else light)
    val page = pair(0xfff6f7f9, 0xff121317)
    val card = pair(0xffffffff, 0xff1b1d22)
    val rail = pair(0xfffbfbfd, 0xff17181c)
    val field = pair(0xfff2f4f7, 0xff23252b)
    val input = if (dark) Color(0xff1e2025) else Color.Transparent
    val inverse = pair(0xff1f2333, 0xff0f1117)
    val border = pair(0xffeceef3, 0xff2a2c33)
    val softBorder = pair(0xfff4f5f8, 0xff232529)
    val text = pair(0xff22252e, 0xffe8eaf0)
    val secondary = pair(0xff5b6478, 0xffb6bccb)
    val muted = pair(0xff6f778a, 0xff8b93a7)
    val off = pair(0xfff2f4f7, 0xff2a2d34)
    val offBorder = pair(0xffeceef3, 0xff3a3d47)
    val knobOff = pair(0xffc3c9d6, 0xff6b7180)
    val line = pair(0xffd9dee9, 0xff3a3d47)
    val accentSoft = An.accent.copy(alpha = if (dark) .22f else .12f)
    val successInk = if (dark) An.success else Color(0xff1c8f5f)
    val warnInk = pair(0xff7a5300, 0xffe5b23c)
    val dangerInk = pair(0xffc0304f, 0xffff6b86)
    val successSoft = An.success.copy(alpha = .10f)
    val warnSoft = An.warn.copy(alpha = if (dark) .10f else .08f)
    val dangerSoft = An.danger.copy(alpha = if (dark) .12f else .07f)
    val warnBorder = An.warn.copy(alpha = if (dark) .35f else .45f)
    val dangerBorder = if (dark) An.danger.copy(alpha = .45f) else Color(0xfff7c6d1)
    val scrim = if (dark) Color(0xff06080e).copy(alpha = .58f) else Color(0xff0f121c).copy(alpha = .42f)
    val skeleton = pair(0xfff2f4f7, 0xff22242a)
    val skeletonHighlight = pair(0xffe7eaf1, 0xff2b2e36)
    // 4.5:1 for small type on the selected surface.
    val selectedInk = if (dark) text else An.press
    val glass = Glass(dark)
}

internal class Glass(private val dark: Boolean) {
    fun white(day: Float, night: Float) = Color.White.copy(alpha = if (dark) night else day)
    val base = if (dark) Color(0xff111317) else Color(0xffe6eaf1)
    val surface = white(.4f, .045f)
    val chrome = white(.3f, .03f)
    val edge = white(.95f, .1f)
    val border = if (dark) Color(0xffd0e4ef).copy(alpha = .12f) else Color(0xff8c9daf).copy(alpha = .22f)
    val blur = 26.dp
    val saturation = 1.5f
    val sheenAngle = 140
    val sheen = white(.55f, .07f) to white(.06f, 0f)
    val sheenStop = if (dark) .60f else .62f
    val field = if (dark) Color.Black.copy(alpha = .2f) else white(.5f, 0f)
    val tint = white(.42f, .06f)
    val hover = white(.68f, .1f)
    val spots = listOf(An.accent.copy(alpha = if (dark) .28f else .42f),
        Color(0xff11cdef).copy(alpha = if (dark) .14f else .34f),
        if (dark) Color(0xffba60d6).copy(alpha = .14f) else Color(0xffd678e4).copy(alpha = .26f))
    val shadow = if (dark) An.Shadow(0, 8, Color.Black.copy(alpha = .35f))
        else An.Shadow(0, 16, Color(0xff8898aa).copy(alpha = .15f))
}

// Android 10+ can chain the two Unicode subsets without losing variable axes.
private fun family(assets: AssetManager, name: String, weights: List<Int>): FontFamily {
    fun subset(script: String): AndroidFamily {
        fun font(weight: Int) = Font.Builder(assets, "fonts/$name-$script.ttf")
            .setFontVariationSettings("'wght' $weight").setWeight(weight).build()
        val builder = AndroidFamily.Builder(font(weights.first()))
        weights.drop(1).forEach { builder.addFont(font(it)) }
        return builder.build()
    }
    return FontFamily(Typeface.CustomFallbackBuilder(subset("latin"))
        .addCustomFallback(subset("cyrillic")).build())
}

internal class AnType(assets: AssetManager) {
    private val sans = runCatching { family(assets, "onest", listOf(400, 500, 600)) }
        .getOrDefault(FontFamily.SansSerif)
    private val mono = runCatching { family(assets, "jetbrains-mono", listOf(400, 500)) }
        .getOrDefault(FontFamily.Monospace)
    private fun style(size: Int, height: Float, weight: Int = 400, spacing: Float = 0f) =
        TextStyle(fontFamily = sans, fontSize = size.sp, lineHeight = (size * height).sp,
            fontWeight = FontWeight(weight), letterSpacing = spacing.em, fontFeatureSettings = "tnum")
    val verdict = style(26, 1.2f, 600, -.02f)
    val title = style(22, 1.25f, 600, -.015f)
    val heading = style(15, 1.35f, 600)
    val body = style(14, 1.5f)
    val small = style(13, 1.5f)
    val caption = style(12, 1.4f)
    val micro = style(11, 1.4f)
    val code = style(12, 1.7f).copy(fontFamily = mono)
    val number = style(18, 1.35f, 600)
}

private val LocalPalette = staticCompositionLocalOf<Palette> { error("Andromeda") }
private val LocalType = staticCompositionLocalOf<AnType> { error("Andromeda") }
internal val colors: Palette @Composable get() = LocalPalette.current
internal val type: AnType @Composable get() = LocalType.current

@Composable
internal fun Andromeda(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val assets = LocalContext.current.assets
    CompositionLocalProvider(LocalPalette provides remember(dark) { Palette(dark) },
        LocalType provides remember(assets) { AnType(assets) }, content = content)
}
