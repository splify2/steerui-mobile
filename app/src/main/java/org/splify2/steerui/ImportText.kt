package org.splify2.steerui

import java.net.URL
import java.net.URI

internal const val MAX_BYTES = 4 * 1024 * 1024
internal const val STEER_SUBSCRIPTION = "Подписка Steer"

private val subscriptionPath = Regex("/sub/[^/]+/[^/]+")

internal fun String.isSteerSubscription() = startsWith("https://", true) && validUrl(this, httpsOnly = true) && runCatching {
    val uri = URI(this)
    uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null &&
        uri.path.matches(subscriptionPath) && uri.path.split('/').none { it == "." || it == ".." }
}.getOrDefault(false)

internal fun String.maskSubscription() = "…" + substringAfterLast('/').takeLast(4)

internal fun String.isAmnezia(): Boolean {
    val first = removePrefix("\uFEFF").lineSequence().map { it.trim() }
        .firstOrNull { it.isNotEmpty() && !it.startsWith('#') } ?: return false
    return first.startsWith("vpn://", true) || first.startsWith("[Interface]", true)
}

internal fun validUrl(input: String, httpsOnly: Boolean = false) = runCatching {
    val url = URL(input)
    (url.protocol == "https" || !httpsOnly && url.protocol == "http") &&
        url.host.isNotEmpty() && input.none(Char::isWhitespace) && input.length <= 4096
}.getOrDefault(false)

internal fun String.isInvitation() = startsWith("xs2://") || startsWith("xs://")

internal fun String.validInvitation() =
    (startsWith("xs://") && length > 5 || startsWith("xs2://2/") && length > 8) &&
        length <= 174856 && '\n' !in this && '\r' !in this

internal enum class ImportRoute { Links, Subscription, SteerSubscription, Amnezia, XSteer }

// Keep only a public description here. The original text stays in the import dialog.
internal class ImportPreview(val route: ImportRoute, val summary: String)

// Shared by paste, camera and image. Only the existing offline importers decide
// which node schemes, mixed lists, Base64 subscriptions and profiles are valid.
internal fun previewImport(text: String, links: (String) -> String?, amnezia: (String) -> String): ImportPreview? {
    val input = text.trim()
    return when {
        input.isEmpty() || '\u0000' in input -> null
        input.isInvitation() -> if (input.validInvitation()) ImportPreview(ImportRoute.XSteer,
            if (input.startsWith("xs://")) "Профиль xsteer 1" else "Профиль xsteer 2") else null
        input.isAmnezia() -> ImportPreview(ImportRoute.Amnezia, amnezia(input))
        input.isSteerSubscription() -> ImportPreview(ImportRoute.SteerSubscription,
            "$STEER_SUBSCRIPTION · ${input.maskSubscription()}")
        validUrl(input) -> ImportPreview(ImportRoute.Subscription, "Подписка · ${URL(input).host}")
        else -> links(input)?.let { ImportPreview(ImportRoute.Links, it) }
    }
}
