package org.splify2.steerui

import com.google.gson.Gson
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.net.URI
import java.security.SecureRandom
import java.util.Base64

internal fun newInstallId(): String = ByteArray(16).also { SecureRandom().nextBytes(it) }
    .joinToString("") { "%02x".format(it) }

internal fun clientHeader(version: String, release: String) = "steerui-mobile/$version android/$release"

internal fun needsUpdate(version: String, minimum: String): Boolean {
    if (minimum.isBlank()) return false
    val current = version.substringBefore('-').substringBefore('+').split('.')
    val required = minimum.split('.')
    for (i in 0 until maxOf(current.size, required.size)) {
        val have = current.getOrElse(i) { "0" }.toIntOrNull() ?: return true
        val need = required.getOrElse(i) { "0" }.toIntOrNull() ?: return true
        if (have != need) return have < need
    }
    return false
}

internal fun supportUrl(value: String): String? = runCatching {
    val uri = URI(value)
    value.takeIf {
        uri.scheme.equals("https", true) && uri.rawAuthority.equals("t.me", true) &&
            uri.rawPath.length > 1 && '\\' !in value && value.length <= 2048
    }
}.getOrNull()

internal const val UPDATE_APP = "Обновите приложение"
internal const val PROFILE_LOST = "Профиль потерян"
internal const val NOT_FOUND = "Подписка не найдена"
internal const val INACTIVE = "Подписка не активна"
internal const val UNAVAILABLE = "Временно недоступно"

private fun statusLabel(status: String) = when (status) {
    "active" -> "Активна"
    "expired" -> "Срок истёк"
    "blocked" -> "Заблокирована"
    "revoked" -> "Отозвана"
    "quota" -> "Трафик исчерпан"
    "throttled" -> "Трафик исчерпан, скорость снижена"
    else -> "Неизвестный статус"
}

internal data class Location(val name: String, val country: String, val city: String)
internal data class Traffic(val used: Long, val limit: Long, val reset: String = "", val resetAt: Long = 0)
internal data class SubscriptionInfo(
    val title: String, val status: String, val reason: String = "", val expire: Long? = null,
    val traffic: Traffic? = null, val down: Long? = null, val up: Long? = null,
    val devices: Long? = null, val deviceLimit: Long? = null, val nodes: List<Location> = emptyList(),
    val minimum: String = "", val hours: Int = 12, val support: String? = null,
    val telemetry: Boolean? = null, val asked: Boolean? = null
) {
    val statusText get() = statusLabel(status)
    fun restriction(version: String, now: Long): String? = when {
        needsUpdate(version, minimum) -> UPDATE_APP
        status != "active" && status != "throttled" -> statusText
        expire != null && expire > 0 && expire <= now / 1000 -> "Срок истёк"
        else -> null
    }
}

// A 410 overrides the displayed status without replacing the last JSON policy.
internal data class InactiveSubscription(val status: String, val reason: String) {
    val label get() = statusLabel(status)
}

// Never cache the server document. In particular, enroll is a single-use invitation.
internal data class SubscriptionState(
    val info: SubscriptionInfo, val registered: Boolean, val mask: String, val error: String? = null,
    val profileLost: Boolean = false, val inactive: InactiveSubscription? = null
) {
    val statusText get() = when (error) {
        NOT_FOUND, INACTIVE -> error
        else -> inactive?.label ?: info.statusText
    }
    val reason get() = when (error) {
        NOT_FOUND, INACTIVE -> ""
        else -> inactive?.reason ?: info.reason
    }

    fun canReenroll(version: String, now: Long = System.currentTimeMillis()) =
        profileLost && info.restriction(version, now) == null

    fun restriction(version: String, now: Long = System.currentTimeMillis()): String? = when {
        error == NOT_FOUND || error == INACTIVE -> error
        inactive != null -> inactive.label
        profileLost -> info.restriction(version, now) ?: PROFILE_LOST
        else -> info.restriction(version, now) ?: if (registered) null else error ?: "Требуется регистрация"
    }
}

internal class SubscriptionDocument(val url: String, val state: SubscriptionState) {
    fun encode(): ByteArray = gson.toJson(this).toByteArray()

    companion object {
        private val gson = Gson()
        fun decode(bytes: ByteArray): SubscriptionDocument =
            gson.fromJson(bytes.decodeToString(), SubscriptionDocument::class.java)
    }
}

internal sealed interface SubscriptionResult
internal class Ordinary(val body: ByteArray) : SubscriptionResult
internal class SubscriptionFailure(
    val message: String, val retryAt: Long = 0, val inactive: InactiveSubscription? = null
) : SubscriptionResult
internal class SubscriptionReply(
    val info: SubscriptionInfo, val enrolled: Boolean?, val enroll: String?, val textMode: Boolean = false
) : SubscriptionResult

// Keys on the wire use underscores. Only accept numbers/booleans of the declared type.
private fun JsonObject.obj(key: String) = get(key)?.takeIf { it.isJsonObject }?.asJsonObject
private fun JsonObject?.primitive(key: String) = this?.get(key)?.takeIf { it.isJsonPrimitive }?.asJsonPrimitive
private fun JsonObject?.number(key: String) = primitive(key)?.takeIf { it.isNumber }?.asString
    ?.toLongOrNull()?.takeIf { it >= 0 }
private fun JsonObject?.flag(key: String) = primitive(key)?.takeIf { it.isBoolean }?.asBoolean
private fun JsonObject?.string(key: String) = primitive(key)?.takeIf { it.isString }?.asString.orEmpty().trim()

private val endpoint = Regex("""(?i)(?:\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b|[0-9a-f]*:[0-9a-f]*:[0-9a-f:]+)(?::\d+)?""")
internal fun String.publicLabel() = take(256).filterNot(Char::isISOControl).trim()
    .takeUnless { "://" in it || endpoint.containsMatchIn(it) }.orEmpty()

private fun String.publicLabel(url: String): String {
    val secret = url.substringAfterLast('/')
    if (contains(url) || secret.length >= 4 && contains(secret)) return ""
    return publicLabel()
}

internal fun parseInactive(body: ByteArray, url: String): SubscriptionFailure {
    val line = body.decodeToString().lineSequence().first().trimEnd('\uFFFD')
        .filterNot { it.isISOControl() || it.category == CharCategory.FORMAT ||
            it == '\u2028' || it == '\u2029' }
    val status = line.substringBefore(':', "").trim()
    if (status !in setOf("expired", "blocked", "revoked", "quota")) return SubscriptionFailure(INACTIVE)
    val reason = line.substringAfter(':').publicLabel(url)
    val inactive = InactiveSubscription(status, reason)
    return SubscriptionFailure(if (reason.isEmpty()) inactive.label else "${inactive.label}: $reason",
        inactive = inactive)
}

// xlink can include both old and new endpoints in a path-change event.
internal fun String.subscriptionLog() = if ("://" in this || "/sub/" in this) "…"
    else endpoint.replace(this, "…")

internal fun parseUserInfo(value: String): Map<String, Long> = value.split(';').mapNotNull { item ->
    val key = item.substringBefore('=').trim().lowercase()
    val number = item.substringAfter('=', "").trim().toLongOrNull() ?: return@mapNotNull null
    if (number < 0 || key !in setOf("upload", "download", "total", "expire")) null else key to number
}.toMap()

internal fun profileTitle(header: String): String {
    val raw = header.trim()
    if (!raw.startsWith("base64:", true)) return raw
    return runCatching {
        Base64.getDecoder().decode(raw.substringAfter(':').trim()).decodeToString(throwOnInvalidSequence = true).trim()
    }.getOrDefault("")
}

private fun jsonV1(text: String): JsonObject? {
    if (!text.startsWith('{')) return null
    return runCatching {
        val reader = JsonReader(text.reader()).apply { strictness = Strictness.STRICT }
        val root = JsonParser.parseReader(reader).asJsonObject
        root.takeIf { reader.peek() == JsonToken.END_DOCUMENT && it.number("version") == 1L }
    }.getOrNull()
}

internal fun parseSubscription(body: ByteArray, url: String, header: (String) -> String?): SubscriptionResult {
    val text = body.decodeToString().removePrefix("\uFEFF").trim()
    val json = jsonV1(text)
    // The only non-JSON Steer representation is a single xs2 invitation.
    if (json == null && !(text.startsWith("xs2://2/") && text.validInvitation())) return Ordinary(body)
    val secret = url.substringAfterLast('/')
    fun clean(value: String) = value.publicLabel(url)
    val user = parseUserInfo(header("subscription-userinfo").orEmpty())
    val traffic = json?.obj("traffic")
    val speed = json?.obj("speed")
    val devices = json?.obj("devices")
    val telemetry = json?.obj("telemetry")
    val hours = json.number("update_hours") ?: header("profile-update-interval")?.trim()?.toLongOrNull()
    val nodes = json?.get("nodes")?.takeIf { it.isJsonArray }?.asJsonArray?.mapNotNull {
        if (!it.isJsonObject) return@mapNotNull null
        val item = it.asJsonObject
        val name = clean(item.string("name"))
        if (name.isBlank()) null else Location(name, clean(item.string("country")), clean(item.string("city")))
    }.orEmpty()
    val info = SubscriptionInfo(
        title = clean(json.string("title")).ifBlank {
            clean(profileTitle(header("profile-title").orEmpty())).ifBlank { STEER_SUBSCRIPTION }
        },
        status = if (json == null) "active" else json.string("status"),
        reason = clean(json.string("reason")),
        expire = json.number("expire") ?: user["expire"],
        traffic = when {
            traffic != null -> Traffic(traffic.number("used") ?: 0, traffic.number("limit") ?: 0,
                traffic.string("reset"), traffic.number("reset_at") ?: 0)
            user.keys.any { it != "expire" } -> {
                val up = user["upload"] ?: 0
                Traffic(up + minOf(Long.MAX_VALUE - up, user["download"] ?: 0), user["total"] ?: 0)
            }
            else -> null
        },
        down = speed.number("down_mbps"), up = speed.number("up_mbps"),
        devices = devices.number("used"), deviceLimit = devices.number("limit"), nodes = nodes,
        minimum = json?.obj("min_client").string("steerui-mobile"),
        hours = hours?.takeIf { it in 1..Int.MAX_VALUE.toLong() }?.toInt() ?: 12,
        support = supportUrl(json.string("support").ifEmpty { header("support-url").orEmpty() })
            ?.takeUnless { secret.length >= 4 && it.contains(secret) },
        telemetry = telemetry.flag("allowed"), asked = telemetry.flag("asked")
    )
    val invite = (if (json == null) text else json.string("enroll")).takeIf {
        it.startsWith("xs2://2/") && it.validInvitation() && it.none(Char::isWhitespace) && '\u0000' !in it
    }
    return SubscriptionReply(info, json?.obj("install").flag("enrolled"), invite, json == null)
}
