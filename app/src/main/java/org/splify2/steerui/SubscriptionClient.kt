package org.splify2.steerui

import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter

internal const val MIN_POLL = 60_000L
internal const val MIN_REENROLL = 10 * MIN_POLL
private const val NO_DATA = "Нет данных подписки Steer"

internal data class PollTime(
    val last: Long = 0, val retryAt: Long = 0, val reenrollAt: Long = 0, val manualOnly: Boolean = false
) {
    val nextReenroll get() = maxOf(reenrollAt, retryAt)

    fun next(hours: Int, force: Boolean): Long {
        if (last == 0L) return retryAt
        val interval = if (force || retryAt > 0) MIN_POLL else hours * 3_600_000L
        return maxOf(last + interval, retryAt)
    }
}

internal fun retryText(until: Long, now: Long): String {
    val minutes = 1 + (until - now - 1).coerceAtLeast(0) / MIN_POLL
    return "Повторить через $minutes мин"
}

internal fun retryAfter(header: String?, now: Long): Long {
    val value = header.orEmpty().trim()
    val seconds = value.toLongOrNull()
    val date = if (seconds != null) now + seconds.coerceIn(0, (Long.MAX_VALUE - now) / 1000) * 1000
        else runCatching { ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME)
            .toInstant().toEpochMilli() }.getOrDefault(now)
    return maxOf(now + MIN_POLL, date)
}

private fun HttpURLConnection.inactive(url: String): SubscriptionFailure {
    val fallback = SubscriptionFailure(INACTIVE)
    return try {
        val type = getHeaderField("Content-Type")?.substringBefore(';')?.trim()
        if (type != null && !type.equals("text/plain", true)) return fallback
        val input = errorStream ?: return fallback
        input.use {
            val bytes = ByteArray(200)
            var size = 0
            while (size < bytes.size) {
                val count = it.read(bytes, size, bytes.size - size)
                if (count <= 0) break
                size += count
                if ((size - count until size).any { i -> bytes[i] == 10.toByte() || bytes[i] == 13.toByte() }) break
            }
            parseInactive(bytes.copyOf(size), url)
        }
    } catch (_: Exception) {
        // A broken error body must never turn a denial into a transient error.
        fallback
    }
}

// Called from the excluded application UID. The original host is the only one
// allowed to receive the install header, even after a relative redirect.
internal fun fetchSubscription(
    url: String, install: String, client: String, reenroll: Boolean = false,
    open: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection }
): SubscriptionResult {
    val start = System.nanoTime()
    try {
        val origin = URL(url)
        var target = origin
        repeat(4) {
            val connection = open(target)
            try {
                connection.instanceFollowRedirects = false
                connection.useCaches = false
                connection.connectTimeout = 10_000
                connection.readTimeout = 15_000
                connection.setRequestProperty("Accept", "application/json")
                connection.setRequestProperty("x-steer-install", install)
                connection.setRequestProperty("x-steer-client", client)
                if (reenroll) connection.setRequestProperty("x-steer-reenroll", "1")
                when (connection.responseCode) {
                    301, 302, 303, 307, 308 -> {
                        val next = URL(target, requireNotNull(connection.getHeaderField("Location")))
                        if (!origin.host.equals(next.host, true) || next.protocol != origin.protocol ||
                            (if (next.port < 0) next.defaultPort else next.port) != (if (origin.port < 0) origin.defaultPort else origin.port) ||
                            next.userInfo != null) return SubscriptionFailure("Перенаправление запрещено")
                        target = next
                    }
                    200 -> {
                        val body = connection.inputStream.use { input ->
                            val output = ByteArrayOutputStream()
                            val buffer = ByteArray(16384)
                            while (true) {
                                if (System.nanoTime() - start > 30_000_000_000L) return SubscriptionFailure(UNAVAILABLE)
                                val n = input.read(buffer)
                                if (n < 0) break
                                if (output.size() + n > MAX_BYTES) return SubscriptionFailure("Файл больше 4 МиБ")
                                output.write(buffer, 0, n)
                            }
                            output.toByteArray()
                        }
                        return parseSubscription(body, url, connection::getHeaderField)
                    }
                    404 -> return SubscriptionFailure(NOT_FOUND)
                    410 -> return connection.inactive(url)
                    429 -> return SubscriptionFailure("Слишком частые запросы",
                        retryAfter(connection.getHeaderField("Retry-After"), System.currentTimeMillis()))
                    503 -> return SubscriptionFailure(UNAVAILABLE)
                    else -> return SubscriptionFailure("Не удалось обновить подписку")
                }
            } finally { connection.disconnect() }
        }
        return SubscriptionFailure("Слишком много перенаправлений")
    } catch (_: Exception) {
        // Network exceptions may include the full URL. Never return their text.
        return SubscriptionFailure(UNAVAILABLE)
    }
}

internal fun SubscriptionState.failed(failure: SubscriptionFailure): SubscriptionState {
    val denied = failure.inactive != null || failure.message == NOT_FOUND || failure.message == INACTIVE
    return copy(
        registered = registered && !denied,
        profileLost = profileLost && !denied,
        inactive = if (denied) failure.inactive else inactive,
        error = failure.message.takeIf { failure.inactive == null }
    )
}

// One update of one subscription. Persist the attempt before sending the
// audited request so a restart or a failed bootstrap cannot repeat it.
internal class SubscriptionSession(
    initial: PollTime, private val persist: (PollTime) -> Unit,
    private val fetch: (reenroll: Boolean) -> SubscriptionResult,
    val now: () -> Long = System::currentTimeMillis
) {
    var time = initial
        private set

    private fun save(value: PollTime) {
        persist(value)
        time = value
    }

    fun poll(hours: Int, force: Boolean): SubscriptionResult? {
        val start = now()
        if (start < time.next(hours, force)) return null
        return send(time.copy(last = start, retryAt = 0), reenroll = false)
    }

    private fun send(started: PollTime, reenroll: Boolean): SubscriptionResult {
        save(started)
        val result = fetch(reenroll)
        if (result is SubscriptionFailure && result.retryAt > 0) save(time.copy(retryAt = result.retryAt))
        return result
    }

    fun reenroll(manual: Boolean): SubscriptionResult? {
        if (!manual && time.manualOnly) return null
        val start = now()
        if (start < time.nextReenroll) {
            // A second loss during the cooldown must not queue a silent retry.
            if (!time.manualOnly) save(time.copy(manualOnly = true))
            return null
        }
        return send(time.copy(last = start, retryAt = 0, reenrollAt = start + MIN_REENROLL,
            manualOnly = true), reenroll = true)
    }

    fun recovered() {
        // A subsequent loss gets one new attempt, still subject to the same limit.
        if (time.manualOnly) save(time.copy(manualOnly = false))
    }
}

// A manual retry (poll == null) uses the last confirmed loss. If another
// writer restored the profile in the meantime, just verify its registration.
// A regular poll can initiate recovery only from a fresh, eligible JSON reply.
internal inline fun SubscriptionSession.resolve(
    poll: SubscriptionResult?, previous: SubscriptionState?, mask: String, version: String,
    intact: Boolean, canRegister: () -> Boolean, register: (String) -> Unit
): SubscriptionState {
    val manual = poll == null
    val response = if (manual && intact) this.poll(0, force = true) ?: return requireNotNull(previous) else poll
    val state = when (response) {
        null -> requireNotNull(previous)
        is Ordinary -> return requireNotNull(previous).failed(SubscriptionFailure(NO_DATA))
        is SubscriptionFailure -> return requireNotNull(previous).failed(response)
        is SubscriptionReply -> response.applyTo(previous, mask, version, now(), intact, canRegister,
            manualOnly = !intact && time.manualOnly, register = register)
    }
    if (state.registered) recovered()
    if (intact || !state.canReenroll(version, now())) return state
    val result = reenroll(manual) ?: return state
    return when (result) {
        is Ordinary -> state.failed(SubscriptionFailure(NO_DATA))
        is SubscriptionFailure -> state.failed(result)
        is SubscriptionReply -> {
            if (result.textMode) return state.failed(SubscriptionFailure(NO_DATA))
            val updated = result.applyTo(state, mask, version, now(), false, canRegister, register = register)
            if (updated.registered) recovered()
            updated.copy(profileLost = !updated.registered && result.enrolled != false &&
                updated.info.restriction(version, now()) == null)
        }
    }
}

// Both initial registration and recovery use the same PIN-less xs2 bootstrap.
internal fun bootstrapSubscription(
    invitation: String, xsImport: (ByteArray, ByteArray?, Boolean) -> ByteArray? = Core::xsImport,
    save: (ByteArray) -> Unit
) {
    invitation.toByteArray().secret { input ->
        requireNotNull(xsImport(input, null, false)).secret(save)
    }
}

// A valid local credential belongs to the install only while the panel agrees.
// A text-only answer cannot revoke a previously received min_client or block.
internal inline fun SubscriptionReply.applyTo(
    previous: SubscriptionState?, mask: String, version: String, now: Long,
    intact: Boolean, canRegister: () -> Boolean, manualOnly: Boolean = false, register: (String) -> Unit
): SubscriptionState {
    val old = previous?.info
    val current = if (textMode && old != null) old.copy(
        title = info.title.takeUnless { it == STEER_SUBSCRIPTION } ?: old.title,
        expire = info.expire ?: old.expire, traffic = info.traffic ?: old.traffic,
        support = info.support ?: old.support, hours = info.hours
    ) else info
    val keep = intact && (enrolled == true || textMode && previous?.registered == true)
    val state = SubscriptionState(current, false, mask)
    return when {
        current.restriction(version, now) != null || keep -> state.copy(registered = keep)
        manualOnly && (textMode || enrolled == true) -> state.copy(profileLost = true)
        enroll == null && enrolled == true -> state.copy(profileLost = true)
        enroll == null && info.deviceLimit != null && info.devices != null &&
            info.devices >= info.deviceLimit -> state.copy(error = "Нет свободных мест для устройства")
        enroll == null -> state.copy(error = "Регистрация пока недоступна. Обновите подписку позже")
        !canRegister() -> state.copy(error = "Отключите VPN и повторите регистрацию")
        else -> try {
            // The one-time invitation is bound by the panel to x-steer-install.
            register(enroll)
            state.copy(registered = true)
        } catch (_: Exception) {
            state.copy(error = "Не удалось зарегистрировать устройство. Повторите попытку позже")
        }
    }
}
