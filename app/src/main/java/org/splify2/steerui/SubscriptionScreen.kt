package org.splify2.steerui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.delay
import java.text.NumberFormat
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

private fun shortDate(seconds: Long, pattern: String = "dd.MM") = runCatching {
    DateTimeFormatter.ofPattern(pattern).withZone(ZoneId.systemDefault()).format(Instant.ofEpochSecond(seconds))
}.getOrDefault("—")

private fun Traffic.description(): String {
    val format = NumberFormat.getNumberInstance(Locale.forLanguageTag("ru")).apply { maximumFractionDigits = 1 }
    val unit = if (maxOf(limit, used) in 1 until 1_000_000_000L) "МБ" else "ГБ"
    val divisor = if (unit == "МБ") 1e6 else 1e9
    val current = format.format(used / divisor)
    val volume = if (limit == 0L) "$current $unit · без лимита" else "$current из ${format.format(limit / divisor)} $unit"
    return when {
        resetAt <= 0 -> volume
        reset == "month" -> "$volume, сброс ${shortDate(resetAt, "d")}-го"
        else -> "$volume, сброс ${shortDate(resetAt)}"
    }
}

internal fun MobileModel.subscriptionStatus(node: Node): String {
    val state = subscriptions.states[node.id]
    val status = when {
        state == null -> subscriptions.errors[node.id] ?: "Проверяем…"
        else -> state.restriction(BuildConfig.VERSION_NAME) ?: state.statusText
    }
    return "$STEER_SUBSCRIPTION · $status"
}

@Composable
internal fun SubscriptionSummary(model: MobileModel, node: Node) {
    val state = model.subscriptions.states[node.id]
    Hint(model.subscriptionStatus(node))
    if (state != null) {
        if (state.reason.isNotBlank()) Hint(state.reason)
        if (state.restriction(BuildConfig.VERSION_NAME) == null) {
            val profile = model.xs.profiles[node.id]
            if (profile != null && !profile.usable) Hint(profile.status(node))
        }
    }
}

@Composable
private fun Detail(name: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(An.inline)) {
        Hint(name, Modifier.weight(0.38f))
        Label(value, Modifier.weight(0.62f), style = type.small)
    }
}

@Composable
internal fun SubscriptionDetails(model: MobileModel, node: Node) {
    val subscriptions = model.subscriptions
    val state = subscriptions.states[node.id]
    val details = state?.info
    val busy = subscriptions.busy(node)
    val time = subscriptions.time(node)
    val next = time.next(0, force = true)
    val lost = state?.canReenroll(BuildConfig.VERSION_NAME) == true
    val retry = if (lost) time.nextReenroll else time.retryAt
    val until = maxOf(next, retry)
    var now by remember(node.id, until) { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(until) {
        while (now < until) {
            delay(minOf(1000L, until - now))
            now = System.currentTimeMillis()
        }
    }
    val context = LocalContext.current
    val error = subscriptions.errors[node.id]
    if (details != null) {
        Hint("$STEER_SUBSCRIPTION · ${state.mask}")
        val restriction = state.restriction(BuildConfig.VERSION_NAME)
        val status = state.statusText
        Label(status, style = type.verdict, ink = if (restriction == null) colors.text else colors.dangerInk)
        if (state.reason.isNotBlank()) Hint(state.reason)
        if (restriction != null && restriction != status) Label(restriction, ink = colors.dangerInk)
        if (state.error != null && state.error != restriction) Label(state.error, ink = colors.warnInk)
        details.expire?.let { Detail("Срок", if (it == 0L) "Бессрочно" else "до ${shortDate(it)}") }
        details.traffic?.let { Detail("Трафик", it.description()) }
        if (details.down != null || details.up != null)
            Detail("Скорость", "↓ ${details.down ?: "—"}  ↑ ${details.up ?: "—"} Мбит/с")
        if (details.devices != null && details.deviceLimit != null)
            Detail("Устройства", "${details.devices} из ${details.deviceLimit}")
        Detail("Статистика доступности", when {
            details.telemetry == true -> "Согласие дано"
            details.telemetry == false || details.asked == false -> "Согласия нет"
            else -> "Нет данных о согласии"
        })
    } else if (error == null) Skeleton()
    if (error != null) Label(error, ink = colors.dangerInk)
    if (retry > now) Hint(retryText(retry, now))
    if (lost) {
        Button("Зарегистрировать заново", Modifier.fillMaxWidth(),
            enabled = !busy && retry <= now && model.xs.checking != node.id) {
            subscriptions.refresh(node, reenroll = true)
        }
    }
    val seconds = (next - now + 999) / 1000
    Row(horizontalArrangement = Arrangement.spacedBy(An.inline)) {
        Button(when {
            busy -> "Обновление…"
            seconds > 60 -> "Обновить · ${(seconds + 59) / 60} мин"
            seconds > 0 -> "Обновить · $seconds с"
            else -> "Обновить"
        }, Modifier.weight(1f), enabled = !busy && next <= now && model.xs.checking != node.id) {
            subscriptions.refresh(node, force = true)
        }
        details?.support?.let(::supportUrl)?.let { url ->
            Button("Поддержка", Modifier.weight(1f), Tone.Secondary) {
                runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
                    .onFailure { model.notice("Не удалось открыть поддержку") }
            }
        }
    }
}
