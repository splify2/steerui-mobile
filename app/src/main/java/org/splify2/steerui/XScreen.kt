package org.splify2.steerui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import kotlinx.coroutines.delay
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

private val transports = mapOf("auto" to "Авто", "quic" to "QUIC", "tcp" to "TCP")

private fun rate(value: Long) = when {
    value <= 0 -> "—"
    value < 1000 -> "$value кбит/с"
    else -> String.format(Locale.getDefault(), "%.1f Мбит/с", value / 1000.0)
}

private fun latency(us: Long) = if (us <= 0) "—" else "${maxOf(1L, (us + 500) / 1000)} мс"

private fun date(seconds: Long) = runCatching {
    DateTimeFormatter.ofPattern("dd.MM.yyyy").withZone(ZoneId.systemDefault())
        .format(Instant.ofEpochSecond(seconds))
}.getOrDefault("—")

internal fun country(code: String): String =
    if (code.isEmpty()) "" else Locale.forLanguageTag("und-$code")
        .getDisplayCountry(Locale.forLanguageTag("ru")).ifEmpty { code }

internal fun XProfile?.status(node: Node) = when {
    this == null -> "Читаем профиль…"
    revoked -> "Доступ отозван"
    invalid -> "Профиль недоступен"
    pending -> "Ждём одобрения"
    expired -> "Сертификат истёк"
    version == 1 -> "TCP"
    else -> (if (node.xsChoice.length == 2) country(node.xsChoice) else node.address) +
        " · ${transports[node.xsTransport]}"
}

@Composable
internal fun XSummary(m: MobileModel, node: Node, profile: XProfile?) {
    val live = m.tunnel.active == node.id && m.tunnel.ready
    val path = m.tunnel.path.takeIf { live }
    val exit = path?.exit.orEmpty()
    val destination = profile?.nodes?.find { it.name == exit }
    val title = destination?.label?.ifEmpty { exit } ?: exit
    val until = path?.until?.takeIf { it > 0 } ?: profile?.until ?: 0L
    if (path != null) {
        if (node.subscription) {
            destination?.country?.publicLabel()?.takeIf { it.length == 2 }?.let { Heading(country(it)) }
        } else if (title.isNotBlank()) {
            Heading(listOf(title, country(destination?.country.orEmpty())).filter { it.isNotBlank() }.joinToString(" · "))
            if (path.entry.isNotEmpty() && path.entry != exit) Code("${path.entry} → $exit")
            else if (exit != title) Code(exit)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(An.inline)) {
            Badge(if (path.quic) "QUIC" else "TCP")
            Badge(latency(path.rtt))
            Badge("↓ ${rate(path.kbps)}")
        }
    }
    if (until > 0) {
        val expired = until <= Instant.now().epochSecond
        Label(if (expired) "Сертификат истёк" else "Сертификат до ${date(until)}",
            style = type.small, ink = if (expired) colors.dangerInk else colors.secondary)
    }
    if (profile?.full == false && profile.usable) Hint("Только сети из профиля")
    if (profile?.usable == true) {
        Hint("xsteer поддерживает только IPv4. Для IPv6 доступны TCP и UDP по правилу «Напрямую», остальное блокируется")
        val actual = m.tunnel.path.takeIf { m.tunnel.active == node.id }
        if (actual?.fallback == true)
            Label("Нет связи с хабом. TCP, UDP и DNS идут напрямую", ink = colors.dangerInk)
        else if ((actual?.onFail ?: node.onFail) == "direct")
            Label("При отказе разрешён прямой выход", ink = colors.warnInk)
        else if (actual?.outage == true) Label("Трафик через хаб остановлен", ink = colors.warnInk)
    }
}

@Composable
private fun PendingProfile(x: XModel, node: Node) {
    Heading("Bootstrap · ждём одобрения")
    Hint("Провайдер должен принять заявку. Ключ уже сохранён")
    Hint("Проверяем каждые 10 секунд, пока окно открыто")
    x.errors[node.id]?.let { Label(it, ink = colors.dangerInk) }
    Button(if (x.checking == node.id) "Проверка…" else "Проверить сейчас",
        Modifier.fillMaxWidth(), enabled = x.checking.isEmpty()) { x.enroll(node) }
    LaunchedEffect(node.id) {
        while (true) {
            delay(10000)
            x.enroll(node)
        }
    }
}

@Composable
internal fun XScreen(m: MobileModel, node: Node, export: (Node) -> Unit) {
    val x = m.xs
    val info = x.profiles[node.id]
    val active = m.tunnel.active == node.id
    val path = m.tunnel.path.takeIf { active }
    val version2 = info?.version == 2
    var warnDirect by remember(node.id) { mutableStateOf(false) }
    var warnExport by remember(node.id) { mutableStateOf(false) }
    val error = x.errors[node.id]
    val nodes = info?.nodes.orEmpty()
    val compatible = nodes.filter { it.supports(node.xsTransport) }
    val countries = compatible.map { it.country }.filter { it.isNotEmpty() &&
        (!node.subscription || it.length == 2 && it.all(Char::isLetter)) }.distinct().sorted()
    val subscription = m.subscriptions.states[node.id]
    val allowed = m.subscriptions.allowed(node)
    val close = { x.details = "" }
    var feedback by remember(node.id) { mutableStateOf("") }
    LaunchedEffect(feedback) {
        if (feedback.isNotEmpty()) { delay(3000); feedback = "" }
    }
    var tab by remember(node.id) { mutableStateOf("node") }
    Sheet(node.title, close, "Готово", closeOnly = true, scroll = false, save = close) {
        when {
            !node.subscription && info == null -> Skeleton()
            !node.subscription && info?.revoked == true -> {
                Label("Доступ отозван", style = type.verdict, ink = colors.dangerInk)
                Hint(if (active) "Трафик остановлен. Выберите другой профиль или отключите VPN"
                    else "Запросите новое приглашение у провайдера")
            }
            !node.subscription && info?.invalid == true -> {
                Heading("Профиль недоступен")
                Hint("Проверьте дату устройства или импортируйте новое приглашение")
            }
            !node.subscription && info?.pending == true -> PendingProfile(x, node)
            else -> LazyColumn(verticalArrangement = Arrangement.spacedBy(An.row)) {
                if (node.subscription) {
                    item {
                        Column(verticalArrangement = Arrangement.spacedBy(An.row)) {
                            SubscriptionDetails(m, node)
                            if (allowed && info?.pending == true) PendingProfile(x, node)
                            else if (allowed && info != null && !info.usable) Hint(info.status(node))
                        }
                    }
                    val locations = subscription?.info?.nodes.orEmpty()
                    if (locations.isNotEmpty()) item { Heading("Ноды · ${locations.size}") }
                    itemsIndexed(locations) { _, location ->
                        ListRow(location.name, listOf(country(location.country), location.city)
                            .filter(String::isNotBlank).joinToString(" · "))
                    }
                    if (!allowed || info?.usable != true) return@LazyColumn
                    item { Divider() }
                }
                if (info == null) return@LazyColumn
                item {
                    Column(verticalArrangement = Arrangement.spacedBy(An.row)) {
                        Hint("${node.protocol} · ${info.status(node)}")
                        XSummary(m, node, info)
                        if (info.usable && m.config.selected != node.id) {
                            if (m.tunnel.started && !active) Hint("Смена профиля перезапустит VPN")
                            Button("Выбрать профиль", Modifier.fillMaxWidth(), enabled = info.supports(node)) {
                                m.update(m.config.copy(selected = node.id), switch = true)
                            }
                        }
                        if (version2) Hint(if (node.bootstrap) "Bootstrap · доступ одобрен"
                            else "Сертификат устройства получен")
                        if (active) {
                            Heading("Путь")
                            if (m.tunnel.terminal != null) {
                                Hint(if (node.subscription) "Переподключите VPN на главном экране"
                                    else "Трафик остановлен")
                            } else if (path == null || !m.tunnel.ready) {
                                Hint(if (path?.outage == true) "Повторяем подключение" else "Подключаемся…")
                            } else {
                                val exit = path.exit.ifBlank { "Хаб" }
                                val entry = path.entry.ifBlank { exit }
                                if (!node.subscription) Code(if (entry == exit) exit else "$entry → $exit")
                                Hint("MTU ${path.mtu} · " + if (path.datagrams) "Поток и датаграммы" else "Поток")
                                Hint("↑ ${amount(path.tx)} · ↓ ${amount(path.rx)}")
                                if (path.target > 0) Hint("Целевая скорость · ${rate(path.target)}")
                                if (version2) {
                                    Hint("Очередь · ${latency(path.queue)}   Восстановлено · ${path.recovered}")
                                    if (path.serial > 0) Hint("Каталог № ${path.serial}")
                                }
                            }
                            if (path != null) {
                                Hint("Потери · ${path.dropped}   Обрывы · ${path.resets}")
                                if (path.lastDown.isNotEmpty()) Label(path.lastDown, style = type.small, ink = colors.warnInk)
                                for ((label, count) in path.losses) {
                                    Row(Modifier.fillMaxWidth()) {
                                        Hint(label, Modifier.weight(1f))
                                        Code(count.toString())
                                    }
                                }
                            }
                        }
                        if (active && m.tunnel.terminal == null) {
                            Button("Перестроить путь", Modifier.fillMaxWidth(), Tone.Secondary,
                                R.drawable.an_refresh) {
                                m.rebuild()
                                feedback = "Перестраиваем путь…"
                            }
                            if (version2) Button("Обновить профиль", Modifier.fillMaxWidth(), Tone.Secondary) {
                                m.refreshProfile()
                                feedback = "Запросили обновление профиля"
                            }
                        }
                        if (error != null) {
                            Heading("Последняя ошибка")
                            Label(error, style = type.small, ink = colors.dangerInk)
                        }
                        if (info.usable) {
                            Divider()
                            Heading("Если хаб недоступен")
                            SegmentedControl(mapOf("drop" to "Блокировать", "direct" to "Напрямую"), node.onFail) {
                                if (it != node.onFail) {
                                    if (it == "direct") warnDirect = true else x.onFail(node, false)
                                }
                            }
                            if (node.onFail == "direct")
                                Hint("При сбое новые TCP, UDP и DNS пойдут без туннеля")
                        }
                        if (feedback.isNotEmpty()) Hint(feedback)
                        if (version2) {
                            Heading("Транспорт")
                            SegmentedControl(transports, node.xsTransport) { mode ->
                                val keep = nodes.any { it.supports(mode) &&
                                    (it.name == node.xsChoice || it.country == node.xsChoice) }
                                x.choose(node, if (keep) node.xsChoice else "", mode)
                            }
                            if (active && path?.transport != node.xsTransport)
                                Hint("Смена транспорта…")
                            Heading("Выход · ${nodes.size}")
                            ListRow("Авто", "По нагрузке и задержке", selected = node.xsChoice.isEmpty(),
                                click = { x.choose(node, "") })
                            if (!node.subscription && countries.isNotEmpty())
                                SegmentedControl(mapOf("node" to "Ноды", "country" to "Страны"), tab) { tab = it }
                            if (nodes.isNotEmpty() && compatible.isEmpty())
                                Label("Нет нод для этого транспорта", ink = colors.dangerInk)
                            else if (!info.supports(node))
                                Label("Выберите доступную ноду", ink = colors.dangerInk)
                        } else Hint("Для xsteer 1 нужен порт TCP на хабе")
                    }
                }
                if (version2 && (node.subscription || tab == "country" && countries.isNotEmpty())) {
                    itemsIndexed(countries) { _, code ->
                        ListRow(country(code), "$code · Нод ${compatible.count { it.country == code }}",
                            selected = node.xsChoice == code, click = { x.choose(node, code) })
                    }
                } else if (version2) {
                    itemsIndexed(compatible) { index, v ->
                        val measured = x.measurements[v.name]
                        val title = v.label.ifBlank { v.name.ifBlank { "Нода ${index+1}" } }
                        val key = v.name.ifEmpty { "*" }
                        val busy = x.measuring == key
                        val live = active && m.tunnel.ready && m.tunnel.path?.exit == v.name
                        val modes = when (v.modes) { 1 -> "TCP"; 2 -> "QUIC"; else -> "QUIC / TCP" }
                        val detail = listOfNotNull(
                            v.name.takeIf { it.isNotEmpty() && it != title },
                            listOf(v.country, modes, "Нагрузка ${v.load}%").filter { it.isNotBlank() }.joinToString(" · "),
                            when {
                                busy -> "Замер…"
                                measured == null -> "Каталог · ${latency(v.rtt)} · ${rate(v.kbps)}"
                                measured.kbps < 0 -> "Сбой замера"
                                else -> "Замер · ${latency(measured.rtt)} · ${rate(measured.kbps)}"
                            }
                        ).joinToString("\n")
                        ListRow(if (live) "$title · В сети" else title, detail,
                            selected = node.xsChoice == v.name && v.name.isNotEmpty(),
                            click = if (v.name.isEmpty()) null else ({ x.choose(node, v.name) })) {
                            IconButton(R.drawable.an_gauge, "Измерить путь", x.measuring.isEmpty() &&
                                (v.name.isNotEmpty() || v.selected)) { x.probe(node, v.name) }
                        }
                    }
                }
                if (version2 && (nodes.isEmpty() || node.subscription)) item {
                    val choice = if (node.subscription) node.xsChoice else ""
                    val value = x.measurements[choice]
                    Button("Измерить путь", Modifier.fillMaxWidth(), Tone.Secondary,
                        enabled = x.measuring.isEmpty()) { x.probe(node, choice) }
                    if (value != null) Hint(if (value.kbps < 0) "Сбой замера"
                        else "${latency(value.rtt)} · ${rate(value.kbps)}")
                }
                if (info.usable && !node.subscription) item {
                    Button("Экспорт профиля", Modifier.fillMaxWidth(), Tone.Secondary) { warnExport = true }
                }
            }
        }
    }
    if (warnDirect) Sheet("Разрешить прямой выход?", { warnDirect = false }, "Разрешить",
        danger = true, save = {
            warnDirect = false
            x.onFail(node, true)
        }) {
        Label("При отказе хаба сайты увидят ваш IP. TCP, UDP и DNS пойдут через сеть оператора без защиты xsteer",
            ink = colors.dangerInk)
        Hint("Явные блокировки и ограничения сетей профиля сохранятся")
    }
    if (warnExport) Sheet("Экспорт профиля", { warnExport = false }, "Выбрать файл",
        danger = true, secure = true, save = {
            warnExport = false
            export(node)
        }) {
        Label("В файле будет ссылка с приватным ключом без PIN", ink = colors.dangerInk)
        Hint("Кто получит файл, сможет подключиться от вашего имени. Храните его в безопасном месте")
    }
}
