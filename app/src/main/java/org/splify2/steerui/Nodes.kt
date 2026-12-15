package org.splify2.steerui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import java.net.URL

@Composable
internal fun Nodes(m: MobileModel) {
    val c = m.config
    var adding by remember { mutableStateOf(false) }
    var removing by remember { mutableStateOf<Node?>(null) }
    var unsubscribe by remember { mutableStateOf<String?>(null) }
    var query by remember { mutableStateOf("") }
    val visible = remember(c.nodes, query) {
        c.nodes.filter { it.title.contains(query, true) || it.address.contains(query, true) ||
            it.protocol.contains(query, true) }
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(An.row),
        contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(An.inline)) {
                Button(if (m.importing) "Импорт…" else "Импорт", Modifier.weight(1f),
                    icon = R.drawable.an_plus, enabled = !m.importing) { adding = true }
                Button(if (m.testing) "Замер…" else "Замер 204", Modifier.weight(1f), Tone.Secondary,
                    R.drawable.an_gauge, enabled = !m.testing && visible.any { !it.xs }) { m.test(visible.filterNot { it.xs }) }
            }
        }
        if (c.nodes.isNotEmpty()) item {
            Field("Поиск по узлам · ${visible.size}", query) { query = it }
        }
        if (c.urls.isNotEmpty()) item { Heading("Подписки", Modifier.padding(top = 12.dp)) }
        items(c.urls, key = { "url-" + it.digest() }) { url ->
            val source = remember(url) { url.digest() }
            ListRow(URL(url).host, "Узлов · ${c.nodes.count { it.source == source }}") {
                IconButton(R.drawable.an_refresh, "Обновить подписку", !m.importing) { m.importLinks("", url) }
                IconButton(R.drawable.an_trash, "Удалить подписку", !m.importing) { unsubscribe = url }
            }
        }
        if (c.nodes.isEmpty()) item {
            Card {
                Heading("Добавьте первый узел")
                Hint("Вставьте ссылки или укажите URL подписки")
                Hint("xsteer 1 и 2 · VLESS · Hysteria2 · Trojan · Shadowsocks · VMess · SOCKS5")
            }
        } else item {
            if (m.tunnel.started && (m.tunnel.path != null || visible.any { it.xs }))
                Hint("Смена профиля xsteer перезапустит VPN. Защита ненадолго прервётся")
            Hint(if (visible.isEmpty()) "Узлы не найдены" else if (visible.any { it.xs }) "Замер xsteer — в профиле" else "Замер проверяет HTTPS через видимые узлы",
                Modifier.padding(vertical = 8.dp))
        }
        items(visible, key = { it.id }) { node ->
            val selected = node.id == c.selected
            if (node.xs) {
                val status = (if (m.tunnel.active == node.id) "Активен · " else "") +
                    m.xs.profiles[node.id].status(node)
                ListRow(node.title, (if (selected) "Выбран · " else "") + status, selected = selected,
                    click = {
                        if (m.xs.profiles[node.id]?.usable == true)
                            m.update(c.copy(selected = node.id), switch = true)
                        m.xs.open(node)
                    }) {
                    IconButton(R.drawable.an_right, "Открыть профиль") { m.xs.open(node) }
                    IconButton(R.drawable.an_trash, "Удалить профиль",
                        m.available && !m.waiting && !m.saving && m.xs.checking != node.id &&
                            (!m.tunnel.started || m.tunnel.active.isNotEmpty() && m.tunnel.active != node.id)) {
                        removing = node
                    }
                }
                return@items
            }
            val latency = m.latency[node.id]
            ListRow(node.title, (if (selected) "Выбран · " else "") + "${node.protocol} · ${node.address}",
                selected = selected, click = { m.update(c.copy(selected = node.id), switch = true) }) {
                if (latency == null) IconButton(R.drawable.an_gauge, "Проверить узел", !m.testing) {
                    m.test(listOf(node))
                } else Button(when (latency) {
                    -2L -> "…"
                    -1L -> "Сбой"
                    else -> "$latency мс"
                }, tone = Tone.Ghost, enabled = !m.testing) { m.test(listOf(node)) }
                IconButton(R.drawable.an_trash, "Удалить узел") { removing = node }
            }
        }
    }
    if (adding) ImportDialog({ adding = false }, m)
    removing?.let { node ->
        ConfirmDelete(node.title, { removing = null }) {
            m.update(c.withNodes(c.nodes - node))
            removing = null
        }
    }
    unsubscribe?.let { url ->
        ConfirmDelete("Подписка ${URL(url).host} и её узлы", { unsubscribe = null }) {
            val source = url.digest()
            m.update(c.withNodes(c.nodes.filterNot { it.source == source }).copy(urls = c.urls - url))
            unsubscribe = null
        }
    }
}

@Composable
private fun ImportDialog(dismiss: () -> Unit, model: MobileModel) {
    var value by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf("links") }
    var pin by remember { mutableStateOf("") }
    var alias by remember { mutableStateOf("") }
    val byUrl = mode == "url"
    val input = value.trim()
    val xs = !byUrl && (mode == "xs" || input.startsWith("xs2://") || input.startsWith("xs://"))
    val legacy = input.startsWith("xs://")
    val valid = when {
        xs -> (legacy || input.startsWith("xs2://2/")) && input.length <= 174856 &&
            '\n' !in input && '\r' !in input && (legacy || pin.toByteArray().size <= 128)
        byUrl -> validUrl(input)
        else -> input.isNotEmpty()
    }
    Sheet("Импорт узлов", dismiss, "Добавить", enabled = valid, secure = true, save = {
        if (xs) model.xs.add(input, if (legacy) "" else pin, alias)
        else model.importLinks(input, if (byUrl) input else "")
        dismiss()
    }) {
        SegmentedControl(mapOf("links" to "Ссылки", "xs" to "xsteer", "url" to "Подписка"), mode) {
            if (byUrl || it == "url") value = ""
            mode = it
            pin = ""
        }
        Field(if (xs) "Приглашение xs2://2/ или xs://" else if (byUrl) "URL подписки"
            else "По одной ссылке на строку", value,
            lines = if (byUrl || xs) 1 else 6, mono = true, password = xs) { value = it }
        if (xs) {
            if (!legacy) Field("PIN, если выдан", pin, password = true,
                error = pin.toByteArray().size > 128) { pin = it }
            Field("Название профиля", alias) { alias = it.take(48) }
            Hint("Одно приглашение. Профиль зашифруем на устройстве")
        } else {
            if (byUrl && input.startsWith("http://", true))
                Label("HTTP передаёт ссылки без шифрования", ink = colors.dangerInk)
            Hint("Текст или Base64. Данные хранятся на устройстве")
        }
    }
}
