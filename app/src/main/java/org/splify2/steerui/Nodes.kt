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
                    R.drawable.an_gauge, enabled = !m.testing && visible.isNotEmpty()) { m.test(visible) }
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
                Hint("VLESS · Hysteria2 · Trojan · Shadowsocks · VMess · SOCKS5")
            }
        } else item {
            Hint(if (visible.isEmpty()) "Узлы не найдены" else "Замер проверяет HTTPS через видимые узлы",
                Modifier.padding(vertical = 8.dp))
        }
        items(visible, key = { it.id }) { node ->
            val selected = node.id == c.selected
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
    val byUrl = mode == "url"
    val input = value.trim()
    Sheet("Импорт узлов", dismiss, "Добавить", enabled = input.isNotEmpty() && (!byUrl || validUrl(input)),
        save = {
            model.importLinks(input, if (byUrl) input else "")
            dismiss()
        }) {
        SegmentedControl(mapOf("links" to "Ссылки", "url" to "Подписка"), mode) { mode = it }
        Field(if (byUrl) "URL подписки" else "По одной ссылке на строку", value,
            lines = if (byUrl) 1 else 6, mono = true) { value = it }
        if (byUrl && input.startsWith("http://", true))
            Label("HTTP передаёт ссылки без шифрования", ink = colors.dangerInk)
        Hint("Текст или Base64. Данные хранятся на устройстве")
    }
}
