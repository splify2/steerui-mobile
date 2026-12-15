package org.splify2.steerui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.style.TextOverflow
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
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { adding = true }, enabled = !m.importing, modifier = Modifier.weight(1f)) {
                Icon(Icons.Default.Add, null)
                Text("Импорт")
            }
            OutlinedButton(onClick = { m.test(visible) }, enabled = !m.testing && visible.isNotEmpty(),
                modifier = Modifier.weight(1f), contentPadding = PaddingValues(6.dp)) {
                Icon(Icons.Default.Speed, null)
                Text(if (m.testing) " Замер…" else " Замер 204")
            }
        }
        if (m.importing || m.testing) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (c.nodes.isNotEmpty()) OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(),
            label = { Text("Поиск по узлам · ${visible.size}") }, singleLine = true,
            leadingIcon = { Icon(Icons.Default.Search, null) })
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp),
            contentPadding = PaddingValues(bottom = 16.dp)) {
            if (c.urls.isNotEmpty()) item { Heading("Подписки") }
            items(c.urls, key = { it.digest() }) { url ->
                val source = remember(url) { url.digest() }
                Panel {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Heading(URL(url).host)
                            Hint("Узлов · ${c.nodes.count { it.source == source }}")
                        }
                        IconButton({ m.importLinks("", url) }, enabled = !m.importing) {
                            Icon(Icons.Default.Refresh, "Обновить подписку")
                        }
                        IconButton({ unsubscribe = url }, enabled = !m.importing) {
                            Icon(Icons.Default.DeleteOutline, "Удалить подписку")
                        }
                    }
                }
            }
            if (c.nodes.isEmpty()) item {
                Panel {
                    Heading("Добавьте первый узел")
                    Hint("Вставьте одну или несколько ссылок либо укажите URL подписки.")
                    Hint("VLESS · Hysteria2 · Trojan · Shadowsocks · VMess · SOCKS5")
                }
            } else item {
                Hint("Выберите узел касанием. Замер проверяет HTTPS через каждый видимый узел.")
            }
            items(visible, key = { it.id }) { node ->
                val selected = node.id == c.selected
                val latency = m.latency[node.id]
                val choose = { m.update(c.copy(selected = node.id), switch = true) }
                Surface(Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).clickable(onClick = choose),
                    color = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface) {
                    Row(Modifier.padding(start = 12.dp, end = 4.dp, top = 9.dp, bottom = 9.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected, onClick = null)
                        Column(Modifier.weight(1f).padding(horizontal = 10.dp)) {
                            Heading(node.title)
                            Text("${node.protocol.uppercase()} · ${node.address}",
                                style = MaterialTheme.typography.bodySmall, maxLines = 2,
                                overflow = TextOverflow.Ellipsis)
                        }
                        TextButton(onClick = { m.test(listOf(node)) }, enabled = !m.testing,
                            contentPadding = PaddingValues(3.dp)) {
                            when (latency) {
                                null -> Icon(Icons.Default.Speed, "Проверить узел")
                                -2L -> Text("…")
                                -1L -> Text("Сбой")
                                else -> Text("$latency мс")
                            }
                        }
                        IconButton({ removing = node }) { Icon(Icons.Default.DeleteOutline, "Удалить узел") }
                    }
                }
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
private fun ConfirmDelete(title: String, dismiss: () -> Unit, remove: () -> Unit) {
    AlertDialog(onDismissRequest = dismiss, title = { Text("Удалить?") }, text = { Text(title) },
        confirmButton = { TextButton(remove) { Text("Удалить") } },
        dismissButton = { TextButton(dismiss) { Text("Отмена") } })
}

@Composable
private fun ImportDialog(dismiss: () -> Unit, model: MobileModel) {
    var value by remember { mutableStateOf("") }
    var byUrl by remember { mutableStateOf(false) }
    val input = value.trim()
    val valid = input.isNotEmpty() && (!byUrl || runCatching {
        val url = URL(input)
        url.protocol in setOf("https", "http") && url.host.isNotEmpty() && input.none(Char::isWhitespace)
    }.getOrDefault(false))
    AlertDialog(onDismissRequest = dismiss, title = { Text("Импорт узлов") }, text = {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(!byUrl, { byUrl = false }, { Text("Ссылки") })
                FilterChip(byUrl, { byUrl = true }, { Text("Подписка") })
            }
            OutlinedTextField(value, { value = it }, Modifier.fillMaxWidth(),
                label = { Text(if (byUrl) "URL подписки" else "По одной ссылке на строку") },
                minLines = if (byUrl) 1 else 4, maxLines = 6)
            if (byUrl && input.startsWith("http://", true)) {
                Text("HTTP передаёт ссылку и узлы без шифрования.", color = MaterialTheme.colorScheme.error)
            }
            Hint("Текст или Base64. Данные хранятся на устройстве.")
        }
    }, confirmButton = {
        TextButton(onClick = {
            model.importLinks(input, if (byUrl) input else "")
            dismiss()
        }, enabled = valid) { Text("Добавить") }
    }, dismissButton = { TextButton(dismiss) { Text("Отмена") } })
}
