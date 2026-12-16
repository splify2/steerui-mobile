package org.splify2.steerui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.URL

@Composable
internal fun Nodes(m: MobileModel) {
    val c = m.config
    var adding by rememberSaveable { mutableStateOf(false) }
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
                    R.drawable.an_gauge, enabled = !m.testing && visible.any { !it.packet }) { m.test(visible.filterNot { it.packet }) }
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
                Hint("Сканируйте QR-код, вставьте ссылки, укажите URL подписки или откройте файл .conf")
                Hint("AmneziaVPN · AmneziaWG · WireGuard")
                Hint("xsteer 1 и 2 · VLESS · Hysteria2 · Trojan · Shadowsocks · VMess · SOCKS5")
            }
        } else item {
            if (m.tunnel.started && (m.tunnel.path != null || m.tunnel.awg != null || visible.any { it.packet }))
                Hint("Смена профиля xsteer или AWG перезапустит VPN. Защита ненадолго прервётся")
            Hint(when {
                visible.isEmpty() -> "Узлы не найдены"
                visible.any { it.awg } -> "Замер 204 недоступен для AWG. Статистика туннеля — на экране VPN"
                visible.any { it.xs } -> "Замер xsteer — в профиле"
                else -> "Замер проверяет HTTPS через видимые узлы"
            }, Modifier.padding(vertical = 8.dp))
        }
        items(visible, key = { it.id }) { node ->
            val selected = node.id == c.selected
            if (node.xs) {
                val status = (if (m.tunnel.active == node.id) "Активен · " else "") +
                    if (node.subscription) m.subscriptionStatus(node) else m.xs.profiles[node.id].status(node)
                ListRow(node.title, (if (selected) "Выбран · " else "") + status, selected = selected,
                    click = {
                        if (m.xs.profiles[node.id]?.usable == true && m.subscriptions.allowed(node))
                            m.update(c.copy(selected = node.id), switch = true)
                        m.xs.open(node)
                    }) {
                    IconButton(R.drawable.an_right, "Открыть профиль") { m.xs.open(node) }
                    IconButton(R.drawable.an_trash, "Удалить профиль",
                        m.available && !m.waiting && !m.saving && m.xs.checking != node.id && !m.subscriptions.busy(node) &&
                            (!m.tunnel.started || m.tunnel.active.isNotEmpty() && m.tunnel.active != node.id)) {
                        removing = node
                    }
                }
                return@items
            }
            val latency = m.latency[node.id]
            ListRow(node.title, (if (selected) "Выбран · " else "") + "${node.protocol} · ${node.address}",
                selected = selected, click = { m.update(c.copy(selected = node.id), switch = true) }) {
                if (node.awg) {
                    if (m.tunnel.active == node.id) Badge("Активен")
                } else if (latency == null) IconButton(R.drawable.an_gauge, "Проверить узел", !m.testing) {
                    m.test(listOf(node))
                } else Button(when (latency) {
                    -2L -> "…"
                    -1L -> "Сбой"
                    else -> "$latency мс"
                }, tone = Tone.Ghost, enabled = !m.testing) { m.test(listOf(node)) }
                IconButton(R.drawable.an_trash, "Удалить узел", !node.encrypted ||
                    m.available && !m.waiting && !m.saving && (!m.tunnel.started ||
                        m.tunnel.active.isNotEmpty() && m.tunnel.active != node.id)) { removing = node }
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

private const val SINGLE_QR = "Многочастные QR-коды AmneziaVPN не поддерживаются. Используйте полный экспорт или файл .conf"

private fun describeImport(input: String) = previewImport(input, links = { text ->
    val nodes = importNodes(text, "")
    when (nodes.size) {
        0 -> null
        1 -> nodes.single().let { it.protocol.uppercase() + " · " + it.address }
        else -> "Узлов · " + nodes.size + " · " + nodes.map { it.protocol.uppercase() }.distinct().joinToString()
    }
}, amnezia = { text ->
    readAmneziaProfiles(text.toByteArray()) { outputs ->
        val protocols = (outputs.indices step 2).map { outputs[it].decodeToString().uppercase() }
        "Профили · " + protocols.size + " · " + protocols.distinct().joinToString()
    }
})

@Composable
private fun ImportDialog(dismiss: () -> Unit, model: MobileModel) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var value by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf("links") }
    var pin by remember { mutableStateOf("") }
    var alias by remember { mutableStateOf("") }
    var preview by remember { mutableStateOf<ImportPreview?>(null) }
    var reading by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }

    fun receive(qr: (() -> QrCode?)? = null, file: Uri? = null) {
        if (reading) return
        val clip = if (qr == null && file == null) model.clipboardText() else null
        reading = true
        error = ""
        scope.launch {
            try {
                val code = if (qr != null) withContext(Dispatchers.IO) { qr() } else null
                val fileText = if (file != null) {
                    val bytes = withContext(Dispatchers.IO) { context.readAmnezia(file) }
                    val url = if (bytes.size <= 16384) bytes.decodeToString().removePrefix("\uFEFF").trim() else ""
                    if (!validUrl(url)) {
                        // Keep the byte-oriented Amnezia importer for exports and .conf files.
                        model.importAmnezia { bytes }
                        dismiss()
                        return@launch
                    }
                    bytes.fill(0)
                    url
                } else null
                val text = (fileText ?: code?.text ?: clip)?.trim()
                if (text.isNullOrEmpty()) {
                    error = when {
                        qr == null -> "В буфере обмена нет текста"
                        code == null -> "На изображении не найден QR-код. Попробуйте другой снимок"
                        code.text == null -> SINGLE_QR
                        else -> "В QR-коде нет текста"
                    }
                    return@launch
                }
                val result = withContext(Dispatchers.Default) { describeImport(text) }
                if (result == null) {
                    error = "Подходящих ссылок или профилей нет." + if (qr != null) " $SINGLE_QR" else ""
                    return@launch
                }
                value = text
                preview = result
                mode = when (result.route) {
                    ImportRoute.XSteer -> "xs"
                    ImportRoute.Subscription, ImportRoute.SteerSubscription -> "url"
                    else -> "links"
                }
                pin = ""
                alias = ""
            } catch (e: CancellationException) {
                throw e
            } catch (e: AmneziaFailure) {
                error = e.reason + if (qr != null) ". $SINGLE_QR" else ""
            } catch (_: Exception) {
                error = if (file != null) "Не удалось прочитать файл"
                    else if (qr != null) "Не удалось прочитать изображение или QR-код"
                    else "Проверьте содержимое и размер данных в буфере"
            } finally { reading = false }
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) receive(file = uri)
    }

    val input = value.trim()
    val route = preview?.route ?: when {
        input.isSteerSubscription() -> ImportRoute.SteerSubscription
        mode == "url" -> ImportRoute.Subscription
        mode == "xs" || input.isInvitation() -> ImportRoute.XSteer
        input.isAmnezia() -> ImportRoute.Amnezia
        else -> ImportRoute.Links
    }
    val xs = route == ImportRoute.XSteer
    val legacy = input.startsWith("xs://")
    val steer = route == ImportRoute.SteerSubscription
    val byUrl = route == ImportRoute.Subscription || steer
    val amnezia = route == ImportRoute.Amnezia
    val valid = when {
        xs -> input.validInvitation() && (legacy || pin.toByteArray().size <= 128)
        byUrl -> validUrl(input)
        else -> input.isNotEmpty()
    }
    Sheet("Импорт узлов", dismiss, "Добавить", enabled = valid && !reading && error.isEmpty(),
        secure = true, save = {
            when (route) {
                ImportRoute.XSteer -> model.xs.add(input, if (legacy) "" else pin, alias)
                ImportRoute.Amnezia -> model.importAmnezia(alias) { input.toByteArray() }
                ImportRoute.Subscription, ImportRoute.SteerSubscription -> model.importLinks("", input)
                ImportRoute.Links -> model.importLinks(input, "")
            }
            dismiss()
        }) {
        if (reading) {
            Hint("Проверяем данные…")
            return@Sheet
        }
        val description = preview
        if (description == null) {
            SegmentedControl(mapOf("links" to "Ссылки", "xs" to "xsteer", "url" to "Подписка"), mode) {
                if (byUrl || it == "url") value = ""
                mode = it
                pin = ""
                error = ""
            }
            Field(when {
                xs -> "Приглашение xs2://2/ или xs://"
                byUrl -> "URL подписки"
                amnezia -> "Экспорт AmneziaVPN или конфигурация .conf"
                else -> "Ссылки, vpn:// или текст .conf"
            }, value, lines = if (byUrl || xs) 1 else 6, mono = true, password = xs || amnezia || byUrl) {
                value = it
                error = ""
            }
        } else {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Heading(description.summary, Modifier.weight(1f))
                IconButton(R.drawable.an_pencil, "Изменить данные") { preview = null }
            }
        }
        if (xs) {
            if (!legacy) Field("PIN, если выдан", pin, password = true,
                error = pin.toByteArray().size > 128) { pin = it }
            Field("Название профиля", alias) { alias = it.take(48) }
            Hint("Одно приглашение. Профиль зашифруем на устройстве")
        } else if (steer) {
            if (description == null) Heading("$STEER_SUBSCRIPTION · ${input.maskSubscription()}")
            Hint("Проверим подписку и зарегистрируем устройство после нажатия «Добавить»")
        } else if (byUrl) {
            if (input.startsWith("http://", true))
                Label("HTTP передаёт ссылки без шифрования", ink = colors.dangerInk)
            Hint("Загрузим список после нажатия «Добавить»")
        } else if (amnezia) {
            Field("Название профиля", alias) { alias = it.take(48) }
            Hint("Профили зашифруем на устройстве")
        } else if (description == null) {
            Hint("По одной ссылке на строку или список в Base64")
        }
        if (description == null) {
            Divider()
            Row(horizontalArrangement = Arrangement.spacedBy(An.inline)) {
                Button("Из буфера", Modifier.weight(1f), Tone.Secondary) { receive() }
                if (!xs) Button("Из файла", Modifier.weight(1f), Tone.Secondary) {
                    runCatching { picker.launch(arrayOf("*/*")) }
                        .onFailure { error = "Не удалось открыть выбор файла" }
                }
            }
            QrActions(read = { receive(it) }, error = { error = it })
            if (error.isNotEmpty()) Label(error, style = type.small, ink = colors.dangerInk)
            if (!xs) Hint("Из файла можно открыть ссылку подписки, экспорт AmneziaVPN или .conf")
        }
    }
}
