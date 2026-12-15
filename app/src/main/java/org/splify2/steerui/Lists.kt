package org.splify2.steerui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.URL
import java.text.DateFormat
import java.util.Date

internal fun Destination.summary(): String = listOfNotNull("Записей · ${content.count}",
    proto.takeIf { it != "both" }, ports.takeIf { it.isNotEmpty() }).joinToString(" · ")

@Composable
internal fun Lists(m: MobileModel, rules: () -> Unit) {
    val c = m.config
    var catalog by remember { mutableStateOf(false) }
    var editing by remember { mutableStateOf<Destination?>(null) }
    var preset by remember { mutableStateOf<CatalogEntry?>(null) }
    val total = c.lists.sumOf { it.content.count }
    val busy = m.refreshing != null || m.waiting
    LazyColumn(verticalArrangement = Arrangement.spacedBy(An.row),
        contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(An.inline)) {
                Button("Создать", Modifier.weight(1f), icon = R.drawable.an_plus,
                    enabled = !busy && c.lists.size < MAX_LISTS) { editing = Destination(name = "") }
                Button("Каталог", Modifier.weight(1f), Tone.Secondary, R.drawable.an_catalog,
                    enabled = !busy && c.lists.size < MAX_LISTS) { catalog = true }
            }
        }
        item {
            Card {
                if (c.lists.isEmpty()) {
                    Heading("Домены и подсети")
                    Hint("Введите адреса, укажите URL или выберите сервис из каталога")
                } else {
                    Heading("Записей · $total из 50 000")
                    Meter(total.toFloat() / ListParser.MAX_ITEMS)
                }
                Hint("Чтобы задать маршрут, выберите список в правиле")
                if (c.lists.isNotEmpty()) Button("К правилам", tone = Tone.Secondary, click = rules)
            }
        }
        items(c.lists, key = { it.id }) { list ->
            val data = list.content
            val date = remember(data.updated) {
                DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(data.updated))
            }
            Card {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Heading(list.name, Modifier.weight(1f))
                    if (list.url.isNotEmpty()) IconButton(R.drawable.an_refresh, "Обновить список", !busy) {
                        m.refresh(list)
                    }
                    IconButton(R.drawable.an_pencil, "Изменить список", !busy) { editing = list }
                }
                Hint(list.summary())
                val source = if (list.url.isEmpty()) list.snapshot.ifEmpty { "Вручную" } else URL(list.url).host
                Code("$source · ${amount(data.size.toLong())}")
                if (m.refreshing == list.id) Hint("Обновление…")
                else if (data.updated != 0L) Hint("Обновлено $date")
                if (data.skipped > 0) Label("Пропущено строк · ${data.skipped}", ink = colors.warnInk)
                if (list.error.isNotEmpty()) {
                    Label(list.error, ink = colors.dangerInk)
                    if (data.count > 0) Hint("Сохранена предыдущая версия")
                }
                if (list.url.isNotEmpty()) {
                    Divider()
                    val previous = remember(list.id) { mutableIntStateOf(list.hours.takeIf { it > 0 } ?: 24) }
                    Switch(if (list.hours == 0) "Обновлять при подключении" else "При подключении, если старше ${list.hours} ч",
                        list.hours > 0, enabled = !busy) {
                        if (!it) previous.intValue = list.hours
                        m.update(c.replacing(list.copy(hours = if (it) previous.intValue else 0)))
                    }
                }
            }
        }
    }
    if (catalog) CatalogDialog(m.catalog, { catalog = false }) {
        catalog = false
        preset = it
        editing = Destination(name = it.name, url = if (it.sample.isEmpty()) it.url else "")
    }
    editing?.let { list ->
        DestinationDialog(m, list, preset) {
            editing = null
            preset = null
        }
    }
}

@Composable
private fun CatalogDialog(entries: List<CatalogEntry>, dismiss: () -> Unit, choose: (CatalogEntry) -> Unit) {
    var search by remember { mutableStateOf("") }
    val visible = remember(search, entries) {
        entries.filter { it.name.contains(search.trim(), true) || it.sample.contains(search.trim(), true) }
    }
    Sheet("Каталог", dismiss, "Закрыть", scroll = false, closeOnly = true, save = dismiss) {
        LazyColumn(verticalArrangement = Arrangement.spacedBy(An.row)) {
            item { Field("Сервис или адрес", search) { search = it } }
            item { Hint("Поиск по названию и записям снимка SteerUI") }
            if (visible.isEmpty()) item { Hint("Ничего не найдено") }
            items(visible) { entry ->
                val data = when {
                    entry.sample.isEmpty() -> "По URL"
                    entry.partial -> "Часть записей"
                    else -> "Офлайн"
                }
                ListRow(entry.name, "${entry.kind} · $data", click = { choose(entry) }) { Glyph(R.drawable.an_right) }
            }
        }
    }
}

@Composable
private fun DestinationDialog(m: MobileModel, original: Destination, preset: CatalogEntry?, dismiss: () -> Unit) {
    val c = m.config
    val existing = original.id in c.byId
    val references = c.referenced.count { it.id == original.id }
    var name by remember { mutableStateOf(original.name) }
    var url by remember { mutableStateOf(preset?.url ?: original.url) }
    var mode by remember { mutableStateOf(if (original.url.isEmpty()) "manual" else "url") }
    var text by remember { mutableStateOf(preset?.sample ?: original.content.manual) }
    var hours by remember { mutableStateOf(original.hours.toString()) }
    var proto by remember { mutableStateOf(original.proto) }
    var ports by remember { mutableStateOf(original.ports) }
    var deleting by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    val remote = mode == "url"
    val unique = c.lists.none { it.id != original.id && it.name.equals(name.trim(), true) }
    val valid = name.isNotBlank() && unique && ListParser.filter(proto, ports) != null &&
        if (remote) validUrl(url.trim(), httpsOnly = true) && (hours.toIntOrNull() ?: -1) in 0..8760
        else text.isNotBlank() && text.length <= MAX_MANUAL
    val load = remote && (original.url != url.trim() || original.content.count == 0)
    val confirm = if (saving) "Сохранение…" else if (load) "Загрузить" else "Сохранить"
    Sheet(if (existing) "Изменить список" else "Новый список", dismiss, confirm, enabled = valid && !saving,
        save = {
            saving = true
            error = ""
            val snapshot = when {
                remote -> ""
                preset != null && text == preset.sample -> if (preset.partial) "Часть каталога" else "Каталог"
                text == original.content.manual -> original.snapshot
                else -> ""
            }
            val draft = original.copy(name = name.trim(), proto = proto, ports = ports.trim(), snapshot = snapshot,
                url = if (remote) url.trim() else "", hours = if (remote) hours.toInt() else 24)
            val manual = text
            scope.launch {
                try {
                    val result = withContext(Dispatchers.IO) {
                        when {
                            load -> draft.copy(content = ListContent()).download(m.getApplication())
                            draft.url.isEmpty() -> draft.copy(content = manualContent(manual), error = "")
                            else -> draft
                        }
                    }
                    if (load && existing && result.error.isNotEmpty()) {
                        error = result.error
                    } else if (!m.config.replacing(result).withinLimits) {
                        error = "Лимит списков и правил — 50 000 записей и 3 МиБ"
                    } else {
                        m.update(m.config.replacing(result))
                        dismiss()
                    }
                } catch (_: Exception) {
                    error = "Проверьте записи и размер списка"
                } finally { saving = false }
            }
        }) {
        if (saving) {
            Hint(if (load) "Загружаем список…" else "Проверяем записи…")
            return@Sheet
        }
        Field("Название", name, error = !unique) { name = it.take(80) }
        if (!unique) Label("Такое название уже есть", ink = colors.dangerInk)
        if (preset != null) {
            Code(preset.source)
            if (preset.partial && !remote) Label("Снимок содержит только часть записей", ink = colors.warnInk)
        }
        if (preset == null || preset.sample.isNotEmpty())
            SegmentedControl(mapOf("manual" to "Вручную", "url" to "По URL"), mode) { mode = it }
        if (remote) {
            Field("HTTPS · текст или SRS", url, mono = true) { url = it }
            Field("Обновлять при подключении, если старше (ч)", hours,
                error = (hours.toIntOrNull() ?: -1) !in 0..8760) { hours = it.take(4) }
            Hint("0 — только вручную, максимум 8760 ч")
            if (original.content.count > 0 && !load) {
                Hint("Первые записи")
                Code(remember(original) {
                    original.content.lines.lineSequence().take(6).filter { it.isNotBlank() }.joinToString("\n") {
                        val (_, kind, value, condition) = it.split(' ')
                        val prefix = when (kind) {
                            "domain" -> "="
                            "child" -> "*."
                            else -> ""
                        }
                        prefix + value + if (condition == "-") "" else " · $condition"
                    }
                })
            }
        } else {
            Field("По одной записи на строку", text, lines = 7, mono = true) { text = it }
            Hint("example.org — с поддоменами, =example.org — только домен. Также можно указать IP и подсети IPv4 или IPv6")
            if (text.length > MAX_MANUAL) Label("Максимум 65 536 символов", ink = colors.dangerInk)
        }
        Heading("Протокол")
        SegmentedControl(mapOf("both" to "Оба", "tcp" to "TCP", "udp" to "UDP"), proto) { proto = it }
        Field("Порты · пусто для всех", ports, error = ListParser.filter(proto, ports) == null,
            mono = true) { ports = it.take(256) }
        Hint("Например, 443, 50000-65535. До 16 непересекающихся диапазонов")
        if (error.isNotEmpty()) Label(error, ink = colors.dangerInk)
        if (references > 0) Hint("Список используют правила · $references. Перед удалением измените их")
        else if (existing) Button("Удалить список", tone = Tone.Danger, enabled = !saving) { deleting = true }
    }
    if (deleting) ConfirmDelete(original.name, { deleting = false }) {
        m.update(c.copy(lists = c.lists - original))
        dismiss()
    }
}
