package org.splify2.steerui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

internal val actions = mapOf("proxy" to "Прокси", "direct" to "Напрямую", "block" to "Блок")
private val types = mapOf("domain" to "Домен", "suffix" to "Суффикс", "cidr" to "IP/CIDR")

@Composable
internal fun Rules(m: MobileModel, lists: () -> Unit, dns: () -> Unit) {
    val c = m.config
    var edit by remember { mutableStateOf<Int?>(null) }
    var apps by remember { mutableStateOf(false) }
    fun move(i: Int, step: Int) {
        val rules = c.rules.toMutableList()
        rules.add(i + step, rules.removeAt(i))
        m.update(c.copy(rules = rules))
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(An.row),
        contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            Card {
                Heading("По умолчанию")
                SegmentedControl(actions, c.fallback) { m.update(c.copy(fallback = it)) }
                Divider()
                Row(Modifier.fillMaxWidth().tap { apps = true }, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Heading("Приложения · ${c.apps.size}")
                        Hint(if (c.only) "Только выбранные" else "В обход VPN")
                    }
                    Glyph(R.drawable.an_right)
                }
                Row(Modifier.fillMaxWidth().tap(click = dns), verticalAlignment = Alignment.CenterVertically) {
                    Heading("DNS", Modifier.weight(1f))
                    Code(c.dns, Modifier.padding(end = 8.dp))
                    Glyph(R.drawable.an_right)
                }
            }
        }
        item {
            Row(Modifier.padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                Heading("Порядок правил", Modifier.weight(1f))
                Button("Добавить", icon = R.drawable.an_plus, enabled = c.rules.size < 512) { edit = c.rules.size }
            }
            Hint("Срабатывает первое совпадение. Нажмите на правило, чтобы изменить его",
                Modifier.padding(vertical = 8.dp))
        }
        itemsIndexed(c.rules) { index, rule ->
            val list = if (rule.kind == "list") c.byId[rule.pattern] else null
            val kind = if (list != null) "Список · ${list.content.count}" else types[rule.kind]
            ListRow(list?.name ?: rule.pattern, "$kind → ${actions[rule.action]}", index + 1,
                click = { edit = index }) {
                IconButton(R.drawable.an_up, "Поднять правило", index > 0) { move(index, -1) }
                IconButton(R.drawable.an_down, "Опустить правило", index < c.rules.lastIndex) { move(index, 1) }
            }
        }
    }
    if (apps) AppDialog(m) { apps = false }
    edit?.let { i ->
        RuleDialog(c, c.rules.getOrNull(i), { edit = null }, lists) { rule ->
            val list = c.rules.toMutableList()
            if (i < list.size) list.removeAt(i)
            if (rule != null) list.add(i, rule)
            m.update(c.copy(rules = list))
            edit = null
        }
    }
}

@Composable
private fun RuleDialog(c: Settings, initial: Rule?, dismiss: () -> Unit, lists: () -> Unit, save: (Rule?) -> Unit) {
    val choices = c.lists.filter { it.content.count > 0 }
    var useList by remember { mutableStateOf(initial?.kind == "list" || initial == null && choices.isNotEmpty()) }
    var id by remember { mutableStateOf(initial?.takeIf { useList }?.pattern ?: choices.firstOrNull()?.id) }
    var kind by remember { mutableStateOf(initial?.kind?.takeIf { it in types } ?: "suffix") }
    var pattern by remember { mutableStateOf(if (useList) "" else initial?.pattern.orEmpty()) }
    var action by remember { mutableStateOf(initial?.action ?: "proxy") }
    var deleting by remember { mutableStateOf(false) }
    val valid = if (useList) choices.find { it.id == id }?.id else normalize(kind, pattern)
    Sheet("Правило", dismiss, "Сохранить", enabled = valid != null,
        save = { valid?.let { save(Rule(if (useList) "list" else kind, it, action)) } }) {
        SegmentedControl(mapOf("list" to "Список", "single" to "Одна запись"),
            if (useList) "list" else "single") { useList = it == "list" }
        if (useList) {
            if (choices.isEmpty()) {
                Hint("Добавьте список или загрузите записи по URL")
                Button("К спискам", tone = Tone.Secondary, click = lists)
            }
            for (list in choices) {
                ListRow(list.name, list.summary(), selected = list.id == id, click = { id = list.id }) {
                    if (list.id == id) Glyph(R.drawable.an_check, colors.selectedInk)
                }
            }
        } else {
            SegmentedControl(types, kind) { kind = it }
            Field(if (kind == "cidr") "Подсеть IPv4 или IPv6" else "Домен", pattern,
                error = valid == null && pattern.isNotEmpty()) { pattern = it }
            if (kind == "suffix") Hint("Сам домен и все поддомены")
            if (kind == "cidr") Code("192.0.2.0/24 · 2001:db8::/32")
        }
        Heading("Действие")
        SegmentedControl(actions, action) { action = it }
        if (initial != null) Button("Удалить правило", tone = Tone.Danger) { deleting = true }
    }
    if (deleting && initial != null)
        ConfirmDelete(c.byId[initial.pattern]?.name ?: initial.pattern, { deleting = false }) { save(null) }
}

@Composable
private fun AppDialog(m: MobileModel, dismiss: () -> Unit) {
    LaunchedEffect(Unit) { m.loadApps() }
    var selected by remember { mutableStateOf(m.config.apps) }
    var only by remember { mutableStateOf(m.config.only) }
    var search by remember { mutableStateOf("") }
    val list = remember(m.installed, search) {
        (m.installed + m.config.apps.map { Installed(it, it) }).distinctBy { it.id }
            .filter { it.label.contains(search, true) || it.id.contains(search, true) }
    }
    Sheet("Приложения · ${selected.size}", dismiss, "Сохранить", enabled = !only || selected.isNotEmpty(),
        scroll = false, save = {
            m.update(m.config.copy(only = only, apps = selected))
            dismiss()
        }) {
        LazyColumn(verticalArrangement = Arrangement.spacedBy(An.row)) {
            item {
                SegmentedControl(mapOf("skip" to "В обход", "only" to "Только эти"),
                    if (only) "only" else "skip") { only = it == "only" }
            }
            item { Field("Поиск приложений", search) { search = it } }
            items(list, key = { it.id }) { app ->
                val checked = app.id in selected
                ListRow(app.label, app.id, selected = checked, click = {
                    selected = if (checked) selected - app.id else selected + app.id
                }) { if (checked) Glyph(R.drawable.an_check, colors.selectedInk) }
            }
        }
    }
}
