package org.splify2.steerui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

private val actions = mapOf("proxy" to "Узел", "direct" to "Напрямую", "block" to "Блок")
private val types = mapOf("domain" to "Домен", "suffix" to "Суффикс", "cidr" to "IP/CIDR")

@Composable
private fun Options(values: Map<String, String>, selected: String, onChange: (String) -> Unit) {
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        values.forEach { (key, label) ->
            FilterChip(selected == key, { onChange(key) }, { Text(label) })
        }
    }
}

@Composable
internal fun Rules(m: MobileModel) {
    val c = m.config
    var edit by remember { mutableStateOf<Int?>(null) }
    var apps by remember { mutableStateOf(false) }
    fun move(i: Int, step: Int) {
        val rules = c.rules.toMutableList()
        rules.add(i + step, rules.removeAt(i))
        m.update(c.copy(rules = rules))
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp), contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            Panel {
                Heading("По умолчанию")
                Options(actions, c.fallback) { m.update(c.copy(fallback = it)) }
                HorizontalDivider()
                Row(Modifier.fillMaxWidth().clickable { apps = true }.padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Heading("Приложения")
                        Hint((if (c.only) "Только выбранные" else "В обход VPN") + " · ${c.apps.size}")
                    }
                    Icon(Icons.Default.ChevronRight, "Настроить")
                }
            }
        }
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Heading("Порядок правил", Modifier.weight(1f))
                TextButton({ edit = c.rules.size }, enabled = c.rules.size < 512) {
                    Icon(Icons.Default.Add, null)
                    Text("Добавить")
                }
            }
            Hint("Срабатывает первое совпадение. Домены определяются по ответам DNS.")
        }
        itemsIndexed(c.rules) { index, rule ->
            Panel {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f).clickable { edit = index }) {
                        Heading("${index + 1}. ${rule.pattern}")
                        Hint("${types[rule.kind]}  →  ${actions[rule.action]}")
                    }
                    IconButton({ move(index, -1) }, enabled = index > 0) {
                        Icon(Icons.Default.KeyboardArrowUp, "Выше")
                    }
                    IconButton({ move(index, 1) }, enabled = index < c.rules.lastIndex) {
                        Icon(Icons.Default.KeyboardArrowDown, "Ниже")
                    }
                    IconButton({ edit = index }) { Icon(Icons.Default.Edit, "Изменить") }
                }
            }
        }
    }
    if (apps) AppDialog(m) { apps = false }
    edit?.let { i ->
        RuleDialog(c.rules.getOrNull(i), { edit = null }) { rule ->
            val list = c.rules.toMutableList()
            if (i < list.size) list.removeAt(i)
            if (rule != null) list.add(i, rule)
            m.update(c.copy(rules = list))
            edit = null
        }
    }
}

@Composable
private fun RuleDialog(initial: Rule?, dismiss: () -> Unit, save: (Rule?) -> Unit) {
    var kind by remember { mutableStateOf(initial?.kind ?: "suffix") }
    var pattern by remember { mutableStateOf(initial?.pattern.orEmpty()) }
    var action by remember { mutableStateOf(initial?.action ?: "proxy") }
    val valid = normalize(kind, pattern)
    AlertDialog(onDismissRequest = dismiss, title = { Text("Правило") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Options(types, kind) { kind = it }
            OutlinedTextField(pattern, { pattern = it }, singleLine = true,
                label = { Text(if (kind == "cidr") "192.0.2.0/24" else "example.org") },
                isError = valid == null && pattern.isNotEmpty())
            if (kind == "suffix") Hint("Совпадает сам домен и все поддомены.")
            if (kind == "cidr") Hint("IPv4 или IPv6 с длиной префикса.")
            Options(actions, action) { action = it }
            if (initial != null) TextButton({ save(null) }) {
                Text("Удалить правило", color = MaterialTheme.colorScheme.error)
            }
        }
    }, confirmButton = {
        TextButton({ valid?.let { save(Rule(kind, it, action)) } }, enabled = valid != null) { Text("Сохранить") }
    }, dismissButton = { TextButton(dismiss) { Text("Отмена") } })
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
    AlertDialog(onDismissRequest = dismiss, title = { Text("Приложения · ${selected.size}") }, text = {
        Column {
            Options(mapOf("skip" to "В обход", "only" to "Только эти"), if (only) "only" else "skip") {
                only = it == "only"
            }
            OutlinedTextField(search, { search = it }, label = { Text("Поиск приложений") }, singleLine = true)
            LazyColumn(Modifier.heightIn(max = 320.dp)) {
                items(list, key = { it.id }) { app ->
                    val checked = app.id in selected
                    Row(Modifier.fillMaxWidth().clickable {
                        selected = if (checked) selected - app.id else selected + app.id
                    }.padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked, onCheckedChange = null)
                        Column(Modifier.padding(start = 10.dp)) {
                            Heading(app.label)
                            Text(app.id, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
    }, confirmButton = {
        TextButton({
            m.update(m.config.copy(only = only, apps = selected))
            dismiss()
        }, enabled = !only || selected.isNotEmpty()) { Text("Сохранить") }
    }, dismissButton = { TextButton(dismiss) { Text("Отмена") } })
}
