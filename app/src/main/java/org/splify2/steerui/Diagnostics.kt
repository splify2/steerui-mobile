package org.splify2.steerui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

@Composable
internal fun Dns(m: MobileModel, dismiss: () -> Unit) {
    var dns by remember { mutableStateOf(m.config.dns) }
    val valid = validDns(dns)
    Sheet("DNS через узел", dismiss, "Сохранить", enabled = valid, save = {
        m.update(m.config.copy(dns = dns))
        dismiss()
    }) {
        Field("IPv4 резолвера", dns, error = !valid, mono = true) { dns = it.trim() }
        SegmentedControl(listOf("1.1.1.1", "8.8.8.8", "9.9.9.9").associateWith { it }, dns) { dns = it }
        Hint("Порт 53 идёт через узел. При прямом выходе из-за сбоя xsteer DNS тоже идёт напрямую")
        Divider()
        Heading("Доменные правила")
        Hint("Steer помнит адреса A и AAAA из ответов UDP до конца TTL, максимум час. Для общего IP важен последний ответ")
        Hint("Частный DNS, DoH и кэш Android могут скрыть имя. Тогда действуют правила IP и маршрут по умолчанию")
    }
}

@Composable
internal fun Journal(m: MobileModel) {
    LazyColumn(contentPadding = PaddingValues(bottom = 16.dp)) {
        item {
            Card {
                Heading("Настройки журнала")
                Switch("Замер первого запроса", m.config.trace, enabled = !m.saving) {
                    m.update(m.config.copy(trace = it))
                }
                Hint("Первый ответ и повторы после паузы от 25 с. Без имён, адресов и ключей")
                if (m.config.trace) Hint("Время в мс. t учитывает сон, u — время бодрствования. Номер связывает этапы потока")
                Divider()
                Heading("События Steer")
                Hint("Последние 200 строк, новые сверху. Тег в logcat — Steer")
                if (m.logs.isEmpty()) Hint("События появятся после подключения")
            }
            Spacer(Modifier.height(16.dp))
        }
        items(m.logs.asReversed()) { line ->
            SelectionContainer {
                Label(line, Modifier.padding(vertical = 8.dp), type.code,
                    if ("[warn]" in line) colors.warnInk else colors.text)
            }
            Divider()
        }
    }
}
