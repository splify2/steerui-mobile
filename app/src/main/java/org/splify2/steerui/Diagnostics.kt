package org.splify2.steerui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

@Composable
internal fun Dns(m: MobileModel, dismiss: () -> Unit) {
    var dns by remember { mutableStateOf(m.config.dns) }
    val xs = m.config.node?.xs == true
    val valid = validDns(dns) && (!xs || ':' !in dns)
    Sheet("DNS через узел", dismiss, "Сохранить", enabled = valid, save = {
        m.update(m.config.copy(dns = dns))
        dismiss()
    }) {
        Field(if (xs) "IPv4 резолвера" else "IPv4 или IPv6 резолвера", dns, error = !valid, mono = true) { dns = it.trim() }
        SegmentedControl(listOf("1.1.1.1", "8.8.8.8", "9.9.9.9").associateWith { it }, dns) { dns = it }
        Hint("Порт 53 идёт через узел. При прямом выходе из-за сбоя xsteer DNS тоже идёт напрямую")
        if (m.config.node?.awg == true)
            Hint("Укажите адрес из AllowedIPs того же семейства, что и Address в профиле. DNS из файла не применяется")
        Divider()
        Heading("Доменные правила")
        Hint("Steer помнит адреса A и AAAA из ответов UDP до конца TTL, максимум час. Для общего IP важен последний ответ")
        Hint("Частный DNS, DoH и кэш Android могут скрыть имя. Тогда действуют правила IP и маршрут по умолчанию")
    }
}

@Composable
internal fun Journal(m: MobileModel) {
    val context = LocalContext.current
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
                if (m.logs.isEmpty() && m.blockedSummary.isEmpty()) Hint("События появятся после подключения")
                else Button("Отправить журнал", Modifier.fillMaxWidth(), Tone.Secondary) {
                    val text = buildString {
                        append("SteerUI ${BuildConfig.VERSION_NAME}, Steer ${BuildConfig.STEER_VERSION}, Android ${android.os.Build.VERSION.RELEASE}")
                        if (m.blockedSummary.isNotEmpty()) append(" · ${m.blockedSummary}")
                        m.logs.forEach { append('\n').append(it) }
                    }
                    val send = android.content.Intent(android.content.Intent.ACTION_SEND)
                        .setType("text/plain").putExtra(android.content.Intent.EXTRA_TEXT, text)
                    context.startActivity(android.content.Intent.createChooser(send, "Отправить журнал"))
                }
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
