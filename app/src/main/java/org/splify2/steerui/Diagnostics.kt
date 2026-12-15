package org.splify2.steerui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp

@Composable
internal fun Dns(m: MobileModel) {
    var dns by remember(m.config.dns) { mutableStateOf(m.config.dns) }
    val valid = validDns(dns)
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Panel {
            Heading("DNS через узел")
            Hint("Запросы на порт 53 идут через выбранный узел. Для обычного DNS узел должен поддерживать UDP.")
            OutlinedTextField(dns, { dns = it.trim() }, Modifier.fillMaxWidth(),
                label = { Text("IPv4 резолвера") }, singleLine = true, isError = !valid)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("1.1.1.1", "8.8.8.8", "9.9.9.9").forEach { ip ->
                    FilterChip(dns == ip, { dns = ip }, { Text(ip) })
                }
            }
            Button(onClick = { m.update(m.config.copy(dns = dns)) },
                enabled = valid && dns != m.config.dns, modifier = Modifier.fillMaxWidth()) {
                Text("Сохранить")
            }
        }
        Panel {
            Heading("Доменные правила")
            Hint("Steer запоминает адреса A и AAAA из ответов UDP до истечения TTL, максимум на час. Для общего IP учитывается последний ответ.")
            Hint("Частный DNS Android, DoH приложений и кэш до подключения могут скрыть имя. Тогда действуют правила IP и маршрут по умолчанию.")
        }
    }
}

@Composable
internal fun Journal(m: MobileModel) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Panel {
            Heading("Steer · stderr")
            Hint("Последние 200 строк, новые сверху. Журнал также доступен в logcat с тегом Steer.")
            if (m.logs.isEmpty()) Hint("После подключения здесь появятся события ядра.")
        }
        LazyColumn(contentPadding = PaddingValues(bottom = 16.dp)) {
            items(m.logs.asReversed()) { line ->
                SelectionContainer {
                    Text(line, Modifier.padding(vertical = 8.dp), fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        color = if ("[warn]" in line) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                }
                HorizontalDivider()
            }
        }
    }
}
