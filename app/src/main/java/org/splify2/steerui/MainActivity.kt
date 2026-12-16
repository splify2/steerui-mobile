package org.splify2.steerui

import android.Manifest
import android.app.Activity
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.*
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import java.util.Locale

class MainActivity : ComponentActivity() {
    private val model by viewModels<MobileModel>()
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }
    private val amnezia = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) model.importAmnezia { applicationContext.readAmnezia(uri) }
    }

    private fun importFile() {
        runCatching { amnezia.launch(arrayOf("*/*")) }
            .onFailure { model.notice("Не удалось открыть выбор файла") }
    }
    private val export = registerForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) {
        model.xs.finishExport(it)
    }
    private fun exportProfile(node: Node) {
        model.xs.beginExport(node)
        runCatching { export.launch("xsteer.txt") }.onFailure {
            model.xs.finishExport(null)
            model.notice("Не удалось открыть выбор файла")
        }
    }
    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) connect() else model.notice("Разрешение VPN не получено")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { Andromeda { SteerApp(model, ::prepareVpn, ::exportProfile, ::importFile) } }
    }
    override fun onStart() { super.onStart(); model.attach() }
    override fun onStop() { model.detach(); super.onStop() }

    private fun connect() {
        model.start()
        if (Build.VERSION.SDK_INT >= 33) notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    private fun prepareVpn() {
        if (model.config.only && model.config.apps.isEmpty()) {
            model.notice("Выберите хотя бы одно приложение в правилах")
            return
        }
        try {
            val intent = VpnService.prepare(this)
            if (intent == null) connect() else consent.launch(intent)
        } catch (_: Exception) {
            model.notice("Система не разрешила создать VPN")
        }
    }
}

private val tabs = listOf("VPN" to R.drawable.an_vpn, "Узлы" to R.drawable.an_nodes,
    "Правила" to R.drawable.an_route, "Списки" to R.drawable.an_catalog,
    "Журнал" to R.drawable.an_journal)

@Composable
private fun Navigation(page: Int, select: (Int) -> Unit) {
    Row(Modifier.fillMaxWidth().background(colors.rail).padding(4.dp),
        verticalAlignment = Alignment.CenterVertically) {
        tabs.forEachIndexed { index, (label, icon) ->
            val active = page == index
            val ink = if (active) colors.selectedInk else colors.secondary
            Column(Modifier.weight(1f).background(if (active) colors.accentSoft else Color.Transparent, An.inner)
                .semantics { selected = active }.tap(An.inner, role = Role.Tab) { select(index) }
                .padding(vertical = 8.dp), horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Glyph(icon, ink)
                Label(label, style = type.caption, ink = ink, center = true)
            }
        }
    }
}

@Composable
private fun ApplyPill(model: MobileModel) {
    Box(Modifier.fillMaxWidth().padding(vertical = 8.dp), contentAlignment = Alignment.Center) {
        Button("Переподключить VPN", Modifier.floating(An.floating, 9999), icon = R.drawable.an_refresh, shape = An.pill,
            enabled = model.available && !model.saving && model.refreshing == null && model.canConnect,
            click = model::reconnect)
    }
}

@Composable
private fun SteerApp(model: MobileModel, connect: () -> Unit, export: (Node) -> Unit, importFile: () -> Unit) {
    var page by rememberSaveable { mutableIntStateOf(0) }
    var dns by rememberSaveable { mutableStateOf(false) }
    var notice by remember { mutableStateOf("") }
    LaunchedEffect(model) {
        for (text in model.notices) {
            notice = text
            delay(4000)
            notice = ""
        }
    }
    Column(Modifier.fillMaxSize().background(colors.page).imePadding()) {
        Column(Modifier.weight(1f).fillMaxWidth().padding(horizontal = 16.dp)) {
            Row(Modifier.fillMaxWidth().padding(vertical = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(An.inline),
                verticalAlignment = Alignment.CenterVertically) {
                Label(if (page == 0) "SteerUI" else tabs[page].first, Modifier.weight(1f), type.title)
                if (page == 0) Badge("Steer ${BuildConfig.STEER_VERSION}") else {
                    val t = model.tunnel
                    StatusDot(t.ready, t.started && t.terminal == null || model.waiting)
                    Hint(when {
                        t.terminal != null -> "Трафик остановлен"
                        t.path?.fallback == true -> "Прямой выход"
                        t.path?.outage == true -> "Нет связи с хабом"
                        t.awg?.outage == true -> "Пиры не отвечают"
                        t.ready -> "VPN включён"
                        t.started || model.waiting -> "Подключение"
                        else -> "VPN выключен"
                    })
                }
            }
            when {
                model.loadError -> Hint("Не удалось прочитать settings.json. Файл сохранён без изменений")
                !model.loaded -> Skeleton()
                page == 0 -> Home(model, connect, { page = 1 }, { page = 2 }, { dns = true })
                page == 1 -> Nodes(model, importFile)
                page == 2 -> Rules(model, { page = 3 }, { dns = true })
                page == 3 -> Lists(model) { page = 2 }
                else -> Journal(model)
            }
        }
        if (notice.isNotEmpty()) Label(notice, Modifier.padding(horizontal = 16.dp)
            .fillMaxWidth().floating(An.toast, 12).background(colors.inverse, An.panel).padding(An.padRow)
            .semantics { liveRegion = LiveRegionMode.Polite }, type.small, Color.White)
        if (model.pending && page != 4) ApplyPill(model)
        Divider()
        Navigation(page) { page = it }
    }
    model.config.nodes.find { it.id == model.xs.details }?.let { XScreen(model, it, export) }
    if (dns) Dns(model) { dns = false }
}

internal fun amount(bytes: Long): String {
    val units = listOf("Б", "КиБ", "МиБ", "ГиБ", "ТиБ")
    var n = bytes.toDouble()
    var i = 0
    while (n >= 1024 && i < units.lastIndex) { n /= 1024; i++ }
    return if (i == 0) "$bytes Б" else String.format(Locale.getDefault(), "%.1f %s", n, units[i])
}

@Composable
private fun Home(m: MobileModel, connect: () -> Unit, nodes: () -> Unit, rules: () -> Unit, dns: () -> Unit) {
    val t = m.tunnel
    val current = if (t.started) m.config.nodes.find { it.id == t.active } else m.config.node
    val profile = current?.takeIf { it.xs }?.let { m.xs.profiles[it.id] }
    val preparing = m.waiting && m.refreshing != null
    val status = when {
        !m.available -> "Проверка VPN…"
        t.terminal != null -> "Трафик остановлен"
        t.path?.fallback == true -> "Трафик идёт напрямую"
        t.path?.outage == true -> "Нет связи с хабом"
        t.awg?.outage == true -> "Пиры не отвечают"
        t.ready && t.awg != null -> "Туннель готов"
        t.ready -> "VPN подключён"
        preparing -> "Обновление списков"
        t.started || m.waiting -> "Подключение…"
        profile?.pending == true -> "Ждём одобрения"
        profile?.revoked == true -> "Доступ отозван"
        profile?.invalid == true -> "Профиль недоступен"
        else -> "VPN отключён"
    }
    val action = when {
        t.started -> "Отключить"
        preparing -> "Отменить"
        current == null -> "Добавить узел"
        current.xs && !m.canConnect -> "Открыть профиль"
        else -> "Подключить"
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(bottom = 16.dp),
        verticalArrangement = Arrangement.spacedBy(An.block)) {
        Card(glass = true) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                StatusDot(t.ready, t.started || m.waiting)
                Label(status, style = type.verdict)
            }
            t.terminal?.let { Label(it, ink = colors.dangerInk) }
            if (preparing) Hint(m.config.byId[m.refreshing]?.name.orEmpty())
            if (current != null || t.started) {
                Row(Modifier.fillMaxWidth().tap {
                    if (current?.xs == true) m.xs.open(current) else nodes()
                }, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Heading(current?.title ?: "Узел вне списка")
                        if (current?.xs == true) Hint("${current.protocol} · ${profile.status(current)}")
                        else if (current != null) Code("${current.protocol} · ${current.address}")
                    }
                    Glyph(R.drawable.an_right)
                }
            } else Hint("Добавьте ссылку на узел или подписку")
            if (current?.xs == true) XSummary(m, current, profile)
            if (current?.awg == true) {
                Hint("Через узел идут только сети из AllowedIPs. Для остальных нужны правила прямого выхода")
                t.awg?.let { path ->
                    Hint("Пиров · ${path.peers}   MTU · ${path.mtu}")
                    Hint("В туннель ↑ ${amount(path.tx)} · Из туннеля ↓ ${amount(path.rx)}")
                    if (path.failed > 0) Hint("Ошибок записи в TUN · ${path.failed}")
                    if (path.dnsBlocked) Label("Нет маршрута к DNS. Выберите резолвер из AllowedIPs для адреса профиля",
                        ink = colors.warnInk)
                    if (path.outage) Label("Ждём ответа пиров. Прямые правила продолжают работать", ink = colors.warnInk)
                }
            }
            Button(action, Modifier.fillMaxWidth(), if (t.ready) Tone.Secondary else Tone.Primary,
                if (current == null && !t.started) R.drawable.an_plus else R.drawable.an_power,
                enabled = m.available && (t.started || preparing || !m.saving && !m.waiting && m.refreshing == null)) {
                when {
                    t.started -> m.stop()
                    preparing -> m.cancelPreparation()
                    current == null -> nodes()
                    current.xs && !m.canConnect -> m.xs.open(current)
                    else -> connect()
                }
            }
        }
        if (current?.xs == true) {
            Row(horizontalArrangement = Arrangement.spacedBy(An.inline)) {
                Button("Профиль", Modifier.weight(1f), Tone.Secondary, R.drawable.an_nodes) { m.xs.open(current) }
                if (t.started && t.terminal == null)
                    Button("Перестроить", Modifier.weight(1f), Tone.Secondary, R.drawable.an_refresh, click = m::rebuild)
            }
        }
        if (t.started && t.terminal == null && current?.xs == false)
            Button("Перестроить путь", Modifier.fillMaxWidth(), Tone.Secondary, R.drawable.an_refresh, click = m::rebuild)
        Card {
            Heading("Трафик за сеанс")
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                StatPair("Получено", amount(t.down), Modifier.weight(1f))
                StatPair("Отправлено", amount(t.up), Modifier.weight(1f))
            }
            Divider()
            val packets = t.path != null || t.awg != null
            Row(verticalAlignment = Alignment.CenterVertically) {
                Hint(if (packets) "Отклонено пакетов" else "Заблокировано потоков", Modifier.weight(1f))
                Code(t.blocked.toString())
            }
            if (packets && m.blockedSummary.isNotEmpty()) Hint(m.blockedSummary)
        }
        Column(verticalArrangement = Arrangement.spacedBy(An.row)) {
            ListRow("Правила · ${m.config.rules.size}", "По умолчанию — ${actions[m.config.fallback]}",
                click = rules) { Glyph(R.drawable.an_right) }
            ListRow(if (t.path?.fallback == true) "DNS напрямую" else "DNS через узел", m.config.dns, click = dns) { Glyph(R.drawable.an_right) }
        }
    }
}
