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
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import java.util.Locale

class MainActivity : ComponentActivity() {
    private val model by viewModels<MobileModel>()
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }
    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) connect() else model.notice("Разрешение VPN не получено")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { SteerApp(model, ::prepareVpn) }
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

private val palette = lightColorScheme(
    primary = Color(0xff006c62), onPrimary = Color.White,
    primaryContainer = Color(0xffc7f5e6), onPrimaryContainer = Color(0xff004e47),
    secondaryContainer = Color(0xffd5eee9), onSecondaryContainer = Color(0xff00594f),
    background = Color(0xfff5f8fb), surface = Color.White,
    surfaceVariant = Color(0xffe6edf2), onSurfaceVariant = Color(0xff526574),
    onSurface = Color(0xff142c39), onBackground = Color(0xff142c39),
    outline = Color(0xff72838d), outlineVariant = Color(0xffdce5eb)
)

private val tabs = listOf(
    "Главная" to Icons.Default.Home, "Узлы" to Icons.Default.Dns,
    "Правила" to Icons.Default.AltRoute, "DNS" to Icons.Default.Language,
    "Журнал" to Icons.Default.ReceiptLong
)

@Composable
private fun SteerApp(model: MobileModel, connect: () -> Unit) {
    var page by rememberSaveable { mutableIntStateOf(0) }
    val messages = remember { SnackbarHostState() }
    LaunchedEffect(model) {
        for (text in model.notices) messages.showSnackbar(text)
    }
    MaterialTheme(colorScheme = palette) {
        Scaffold(
            snackbarHost = { SnackbarHost(messages) },
            bottomBar = {
                NavigationBar(containerColor = Color.White, tonalElevation = 0.dp) {
                    tabs.forEachIndexed { index, (label, icon) ->
                        NavigationBarItem(selected = page == index, onClick = { page = index },
                            icon = { Icon(icon, null) }, label = { Text(label, maxLines = 1) })
                    }
                }
            }
        ) { padding ->
            Column(Modifier.fillMaxSize().padding(padding).imePadding().padding(horizontal = 18.dp)) {
                Row(Modifier.fillMaxWidth().padding(vertical = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(if (page == 0) "SteerUI" else tabs[page].first, Modifier.weight(1f),
                        style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                    if (page == 0) {
                        BadgeText("Steer 2.5.1")
                    } else {
                        Icon(if (model.tunnel.ready) Icons.Default.VpnLock else Icons.Default.Shield,
                            if (model.tunnel.ready) "VPN включён" else "VPN выключен",
                            tint = if (model.tunnel.ready) palette.primary else palette.outline)
                    }
                }
                if (model.pending) {
                    Text("Чтобы применить изменения, отключите VPN и подключитесь снова.",
                        Modifier.fillMaxWidth().padding(bottom = 10.dp), color = palette.primary,
                        style = MaterialTheme.typography.bodyMedium)
                }
                if (model.loadError) {
                    Hint("Не удалось прочитать settings.json. Файл сохранён без изменений.")
                } else if (!model.loaded) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                } else when (page) {
                    0 -> Home(model, connect) { page = 1 }
                    1 -> Nodes(model)
                    2 -> Rules(model)
                    3 -> Dns(model)
                    4 -> Journal(model)
                }
            }
        }
    }
}

@Composable
internal fun BadgeText(text: String) {
    Text(text, Modifier.clip(RoundedCornerShape(10.dp)).background(palette.secondaryContainer)
        .padding(horizontal = 10.dp, vertical = 6.dp),
        style = MaterialTheme.typography.labelMedium, color = palette.onSecondaryContainer)
}

@Composable
internal fun Panel(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(modifier.fillMaxWidth(), shape = RoundedCornerShape(20.dp), color = Color.White) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp), content = content)
    }
}

@Composable
internal fun Hint(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, style = MaterialTheme.typography.bodyMedium, color = palette.onSurfaceVariant)
}

@Composable
internal fun Heading(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
        maxLines = 2, overflow = TextOverflow.Ellipsis)
}

private fun amount(bytes: Long): String {
    val units = listOf("Б", "КиБ", "МиБ", "ГиБ", "ТиБ")
    var n = bytes.toDouble()
    var i = 0
    while (n >= 1024 && i < units.lastIndex) { n /= 1024; i++ }
    return if (i == 0) "$bytes Б" else String.format(Locale.getDefault(), "%.1f %s", n, units[i])
}

@Composable
private fun Rate(icon: ImageVector, label: String, bytes: Long, modifier: Modifier) {
    Column(modifier, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
            Icon(icon, null, Modifier.size(18.dp), tint = palette.primary)
            Hint(label)
        }
        Text(amount(bytes), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun Home(m: MobileModel, connect: () -> Unit, nodes: () -> Unit) {
    val t = m.tunnel
    val current = if (t.started) m.config.nodes.find { it.id == t.active } else m.config.node
    val status = when {
        !m.available -> "Проверка состояния…"
        t.ready -> "VPN подключён"
        t.started || m.waiting -> "Подключение…"
        else -> "VPN отключён"
    }
    val action = when {
        t.started -> "Отключить"
        current == null -> "Добавить узел"
        else -> "Подключить"
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Box(Modifier.size(208.dp).background(palette.primary.copy(alpha = 0.06f), CircleShape),
            contentAlignment = Alignment.Center) {
            Box(Modifier.size(184.dp).background(palette.primary.copy(alpha = 0.10f), CircleShape),
                contentAlignment = Alignment.Center) {
                Button(
                    onClick = { if (t.started) m.stop() else if (current == null) nodes() else connect() },
                    enabled = m.available && (t.started || !m.saving && !m.waiting),
                    shape = CircleShape, modifier = Modifier.size(160.dp), contentPadding = PaddingValues(4.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = if (t.ready) palette.onSurface else palette.primary)
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(Icons.Default.PowerSettingsNew, null, Modifier.size(52.dp))
                        Spacer(Modifier.height(6.dp))
                        Text(action)
                    }
                }
            }
        }
        Text(status, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Panel(Modifier.clip(RoundedCornerShape(20.dp)).clickable(onClick = nodes)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Icon(Icons.Default.Dns, null, tint = palette.primary)
                Column(Modifier.weight(1f)) {
                    Hint(if (t.started) "Текущий узел" else "Выбранный узел")
                    Heading(current?.title ?: if (t.started) "Узел вне списка" else "Выберите выход")
                    if (current != null) Hint("${current.protocol.uppercase()} · ${current.address}")
                }
                Icon(Icons.Default.ChevronRight, "К узлам")
            }
        }
        Panel {
            Row {
                Rate(Icons.Default.SouthWest, "Получено", t.down, Modifier.weight(1f))
                Rate(Icons.Default.NorthEast, "Отправлено", t.up, Modifier.weight(1f))
            }
            HorizontalDivider()
            Hint("Заблокировано потоков · ${t.blocked}")
        }
        if (current == null && !t.started) Hint("Добавьте ссылку или подписку на вкладке «Узлы».")
    }
}
