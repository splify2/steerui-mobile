package org.splify2.steerui

import android.app.Application
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import java.net.InetAddress

internal data class Tunnel(
    val started: Boolean = false, val ready: Boolean = false, val active: String = "",
    val policy: String = "", val up: Long = 0, val down: Long = 0, val blocked: Long = 0,
    val path: XPath? = null, val terminal: String? = null, val awg: AwgPath? = null
)
internal data class Installed(val id: String, val label: String)

internal fun blockedReasons(stats: LongArray): String = buildList {
    for ((index, label) in listOf("правила", "обрыв", "очередь", "размер", "прочее").withIndex()) {
        val count = stats.getOrNull(4 + index) ?: continue
        if (count > 0) add("$label $count")
    }
}.joinToString(" · ")

internal class MobileModel(private val app: Application) : AndroidViewModel(app) {
    var config by mutableStateOf(Settings())
        private set
    var loadError by mutableStateOf(false)
    var loaded by mutableStateOf(false)
    var saving by mutableStateOf(false)
    var importing by mutableStateOf(false)
    var testing by mutableStateOf(false)
    var tunnel by mutableStateOf(Tunnel())
    var logs by mutableStateOf(listOf<String>())
    var blockedSummary by mutableStateOf("")
        private set
    var installed by mutableStateOf(listOf<Installed>())
    var available by mutableStateOf(false)
    var waiting by mutableStateOf(false)
    var catalog by mutableStateOf(emptyList<CatalogEntry>())
        private set
    var refreshing by mutableStateOf<String?>(null)
        private set
    private var preparation: Job? = null
    private var reconnecting = false
    val latency = mutableStateMapOf<String, Long>()
    val notices = Channel<String>(Channel.UNLIMITED)
    val xs = XModel(app, this, viewModelScope)
    val subscriptions = SubscriptionModel(app, this, viewModelScope)
    val canConnect get() = config.node?.let { node ->
        !node.xs || subscriptions.allowed(node) && xs.profiles[node.id]?.let {
            it.usable && (!node.subscription || it.version == 2) && it.supports(node)
        } == true
    } == true
    val pending get() = tunnel.started && tunnel.active.isNotEmpty() &&
        (tunnel.terminal != null && canConnect || config.selected != tunnel.active || config.fingerprint != tunnel.policy ||
            tunnel.path?.let { it.transport != config.node?.xsTransport || it.choice != config.node?.xsChoice ||
                it.onFail != config.node?.onFail } == true)
    private var service: Messenger? = null
    private var bound = false
    private var polling: Job? = null
    private var starting: Job? = null
    private val settingsReady = CompletableDeferred<Boolean>()
    private data class Write(val value: Settings, val switch: Boolean, val done: CompletableDeferred<Boolean>? = null)
    private val writes = Channel<Write>(Channel.UNLIMITED)
    private val responses = Messenger(Handler(Looper.getMainLooper()) { msg ->
        val data = msg.data
        when (msg.what) {
            STATUS -> {
                val s = data.getLongArray("stats") ?: return@Handler true
                val previous = tunnel
                tunnel = Tunnel(data.getBoolean("started"), s[0] == 1L, data.getString("active").orEmpty(),
                    data.getString("policy").orEmpty(), s[1], s[2], s[3], XPath.from(data), data.getString("terminal"),
                    data.getLongArray("awg")?.let {
                        AwgPath(data.getInt("mtu"), data.getInt("peers"), it[0], it[1], it[2],
                            it[3] != 0L, it[4] != 0L)
                    })
                if (tunnel.path != null && (previous.active != tunnel.active ||
                    previous.path?.generation != tunnel.path?.generation))
                    config.nodes.find { it.id == tunnel.active }?.let(xs::load)
                val path = tunnel.path
                if (path?.error != null && (previous.active != tunnel.active || previous.path?.error != path.error))
                    xs.errors[tunnel.active] = path.error
                tunnel.terminal?.let { xs.errors[tunnel.active] = it }
                if (tunnel.started) {
                    if (subscriptions.states[tunnel.active]?.restriction(BuildConfig.VERSION_NAME) != null)
                        config.nodes.find { it.id == tunnel.active }?.let(::blockSubscription)
                    // Keep the last breakdown with the log after :vpn exits.
                    blockedSummary = blockedReasons(s)
                    starting?.cancel()
                    waiting = false
                    // A settings write may have finished while the UI was unbound.
                    if (loaded && !saving && tunnel.active.isNotEmpty()) {
                        val changed = config.nodes.find { it.id == tunnel.active && it.xs && path != null &&
                            it.onFail != path.onFail }
                        if (changed != null || data.getBoolean("trace") != config.trace)
                            options(config.trace, changed)
                    }
                }
                data.getStringArrayList("log")?.let { logs = it }
                if (!available) {
                    available = true
                    subscriptions.poll()
                }
                if (reconnecting && !tunnel.started && !saving) {
                    reconnecting = false
                    start()
                }
            }
            FAILURE -> {
                val text = data.getString("error").orEmpty()
                data.getString("id")?.let { xs.errors[it] = text }
                data.getString("revoked")?.let(xs::revoked)
                notice(text)
                logs = logs.takeLast(199) + text
                waiting = false
                starting?.cancel()
            }
        }
        true
    })
    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            service = Messenger(binder)
            request(STATUS)
        }
        override fun onServiceDisconnected(name: ComponentName) {
            service = null
            available = false
            config.nodes.find { it.id == tunnel.active }?.let(xs::load)
            tunnel = Tunnel()
            waiting = false
        }
        override fun onBindingDied(name: ComponentName) {
            if (bound) { detach(); attach() }
        }
    }

    init {
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                Core.init(app.filesDir.absolutePath.toByteArray())
                runCatching { Settings.read(app) }
            }
            if (result.isFailure) {
                loadError = true
                settingsReady.complete(false)
                return@launch
            }
            config = result.getOrThrow()
            config.nodes.filter { it.xs }.forEach(xs::load)
            catalog = withContext(Dispatchers.IO) { readCatalog(app) }
            loaded = true
            settingsReady.complete(true)
            subscriptions.poll()
            var saved = config
            for ((value, switch, done) in writes) {
                val ok = withContext(Dispatchers.IO) { runCatching { value.save(app) }.isSuccess }
                if (ok) {
                    val removed = saved.nodes.filter { old -> old.encrypted && value.nodes.none { it.id == old.id } }
                    for (node in removed) {
                        xs.profiles.remove(node.id)
                        if (node.subscription) subscriptions.forget(node)
                        withContext(Dispatchers.IO) { runCatching { node.erase(app) } }
                    }
                    val current = value.nodes.find { it.xs && it.id == tunnel.active }
                    val changed = current != null && saved.nodes.find { it.id == current.id }?.onFail != current.onFail
                    if (tunnel.started && (changed || saved.trace != value.trace))
                        options(value.trace, current?.takeIf { changed })
                    saved = value
                    val target = value.node
                    if (switch && tunnel.started && tunnel.active.isNotEmpty() && target != null &&
                        target == config.node && canConnect && dnsCompatible()) {
                        when (TunnelSwitch.plan(tunnel.active, tunnel.path != null || tunnel.awg != null, target.id, target.packet,
                                tunnel.terminal != null, tunnel.policy == value.fingerprint)) {
                            TunnelSwitch.LIVE -> request(SWITCH)
                            TunnelSwitch.RESTART -> if (!reconnecting) {
                                reconnecting = true
                                request(STOP)
                            }
                            TunnelSwitch.MANUAL -> Unit
                        }
                    }
                } else {
                    notice("Ошибка записи настроек")
                    if (config === value) {
                        config = saved
                        for (node in value.nodes.filter { n -> n.encrypted && saved.nodes.none { it.id == n.id } }) {
                            xs.profiles.remove(node.id)
                            if (node.subscription) subscriptions.forget(node)
                            withContext(Dispatchers.IO) { runCatching { node.erase(app) } }
                        }
                    }
                }
                if (config === value || (!ok && config === saved)) saving = false
                done?.complete(ok)
            }
        }
    }

    fun notice(s: String) { notices.trySend(s) }

    fun attach() {
        if (bound) return
        config.nodes.filter { it.xs }.forEach(xs::load)
        bound = app.bindService(Intent(app, TunnelService::class.java).setAction(CONTROL),
            connection, Context.BIND_AUTO_CREATE)
        polling = viewModelScope.launch {
            var ticks = 0
            while (true) {
                delay(1000)
                if (++ticks % 60 == 0) subscriptions.poll()
                if (tunnel.started || waiting || !available || reconnecting) request(STATUS)
            }
        }
    }

    fun detach() {
        polling?.cancel()
        if (bound) app.unbindService(connection)
        bound = false
        service = null
        available = false
    }

    private fun request(code: Int) {
        runCatching { service?.send(Message.obtain(null, code).apply { replyTo = responses }) }
            .onFailure { available = false }
    }

    private fun options(trace: Boolean, node: Node?) {
        runCatching {
            service?.send(Message.obtain(null, OPTIONS).apply {
                replyTo = responses
                data.putBoolean("trace", trace)
                if (node != null) {
                    data.putString("id", node.id)
                    data.putBoolean("direct", node.onFail == "direct")
                }
            })
        }.onFailure { available = false }
    }

    fun refresh(list: Destination) {
        if (refreshing != null || waiting || list.url.isEmpty()) return
        viewModelScope.launch {
            refreshing = list.id
            try {
                val result = withContext(Dispatchers.IO) { list.download(app) }
                if (config.byId[list.id] == list) update(mergeDownload(config, list, result))
            } finally { refreshing = null }
        }
    }

    private fun mergeDownload(base: Settings, old: Destination, result: Destination): Settings {
        val next = base.replacing(result)
        return if (next.withinLimits) next
            else base.replacing(old.copy(error = "Превышен общий лимит списков"))
    }

    private fun dnsCompatible(): Boolean {
        if (config.node?.xs != true || ':' !in config.dns) return true
        notice("Для xsteer выберите IPv4 в настройках DNS")
        return false
    }

    fun reconnect() {
        if (!pending || saving || waiting || refreshing != null || !canConnect || !dnsCompatible()) return
        reconnecting = true
        request(STOP)
    }

    fun cancelPreparation() {
        preparation?.cancel()
    }

    fun start() {
        if (saving || waiting || refreshing != null || tunnel.started || !canConnect) return
        if (!dnsCompatible()) return
        waiting = true
        preparation = viewModelScope.launch {
            var launching = false
            try {
                val before = config
                var next = before
                val now = System.currentTimeMillis()
                for (list in before.lists.filter { it.due(now) }) {
                    refreshing = list.id
                    val result = withContext(Dispatchers.IO) { list.download(app) }
                    next = mergeDownload(next, list, result)
                }
                if (config !== before) {
                    notice("Настройки изменились. Подключитесь снова")
                    return@launch
                }
                // mutableStateOf uses structural equality: an identical repeated
                // failure must not enqueue a write for an unpublished instance.
                if (next != before) {
                    // The VPN lives in a separate process. Wait for rename before starting it.
                    if (!saveAndWait(next) || config !== next) return@launch
                }
                if (next.referenced.any { it.content.count == 0 }) {
                    notice("Сначала загрузите списки из правил")
                    return@launch
                }
                if (next.referenced.any { it.error.isNotEmpty() })
                    notice("Не все списки обновились. Используем сохранённые записи")
                if (!canConnect) return@launch
                launching = true
                launchService()
            } finally {
                refreshing = null
                if (!launching) waiting = false
            }
        }
    }

    private fun launchService() {
        logs = emptyList()
        blockedSummary = ""
        try {
            app.startForegroundService(Intent(app, TunnelService::class.java))
            starting = viewModelScope.launch {
                delay(10000)
                waiting = false
                if (!tunnel.started) notice("Сервис VPN не запустился")
            }
        } catch (_: Exception) {
            waiting = false
            notice("Android отклонил запуск VPN")
        }
    }
    fun stop() { reconnecting = false; request(STOP) }
    fun rebuild() { request(REBUILD) }
    fun refreshProfile() { request(REFRESH) }

    fun blockSubscription(node: Node) {
        if (tunnel.active != node.id || tunnel.terminal != null) return
        runCatching {
            service?.send(Message.obtain(null, BLOCK_SUBSCRIPTION).apply {
                replyTo = responses
                data.putString("id", node.id)
            })
        }
    }

    suspend fun saveAndWait(next: Settings): Boolean {
        val done = CompletableDeferred<Boolean>()
        config = next
        saving = true
        writes.send(Write(next, false, done))
        return done.await()
    }

    fun update(next: Settings, switch: Boolean = false) {
        if (!loaded || config == next) return
        if (!next.withinLimits) {
            notice("Лимит списков и правил — 50 000 записей и 3 МиБ")
            return
        }
        config = next
        saving = true
        writes.trySend(Write(next, switch))
    }

    fun loadApps() {
        viewModelScope.launch {
            installed = withContext(Dispatchers.IO) {
                val pm = app.packageManager
                val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                pm.queryIntentActivities(intent, 0).map {
                    Installed(it.activityInfo.packageName, it.loadLabel(pm).toString())
                }.filter { it.id != app.packageName }.distinctBy { it.id }.sortedBy { it.label.lowercase() }
            }
        }
    }

    fun clipboardText(): String? = runCatching {
        app.getSystemService(android.content.ClipboardManager::class.java)
            ?.primaryClip?.getItemAt(0)?.text?.toString()
    }.getOrNull()

    fun importAmnezia(alias: String = "", read: () -> ByteArray) {
        if (importing) return
        importing = true
        viewModelScope.launch {
            try {
                // OpenDocument may return after Android recreated the Activity and process.
                if (!settingsReady.await()) return@launch
                val room = MAX_NODES - config.nodes.size
                val found = withContext(Dispatchers.IO) { storeAmnezia(app, read(), alias, room) }
                val c = config
                val next = c.copy(nodes = c.nodes + found,
                    selected = if (tunnel.started || waiting) c.selected else found.first().id)
                if (saveAndWait(next)) notice("Добавлено узлов · ${found.size}")
            } catch (e: AmneziaFailure) {
                notice(e.reason)
            } catch (_: Exception) {
                notice("Не удалось прочитать файл или сохранить профиль AmneziaVPN")
            } finally { importing = false }
        }
    }

    fun importLinks(text: String, url: String) {
        if (importing) return
        importing = true
        viewModelScope.launch {
            try {
                val body = if (url.isSteerSubscription()) subscriptions.importUrl(url) ?: return@launch else null
                val found = withContext(Dispatchers.IO) { importNodes(text, url, body) }
                if (found.isEmpty()) {
                    notice("Подходящих ссылок нет. Нужен список ссылок или Base64.")
                    return@launch
                }
                val source = url.digest()
                val existing = config.nodes.filterNot { it.source == source }
                val merged = (existing + found).distinctBy { it.id }
                if (merged.size > MAX_NODES) {
                    notice("Можно сохранить до $MAX_NODES узлов")
                    return@launch
                }
                val urls = if (url.isEmpty()) config.urls else (config.urls + url).distinct()
                update(config.withNodes(merged).copy(urls = urls))
                notice("Распознано узлов · ${found.size}")
            } catch (_: Exception) {
                notice("Импорт не удался. Проверьте адрес и размер подписки.")
            } finally { importing = false }
        }
    }

    fun test(nodes: List<Node>) {
        if (testing || nodes.isEmpty()) return
        testing = true
        nodes.forEach { latency.remove(it.id) }
        viewModelScope.launch {
            try {
                val target = withContext(Dispatchers.IO) {
                    InetAddress.getAllByName("connectivitycheck.gstatic.com").first { it is Inet4Address }.address
                }
                val queue = nodes.iterator()
                // Dequeue on Main, run at most four native probes on IO.
                kotlinx.coroutines.coroutineScope {
                    repeat(4) {
                        launch {
                            while (queue.hasNext()) {
                                val node = queue.next()
                                latency[node.id] = -2
                                latency[node.id] = withContext(Dispatchers.IO) {
                                    runCatching { node.withEndpoint(app) { Core.probe(it, target) } }.getOrDefault(-1L)
                                }
                            }
                        }
                    }
                }
            } catch (_: Exception) {
                notice("Не удалось выполнить замер HTTPS")
            } finally { testing = false }
        }
    }
}
