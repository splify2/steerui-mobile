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
    val policy: String = "", val up: Long = 0, val down: Long = 0, val blocked: Long = 0
)
internal data class Installed(val id: String, val label: String)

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
    var installed by mutableStateOf(listOf<Installed>())
    var available by mutableStateOf(false)
    var waiting by mutableStateOf(false)
    val latency = mutableStateMapOf<String, Long>()
    val notices = Channel<String>(Channel.UNLIMITED)
    val pending get() = tunnel.ready && (config.selected != tunnel.active || config.fingerprint != tunnel.policy)
    private var service: Messenger? = null
    private var bound = false
    private var polling: Job? = null
    private var starting: Job? = null
    private val writes = Channel<Pair<Settings, Boolean>>(Channel.UNLIMITED)
    private val responses = Messenger(Handler(Looper.getMainLooper()) { msg ->
        val data = msg.data
        when (msg.what) {
            STATUS -> {
                val s = data.getLongArray("stats") ?: return@Handler true
                tunnel = Tunnel(data.getBoolean("started"), s[0] == 1L, data.getString("active").orEmpty(),
                    data.getString("policy").orEmpty(), s[1], s[2], s[3])
                if (tunnel.started) {
                    starting?.cancel()
                    waiting = false
                }
                data.getStringArrayList("log")?.let { logs = it }
                available = true
            }
            FAILURE -> {
                val text = data.getString("error").orEmpty()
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
                return@launch
            }
            config = result.getOrThrow()
            loaded = true
            var saved = config
            for ((value, switch) in writes) {
                val ok = withContext(Dispatchers.IO) { runCatching { value.save(app) }.isSuccess }
                if (ok) {
                    saved = value
                    if (switch && tunnel.ready) request(SWITCH)
                } else {
                    notice("Ошибка записи настроек")
                    if (config === value) config = saved
                }
                if (config === value || (!ok && config === saved)) saving = false
            }
        }
    }

    fun notice(s: String) { notices.trySend(s) }

    fun attach() {
        if (bound) return
        bound = app.bindService(Intent(app, TunnelService::class.java).setAction(CONTROL),
            connection, Context.BIND_AUTO_CREATE)
        polling = viewModelScope.launch {
            while (true) {
                delay(1000)
                if (tunnel.started || waiting || !available) request(STATUS)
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

    fun start() {
        if (saving || waiting || tunnel.started || config.node == null) return
        waiting = true
        logs = emptyList()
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
    fun stop() { request(STOP) }

    fun update(next: Settings, switch: Boolean = false) {
        if (!loaded || config == next) return
        config = next
        saving = true
        writes.trySend(next to switch)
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

    fun importLinks(text: String, url: String) {
        if (importing) return
        importing = true
        viewModelScope.launch {
            try {
                val found = withContext(Dispatchers.IO) { importNodes(text, url) }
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
                                    Core.probe(node.link.toByteArray(), target)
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
