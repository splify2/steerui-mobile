package org.splify2.steerui

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.IntentFilter
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import android.system.Os
import android.util.Log
import java.util.concurrent.Executors
import kotlin.concurrent.thread

internal const val STATUS = 1
internal const val SWITCH = 2
internal const val STOP = 3
internal const val FAILURE = 4
internal const val REBUILD = 5
internal const val REFRESH = 6
internal const val OPTIONS = 7
internal const val BLOCK_SUBSCRIPTION = 8
internal const val CONTROL = "org.splify2.steerui.CONTROL"
private const val DISCONNECT = "org.splify2.steerui.DISCONNECT"
private const val CHANNEL = "tunnel"

class TunnelService : VpnService() {
    private val main = Handler(Looper.getMainLooper())
    private val switches = Executors.newSingleThreadExecutor()
    private var started = false
    private var stopping = false
    private var active = ""
    private var policy = ""
    @Volatile private var activeXs: Node? = null
    @Volatile private var activeAwg: Node? = null
    private var awgMtu = 0
    private var awgPeers = 0
    // Owned by the serial worker. A second tap can precede the UI update.
    private var appliedXs: Node? = null
    @Volatile private var store: ProfileStore? = null
    private var generation = 0
    private var terminalError: String? = null
    private var subscriptionBlocked = false
    private var watching = false
    private val route = DefaultNetwork()
    @Volatile private var trace = false
    private var screenWatching = false
    private val screen = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = traceContext()
    }
    private fun traceContext() {
        Core.traceContext(trace, route.kind(), getSystemService(PowerManager::class.java)?.isInteractive == true)
    }

    private fun setTrace(enable: Boolean) {
        if (trace == enable) return
        trace = enable
        if (enable) {
            synchronized(log) { log.clear() }
            screenWatching = runCatching {
                registerReceiver(screen, IntentFilter(Intent.ACTION_SCREEN_ON).apply {
                    addAction(Intent.ACTION_SCREEN_OFF)
                })
            }.isSuccess
        } else if (screenWatching) {
            unregisterReceiver(screen)
            screenWatching = false
        }
        traceContext()
    }

    private val network = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (stopping || terminalError != null) return
            val vpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            val kind = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 1
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 3
                else -> 4
            }
            val first = route.kind() == 0
            val changed = route.available(network.networkHandle, kind, vpn)
            if (trace && !vpn && (first || changed)) traceContext()
            if (changed) rebuild()
        }

        override fun onLost(network: Network) {
            val previous = route.kind()
            route.lost(network.networkHandle)
            if (trace && previous != route.kind()) traceContext()
        }
    }
    private var client: Messenger? = null
    private val log = ArrayDeque<String>()
    private var tun: ParcelFileDescriptor? = null

    private val control = Messenger(Handler(Looper.getMainLooper()) { msg ->
        if (msg.sendingUid != Process.myUid()) return@Handler true
        client = msg.replyTo
        when (msg.what) {
            STATUS -> snapshot()
            STOP -> if (started) shutdown()
            BLOCK_SUBSCRIPTION -> if (started && !stopping && !subscriptionBlocked && terminalError == null &&
                activeXs?.subscription == true && active == msg.data.getString("id")) {
                // Stop the path while retaining the TUN, just like a signed revocation.
                subscriptionBlocked = true
                Core.xsStop()
            }
            SWITCH -> if (started && !stopping && terminalError == null) switchNode()
            REBUILD -> if (started && !stopping && terminalError == null) rebuild()
            OPTIONS -> if (started && !stopping) {
                setTrace(msg.data.getBoolean("trace"))
                activeXs?.let { xs ->
                    if (xs.id == msg.data.getString("id")) {
                        val direct = msg.data.getBoolean("direct")
                        Core.xsFallback(direct)
                        activeXs = xs.copy(onFail = if (direct) "direct" else "drop")
                        updateNotification()
                        record(if (direct) "При отказе xsteer разрешён прямой выход" else "При отказе xsteer трафик блокируется")
                    }
                }
                snapshot()
            }
            REFRESH -> if (activeXs != null && !stopping) switches.execute { Core.xsRefresh() }
        }
        true
    })

    override fun onBind(intent: Intent): IBinder? =
        if (intent.action == CONTROL) control.binder else super.onBind(intent)

    private fun send(message: Message) {
        runCatching { client?.send(message) }.onFailure { client = null }
    }

    private fun snapshot() {
        val values = if (started) Core.stats() else LongArray(9)
        if (started && trace) Core.traceRead()?.decodeToString()?.lineSequence()
            ?.filter { it.isNotEmpty() }?.forEach(::record)
        val reply = Message.obtain(null, STATUS)
        reply.data.apply {
            putBoolean("started", started)
            putLongArray("stats", values)
            putString("active", active)
            putString("policy", policy)
            putString("terminal", terminalError)
            putBoolean("trace", trace)
            if (activeAwg != null) {
                putInt("mtu", awgMtu)
                putInt("peers", awgPeers)
                putLongArray("awg", Core.awgStats())
            }
            activeXs?.let { node ->
                val xs = LongArray(29)
                val path = Core.xsStats(xs)
                if (node.subscription && path != null) {
                    for (i in path.indices) path[i] = path[i].subscriptionLog()
                }
                putStringArray("path", path)
                putLongArray("xs", xs)
                putInt("generation", generation)
                putString("transport", node.xsTransport)
                putString("choice", node.xsChoice)
                putString("on_fail", node.onFail)
            }
            if (started) putStringArrayList("log", synchronized(log) { ArrayList(log) })
        }
        send(reply)
    }

    private fun record(line: String) {
        val text = (if (activeXs?.subscription == true) line.subscriptionLog() else line).take(512)
        Log.i("Steer", text)
        synchronized(log) {
            if (log.size == 200) log.removeFirst()
            log.addLast(text)
        }
    }

    private fun captureStderr() {
        val pipe = ParcelFileDescriptor.createPipe()
        pipe[1].use { Os.dup2(it.fileDescriptor, 2) }
        thread(name = "steer-log", isDaemon = true) {
            ParcelFileDescriptor.AutoCloseInputStream(pipe[0]).bufferedReader().useLines {
                lines -> lines.forEach { line -> synchronized(log) { if (!trace) record(line) } }
            }
        }
    }

    private fun notification(label: String): Notification {
        val manager = requireNotNull(getSystemService(NotificationManager::class.java))
        manager.createNotificationChannel(NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW))
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val stop = PendingIntent.getService(this, 1, Intent(this, TunnelService::class.java)
            .setAction(DISCONNECT), flags)
        return Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("SteerUI · VPN").setContentText(label).setOngoing(true)
            .setContentIntent(open).setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(null, "Отключить", stop).build()).build()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == DISCONNECT) {
            shutdown()
            return START_NOT_STICKY
        }
        if (started || stopping) return START_NOT_STICKY
        started = true
        try {
            startForeground(1, notification("Подключение…"))
            Core.init(filesDir.absolutePath.toByteArray())
            thread(name = "steer-tun") {
                try {
                    val config = Settings.read(this)
                    val node = requireNotNull(config.node)
                    main.post { if (!stopping) setTrace(config.trace) }
                    when {
                        node.xs -> runXs(config, node)
                        node.awg -> runAwg(config, node)
                        else -> {
                            captureStderr()
                            val rc = node.withEndpoint(this) { endpoint ->
                                val device = establish(config, node)
                                Core.run(this, device.fd, endpoint, config.policy.toByteArray(), config.dns.toByteArray())
                            }
                            main.post { fail("Стек Steer завершился с кодом $rc") }
                        }
                    }
                } catch (_: Exception) {
                    main.post { fail(when {
                        activeXs != null -> "Проверьте профиль, ноду и транспорт xsteer"
                        activeAwg != null -> "Не удалось открыть профиль AWG или создать VPN"
                        else -> "Не удалось прочитать узел или создать VPN"
                    }) }
                }
            }
        } catch (_: Exception) {
            fail("Ошибка запуска VPN")
        }
        return START_NOT_STICKY
    }

    private fun establish(config: Settings, node: Node, mtu: Int = 1500,
                          addresses: List<String> = emptyList()): ParcelFileDescriptor {
        require(!config.only || config.apps.isNotEmpty())
        val builder = Builder().setSession("SteerUI").setMtu(mtu)
            .addRoute("0.0.0.0", 0).addRoute("::", 0)
            .addDnsServer(config.dns).setBlocking(false)
        for (ip in addresses.distinct()) builder.addAddress(ip, if (':' in ip) 128 else 32)
        // Capture both families even on a single-stack profile. Only explicit
        // direct rules may use a family missing from the packet tunnel.
        if (addresses.none { ':' !in it }) builder.addAddress("10.89.0.2", 32)
        if (addresses.none { ':' in it }) builder.addAddress("fd59:57ee::2", 128)
        // Keep endpoint bootstrap, subscriptions and probes outside the VPN.
        if (config.only) {
            require(packageName !in config.apps)
            config.apps.forEach { builder.addAllowedApplication(it) }
        } else {
            builder.addDisallowedApplication(packageName)
            config.apps.forEach { builder.addDisallowedApplication(it) }
        }
        val device = checkNotNull(builder.establish())
        main.post {
            tun = device
            active = node.id
            policy = config.fingerprint
            if (!stopping) {
                startForeground(1, notification(node.title))
                watching = runCatching {
                    getSystemService(ConnectivityManager::class.java)!!
                        .registerDefaultNetworkCallback(network, main)
                }.isSuccess
                if (!watching) record("Android не сообщает о смене сети")
                snapshot()
            }
        }
        return device
    }

    fun pathChanged() {
        main.post {
            if (!stopping && terminalError == null) {
                updateNotification()
                snapshot()
            }
        }
    }

    private fun updateNotification() {
        activeAwg?.let { node ->
            val label = if (Core.awgStats()[3] != 0L) "Пиры не отвечают · ${node.title}" else node.title
            startForeground(1, notification(label))
            return
        }
        val node = activeXs ?: return
        val values = LongArray(18)
        Core.xsStats(values)
        val label = when {
            terminalError != null -> "Трафик остановлен"
            values[17] != 0L -> "Нет связи с хабом · прямой выход"
            values[16] != 0L -> "Нет связи с хабом · блокировка"
            else -> node.title
        }
        startForeground(1, notification(label))
    }

    // Called by the profile worker. Never forward the buffer over Messenger.
    fun saveProfile(profile: ByteArray): Boolean {
        val ok = store?.saveProfile(profile) == true
        main.post {
            if (ok) generation++
            record(if (ok) "Профиль xsteer обновлён" else "Ошибка записи профиля. Повторим позже")
            snapshot()
        }
        return ok
    }

    private fun runAwg(config: Settings, node: Node) {
        activeAwg = node
        val rc = node.vault(this).read().secret { profile ->
            val info = requireNotNull(Core.awgInfo(profile))
            awgMtu = info[0].toInt()
            awgPeers = info[2].toInt()
            val device = establish(config, node, awgMtu, info.drop(3))
            Core.awgRun(this, device.fd, profile, config.policy.toByteArray(), config.dns.toByteArray())
        }
        main.post {
            when {
                stopping -> finishService()
                rc == 2 -> fail("Проверьте профиль и ключи AWG")
                rc == 4 -> fail("Android не исключил UDP-сокет AWG из VPN")
                else -> fail("Канал AWG недоступен. Проверьте сеть и адрес пира")
            }
        }
    }

    private fun runXs(config: Settings, node: Node) {
        activeXs = node
        if (node.subscription) {
            val reason = node.readSubscription(this).state.restriction(BuildConfig.VERSION_NAME)
            if (reason != null) {
                main.post { fail(reason) }
                return
            }
        }
        Core.xsFallback(node.onFail == "direct")
        val vault = node.vault(this)
        store = vault
        val (info, configured) = vault.read().secret { data ->
            val profile = describeProfile(data)
            if (profile.revoked) {
                main.post { fail("Доступ к xsteer отозван", node.id) }
                return
            }
            check(profile.usable && (!node.subscription || profile.version == 2))
            profile to node.configure(data)
        }
        val rc = configured.secret {
            val device = establish(config, node, info.mtu, listOf(info.address))
            Core.xsRun(this, device.fd, it, config.policy.toByteArray(), config.dns.toByteArray())
        }
        if (rc == 3) {
            // Invalidate the old credential even on a storage failure.
            runCatching { vault.revoke() }.onFailure { runCatching { node.eraseProfile(this) } }
        }
        main.post {
            when {
                stopping -> finishService()
                rc == 3 -> fail("Доступ к xsteer отозван", node.id)
                subscriptionBlocked -> fail("Путь подписки остановлен")
                rc == 2 -> fail("Проверьте профиль и срок сертификата xsteer")
                else -> fail("Соединение xsteer прервано")
            }
        }
    }

    private fun rebuild() {
        switches.execute {
            Core.networkChanged()
            val ok = when {
                activeXs != null -> Core.xsNetworkChanged()
                activeAwg != null -> Core.awgNetworkChanged()
                else -> true
            }
            main.post { record(if (ok) "Перестраиваем путь" else "Путь пока недоступен") }
        }
    }

    private fun switchNode() {
        switches.execute {
            val node = runCatching { Settings.read(this).node }.getOrNull()
            val xs = appliedXs ?: activeXs
            val ok = runCatching {
                when {
                    node == null -> false
                    activeAwg != null -> node.id == activeAwg?.id
                    xs == null -> !node.packet && node.withEndpoint(this) { Core.change(it) }
                    node.id != xs.id -> false
                    node.subscription && node.readSubscription(this).state.restriction(BuildConfig.VERSION_NAME) != null -> false
                    node.xsTransport != xs.xsTransport ->
                        Core.xsReconfigure(node.xsTransport.toByteArray(), node.xsChoice.choiceBytes())
                    node.xsChoice == xs.xsChoice -> true
                    else -> {
                        val choice = node.xsChoice.ifEmpty {
                            // The fd API accepts names and countries. Resolve Auto from
                            // the latest verified catalogue before a live switch.
                            node.vault(this).read().secret { data ->
                                node.configure(data).secret { profile ->
                                    describeProfile(profile).nodes.firstOrNull { it.selected }?.name.orEmpty()
                                }
                            }
                        }
                        // The previous transport may still be shutting down.
                        choice.isNotEmpty() && Core.xsSelect(choice.toByteArray()) ||
                            Core.xsReconfigure(node.xsTransport.toByteArray(), node.xsChoice.choiceBytes())
                    }
                }
            }.getOrDefault(false)
            if (ok && node?.xs == true) appliedXs = node
            main.post {
                if (stopping || terminalError != null) return@post
                if (ok && node != null) {
                    if (node.xs) activeXs = node.copy(onFail = activeXs?.onFail ?: node.onFail)
                    active = node.id
                    if (node.packet) updateNotification() else startForeground(1, notification(node.title))
                    record("Узел изменён")
                } else {
                    send(Message.obtain(null, FAILURE).apply {
                        data.putString("id", activeXs?.id)
                        data.putString("error", if (activeXs == null) "Для смены узла переподключите VPN"
                            else "Не удалось сменить путь. Проверьте ноду и транспорт")
                    })
                }
                snapshot()
            }
        }
    }

    private fun fail(reason: String, revoked: String? = null) {
        record(reason)
        send(Message.obtain(null, FAILURE).apply {
            data.putString("error", reason)
            data.putString("id", activeXs?.id)
            data.putString("revoked", revoked)
        })
        // Closing Android's last TUN descriptor restores the system
        // default route. A fatal packet tunnel error must not do that silently.
        if ((activeXs != null || activeAwg != null) && tun != null && !stopping) {
            terminalError = reason
            startForeground(1, notification("Трафик остановлен · $reason"))
            snapshot()
        } else finishService()
    }

    override fun onRevoke() { main.post { shutdown() } }
    override fun onDestroy() {
        switches.shutdownNow()
        super.onDestroy()
        if (started) shutdown()
    }

    private fun shutdown() {
        if (stopping) return
        stopping = true
        when {
            terminalError != null -> finishService()
            activeAwg != null -> Core.awgStop()
            activeXs != null -> Core.xsStop()
            else -> finishService()
        }
    }

    private fun finishService() {
        stopping = true
        if (screenWatching) runCatching { unregisterReceiver(screen) }
        if (watching) runCatching {
            getSystemService(ConnectivityManager::class.java)!!.unregisterNetworkCallback(network)
        }
        runCatching { tun?.close() }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        // stack_run_fd owns a duplicate TUN descriptor and has no stop API.
        // Never run this service in the Activity's process.
        Process.killProcess(Process.myPid())
    }
}
