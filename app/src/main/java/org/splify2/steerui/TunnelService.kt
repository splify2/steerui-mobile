package org.splify2.steerui

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.Os
import android.util.Log
import java.util.concurrent.Executors
import kotlin.concurrent.thread

internal const val STATUS = 1
internal const val SWITCH = 2
internal const val STOP = 3
internal const val FAILURE = 4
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
    private var client: Messenger? = null
    private val log = ArrayDeque<String>()
    private var tun: ParcelFileDescriptor? = null

    private val control = Messenger(Handler(Looper.getMainLooper()) { msg ->
        if (msg.sendingUid != Process.myUid()) return@Handler true
        client = msg.replyTo
        when (msg.what) {
            STATUS -> snapshot()
            STOP -> if (started) shutdown()
            SWITCH -> if (started) switchNode()
        }
        true
    })

    override fun onBind(intent: Intent): IBinder? =
        if (intent.action == CONTROL) control.binder else super.onBind(intent)

    private fun send(message: Message) {
        runCatching { client?.send(message) }.onFailure { client = null }
    }

    private fun snapshot() {
        val values = if (started) Core.stats() else LongArray(4)
        val reply = Message.obtain(null, STATUS)
        reply.data.apply {
            putBoolean("started", started)
            putLongArray("stats", values)
            putString("active", active)
            putString("policy", policy)
            if (started) putStringArrayList("log", synchronized(log) { ArrayList(log) })
        }
        send(reply)
    }

    private fun record(line: String) {
        val text = line.take(512)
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
                lines -> lines.forEach(::record)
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
            captureStderr()
            Core.init(filesDir.absolutePath.toByteArray())
            thread(name = "steer-tun") {
                try {
                    val config = Settings.read(this)
                    val node = requireNotNull(config.node)
                    require(!config.only || config.apps.isNotEmpty())
                    val builder = Builder().setSession("SteerUI").setMtu(1500)
                        .addAddress("10.89.0.2", 32).addAddress("fd59:57ee::2", 128)
                        .addRoute("0.0.0.0", 0).addRoute("::", 0)
                        .addDnsServer(config.dns).setBlocking(false)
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
                        startForeground(1, notification(node.title))
                    }
                    val rc = Core.run(this, device.fd, node.link.toByteArray(),
                        config.policy.toByteArray(), config.dns.toByteArray())
                    main.post { fail("Стек Steer завершился с кодом $rc") }
                } catch (e: Exception) {
                    main.post { fail("Не удалось создать VPN (${e.javaClass.simpleName})") }
                }
            }
        } catch (e: Exception) {
            fail("Ошибка запуска VPN (${e.javaClass.simpleName})")
        }
        return START_NOT_STICKY
    }

    private fun switchNode() {
        switches.execute {
            val node = runCatching { Settings.read(this).node }.getOrNull()
            val ok = node != null && Core.change(node.link.toByteArray())
            main.post {
                if (ok && node != null) {
                    active = node.id
                    startForeground(1, notification(node.title))
                    record("Узел изменён")
                } else {
                    send(Message.obtain(null, FAILURE).apply {
                        data.putString("error", "Для смены узла переподключите VPN")
                    })
                }
                snapshot()
            }
        }
    }

    private fun fail(reason: String) {
        record(reason)
        send(Message.obtain(null, FAILURE).apply { data.putString("error", reason) })
        shutdown()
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
        runCatching { tun?.close() }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        // stack_run_fd owns a duplicate TUN descriptor and has no stop API.
        // Never run this service in the Activity's process.
        Process.killProcess(Process.myPid())
    }
}
