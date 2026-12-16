package org.splify2.steerui

import android.app.Application
import android.content.Context
import android.os.Build
import androidx.compose.runtime.mutableStateMapOf
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID

// The UI process is the only writer of both the install and the poll clock.
// Even an unsuccessful first import has a cooldown. Keys contain only a digest.
private class Install(context: Context) {
    private val prefs = context.getSharedPreferences("steer-install", Context.MODE_PRIVATE)

    @Synchronized
    fun id(): String = prefs.getString("id", null) ?: newInstallId().also {
        check(prefs.edit().putString("id", it).commit())
    }

    fun time(key: String) = PollTime(
        prefs.getLong("last-$key", 0), prefs.getLong("retry-$key", 0),
        prefs.getLong("reenroll-$key", 0), prefs.getBoolean("manual-$key", false)
    )

    fun save(key: String, time: PollTime) {
        check(prefs.edit().putLong("last-$key", time.last).putLong("retry-$key", time.retryAt)
            .putLong("reenroll-$key", time.reenrollAt).putBoolean("manual-$key", time.manualOnly).commit())
    }
}

internal class SubscriptionModel(
    private val app: Application, private val model: MobileModel, private val scope: CoroutineScope
) {
    private val install = Install(app)
    val states = mutableStateMapOf<String, SubscriptionState>()
    val errors = mutableStateMapOf<String, String>()
    private val times = mutableStateMapOf<String, PollTime>()
    private val requests = mutableStateMapOf<String, Boolean>()
    private val network = Dispatchers.IO.limitedParallelism(4)
    private var firstPoll = true

    fun busy(node: Node) = node.subscription && requests.containsKey(node.source)
    fun time(node: Node) = times[node.source] ?: PollTime()
    fun allowed(node: Node) = !node.subscription || !busy(node) && states[node.id]?.let {
        it.restriction(BuildConfig.VERSION_NAME) == null
    } == true

    fun forget(node: Node) {
        states.remove(node.id)
        errors.remove(node.id)
        times.remove(node.source)
    }

    // Wait for the first VPN snapshot before deciding who may replace a profile.
    fun poll() {
        if (!model.loaded || !model.available) return
        for (node in model.config.nodes) if (node.subscription) refresh(node, force = firstPoll)
        firstPoll = false
    }

    fun refresh(node: Node, force: Boolean = false, reenroll: Boolean = false, importedUrl: String? = null) {
        if (!node.subscription || busy(node) || model.xs.checking == node.id) return
        val cached = states[node.id]
        if (reenroll && cached?.canReenroll(BuildConfig.VERSION_NAME) != true) return
        val due = if (reenroll) time(node).nextReenroll else time(node).next(cached?.info?.hours ?: 12, force)
        if (cached != null && System.currentTimeMillis() < due) return
        scope.launch {
            requests[node.source] = true
            try {
                val document = withContext(Dispatchers.IO) { runCatching { node.readSubscription(app) }.getOrNull() }
                if (!present(node)) return@launch
                // A full Keystore reset can also lose the URL key. Only an
                // explicit import matching this node's digest can restore it.
                if (document == null) {
                    states.remove(node.id)
                    errors[node.id] = "Не удалось прочитать подписку. Импортируйте ссылку повторно"
                    model.blockSubscription(node)
                    if (importedUrl == null) return@launch
                } else {
                    states[node.id] = document.state
                    errors.remove(node.id)
                }
                val url = document?.url ?: requireNotNull(importedUrl)
                val session = session(node.source, url)
                times[node.source] = session.time
                val response = if (reenroll) null else withContext(network) {
                    session.poll(document?.state?.info?.hours ?: 12, force)
                }
                if (!present(node) || !reenroll && response == null) return@launch
                if (document == null && (response !is SubscriptionReply || response.textMode)) {
                    times[node.source] = session.time
                    errors[node.id] = (response as? SubscriptionFailure)?.message ?: "Нет данных подписки Steer"
                    return@launch
                }
                save(node, url, session, response, document?.state)
            } catch (_: Exception) {
                if (present(node)) {
                    states.remove(node.id)
                    errors[node.id] = "Не удалось прочитать или сохранить подписку"
                    model.blockSubscription(node)
                }
            } finally { requests.remove(node.source) }
        }
    }

    private fun present(node: Node) = model.config.nodes.any { it.id == node.id }

    // Only an ordinary response goes back to the original bulk importer.
    suspend fun importUrl(url: String): ByteArray? {
        val key = url.digest()
        val existing = model.config.nodes.find { it.subscription && it.source == key }
        if (existing != null) {
            refresh(existing, force = true, importedUrl = url)
            model.xs.open(existing)
            return null
        }
        requests[key] = true
        try {
            val session = session(key, url)
            when (val reply = withContext(network) { session.poll(0, force = true) }) {
                null -> model.notice(retryText(session.time.next(0, true), System.currentTimeMillis()))
                is Ordinary -> return reply.body
                is SubscriptionFailure -> model.notice(if (reply.retryAt > 0)
                    retryText(reply.retryAt, System.currentTimeMillis()) else reply.message)
                is SubscriptionReply -> {
                    if (model.config.nodes.size >= MAX_NODES) {
                        model.notice("Можно сохранить до $MAX_NODES узлов")
                        return null
                    }
                    val node = Node("steer-sub:${UUID.randomUUID()}", STEER_SUBSCRIPTION,
                        reply.info.title, "", "", key, bootstrap = true)
                    try {
                        save(node, url, session, reply, null)
                    } catch (e: Exception) {
                        forget(node)
                        withContext(Dispatchers.IO) { runCatching { node.erase(app) } }
                        throw e
                    }
                    val c = model.config
                    val next = c.copy(nodes = c.nodes.filterNot { it.source == key } + node,
                        urls = c.urls - url, selected = if (model.tunnel.started || model.waiting)
                            c.selected else node.id)
                    if (model.saveAndWait(next)) model.xs.open(node)
                }
            }
        } finally { requests.remove(key) }
        return null
    }

    private suspend fun session(key: String, url: String) = withContext(network) {
        require(url.isSteerSubscription() && url.digest() == key)
        val id = install.id()
        val client = clientHeader(BuildConfig.VERSION_NAME, Build.VERSION.RELEASE)
        SubscriptionSession(install.time(key), { install.save(key, it) },
            fetch = { reenroll -> fetchSubscription(url, id, client, reenroll) })
    }

    // Only a new registration may interrupt the old path. The terminal snapshot
    // arrives after :vpn has finished writing the old credential, with TUN held.
    private suspend fun prepareRegistration(node: Node): Boolean = withContext(Dispatchers.Main.immediate) {
        if (!present(node) || !model.available || model.waiting) return@withContext false
        if (!model.tunnel.started) return@withContext true
        if (model.tunnel.active != node.id) return@withContext model.tunnel.active.isNotEmpty()
        model.blockSubscription(node)
        withTimeoutOrNull(10_000) {
            while (model.available && model.tunnel.active == node.id && model.tunnel.terminal == null)
                delay(100)
            model.available && !model.waiting
        } == true
    }

    private suspend fun save(node: Node, url: String, session: SubscriptionSession,
                             reply: SubscriptionResult?, previous: SubscriptionState?) {
        val existing = present(node)
        val state = withContext(network) {
            val vault = node.vault(app, create = previous == null, metadata = true)
            val intact = existing && (reply == null || reply is SubscriptionReply) &&
                subscriptionProfileIntact { node.vault(app).read() }
            val state = session.resolve(reply, previous, url.maskSubscription(), BuildConfig.VERSION_NAME,
                intact, canRegister = { !existing || prepareRegistration(node) }) { invite ->
                bootstrapSubscription(invite) { data ->
                    val profile = describeProfile(data)
                    check(profile.version == 2 && (profile.usable || profile.pending))
                    node.vault(app, create = !intact).save(data)
                }
            }
            SubscriptionDocument(url, state).encode().secret(vault::save)
            state
        }
        if (existing && !present(node)) return
        errors.remove(node.id)
        times[node.source] = session.time
        states[node.id] = state
        if (existing) {
            model.xs.load(node)
            if (state.restriction(BuildConfig.VERSION_NAME) != null) model.blockSubscription(node)
            if (state.info.title != node.name) {
                val c = model.config
                model.update(c.copy(nodes = c.nodes.map {
                    if (it.id == node.id) it.copy(name = state.info.title) else it
                }))
            }
        }
    }
}
