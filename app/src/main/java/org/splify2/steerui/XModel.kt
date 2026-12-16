package org.splify2.steerui

import android.app.Application
import android.os.Bundle
import android.net.Uri
import androidx.compose.runtime.*
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

internal data class XPath(
    val exit: String, val entry: String, val quic: Boolean, val kbps: Long, val rtt: Long,
    val until: Long, val generation: Int, val transport: String, val choice: String,
    val mtu: Long, val target: Long, val serial: Long, val dropped: Long, val resets: Long,
    val queue: Long, val recovered: Long, val datagrams: Boolean, val tx: Long, val rx: Long,
    val error: String?, val outage: Boolean, val fallback: Boolean, val onFail: String,
    val lastDown: String, val losses: List<Pair<String, Long>>
) {
    companion object {
        fun from(data: Bundle): XPath? {
            val names = data.getStringArray("path") ?: return null
            val v = data.getLongArray("xs") ?: return null
            if (names.size < 2 || v.size < 18) return null
            val error = when (v[15]) {
                1L -> "Нет связи с хабом. Проверьте сеть и транспорт"
                2L -> "Android не исключил сокет из VPN"
                3L -> "Не удалось записать профиль. Повторим позже"
                else -> null
            }
            val losses = listOf("Вне окна", "Повтор", "Истёк срок канала", "Расшифровка",
                "Очередь", "UDP в ядре", "Запись в TUN", "Прочее").mapIndexedNotNull { i, label ->
                v.getOrNull(18 + i)?.takeIf { it > 0 }?.let { label to it }
            }
            val lastDown = if (v.size >= 28 && v[26] != 0L)
                "Последний обрыв · #${v[27]} [${v[26]}] ${names.getOrNull(2).orEmpty()}" else ""
            return XPath(names[0], names[1], v[1] == 1L, v[2], v[3], v[4], data.getInt("generation"),
                data.getString("transport").orEmpty(), data.getString("choice").orEmpty(),
                v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12] != 0L, v[13], v[14],
                error, v[16] != 0L, v[17] != 0L, data.getString("on_fail").orEmpty(), lastDown, losses)
        }
    }
}

internal data class Measurement(val kbps: Long, val rtt: Long)

internal class XModel(private val app: Application, private val model: MobileModel,
                      private val scope: CoroutineScope) {
    val profiles = mutableStateMapOf<String, XProfile>()
    var details by mutableStateOf("")
    var checking by mutableStateOf("")
    val errors = mutableStateMapOf<String, String>()
    private var exportId: String? = null
    var measuring by mutableStateOf("")
    val measurements = mutableStateMapOf<String, Measurement>()
    private val loads = mutableMapOf<String, Int>()

    fun open(node: Node) {
        details = node.id
        measurements.clear()
        load(node)
        model.subscriptions.refresh(node)
    }

    fun load(node: Node) {
        if (!node.xs) return
        val number = (loads[node.id] ?: 0) + 1
        loads[node.id] = number
        scope.launch {
            val next = withContext(Dispatchers.IO) {
                runCatching { node.vault(app).read().secret(::describeProfile) }
                    .getOrElse { XProfile(invalid = true) }
            }
            if (loads[node.id] == number && model.config.nodes.any { it.id == node.id }) {
                profiles[node.id] = next
            }
        }
    }

    fun revoked(id: String) {
        loads.remove(id)
        profiles[id] = XProfile(revoked = true)
        details = id
    }

    fun add(link: String, pin: String, alias: String) {
        if (model.importing) return
        if (model.config.nodes.size >= MAX_NODES) {
            model.notice("Можно сохранить до $MAX_NODES узлов")
            return
        }
        model.importing = true
        scope.launch {
            try {
                val uuid = UUID.randomUUID().toString()
                val protocol = if (link.startsWith("xs://")) "xsteer 1" else "xsteer 2"
                val node = Node("xs-profile:$uuid", protocol, alias.trim().ifEmpty {
                    "$protocol · ${uuid.take(4)}"
                }, "", "", "", bootstrap = link.startsWith("xs2://2/") &&
                    link.length - "xs2://2/".length in setOf(299, 598))
                val info = withContext(Dispatchers.IO) {
                    link.toByteArray().secret { input ->
                        pin.toByteArray().secret { code ->
                            Core.xsImport(input, code, false)?.secret { data ->
                                val description = describeProfile(data)
                                try {
                                    node.vault(app, create = true).save(data)
                                } catch (e: Exception) {
                                    runCatching { node.erase(app) }
                                    throw e
                                }
                                description
                            }
                        }
                    }
                }
                if (info == null) {
                    model.notice("Проверьте приглашение, PIN и доступ к сети")
                    return@launch
                }
                profiles[node.id] = info
                val c = model.config
                model.update(c.copy(nodes = c.nodes + node, selected = if (model.tunnel.started) c.selected else node.id))
                open(node)
            } catch (_: Exception) {
                model.notice("Не удалось сохранить профиль xsteer")
            } finally { model.importing = false }
        }
    }

    fun enroll(node: Node) {
        if (checking.isNotEmpty() || profiles[node.id]?.pending != true || !model.subscriptions.allowed(node)) return
        checking = node.id
        scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    val vault = node.vault(app)
                    vault.read().secret { pending ->
                        requireNotNull(Core.xsImport(pending, null, true)).secret { data ->
                            val info = describeProfile(data)
                            if (info.usable) vault.save(data)
                            info
                        }
                    }
                }
                loads.remove(node.id)
                profiles[node.id] = result
                if (result.usable) model.notice("Доступ одобрен")
            } catch (_: Exception) {
                errors[node.id] = "Нет ответа. Заявка сохранена"
            } finally { checking = "" }
        }
    }

    fun choose(node: Node, choice: String = node.xsChoice, transport: String = node.xsTransport) {
        val c = model.config
        val next = node.copy(xsTransport = transport, xsChoice = choice)
        if (transport != node.xsTransport) measurements.clear()
        // Editing another profile must not interrupt a running VPN.
        model.update(c.copy(nodes = c.nodes.map { if (it.id == node.id) next else it }),
            switch = node.id == c.selected && node.id == model.tunnel.active)
    }

    fun onFail(node: Node, direct: Boolean) {
        val c = model.config
        val next = node.copy(onFail = if (direct) "direct" else "drop")
        model.update(c.copy(nodes = c.nodes.map { if (it.id == node.id) next else it }))
    }

    // Only the confirmed ID survives the system file picker. No secret
    // enters a Bundle, the clipboard, or the document's suggested title.
    fun beginExport(node: Node) { exportId = node.id }

    fun finishExport(uri: Uri?) {
        val id = exportId
        exportId = null
        val node = model.config.nodes.find { it.xs && it.id == id } ?: return
        if (uri == null) return
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    node.vault(app).read().secret { data ->
                        check(describeProfile(data).usable)
                        requireNotNull(Core.xsExport(data)).secret { link ->
                            checkNotNull(app.contentResolver.openOutputStream(uri, "wt")).use { it.write(link) }
                        }
                    }
                }.isSuccess
            }
            if (!ok) errors[node.id] = "Не удалось записать файл профиля"
            model.notice(if (ok) "Профиль сохранён" else "Ошибка экспорта")
        }
    }

    fun probe(node: Node, name: String) {
        if (measuring.isNotEmpty() || !model.subscriptions.allowed(node)) return
        measuring = name.ifEmpty { "*" }
        scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    node.vault(app).read().secret { raw ->
                        node.configure(raw, name).secret { profile ->
                            requireNotNull(Core.xsProbe(profile, name.choiceBytes()))
                        }
                    }
                }
                if (details == node.id && model.config.nodes.contains(node))
                    measurements[name] = Measurement(result[0], result[1])
            } catch (_: Exception) {
                errors[node.id] = "Нода не ответила на замер"
                if (details == node.id) measurements[name] = Measurement(-1, -1)
            } finally { measuring = "" }
        }
    }
}
