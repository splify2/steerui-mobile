package org.splify2.steerui

import android.app.Application
import android.os.Bundle
import androidx.compose.runtime.*
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

internal data class XPath(
    val exit: String, val entry: String, val quic: Boolean, val kbps: Long, val rtt: Long,
    val until: Long, val generation: Int, val transport: String, val choice: String
) {
    companion object {
        fun from(data: Bundle): XPath? {
            val names = data.getStringArray("path") ?: return null
            val v = data.getLongArray("xs") ?: return null
            return XPath(names[0], names[1], v[1] == 1L, v[2], v[3], v[4], data.getInt("generation"),
                data.getString("transport").orEmpty(), data.getString("choice").orEmpty())
        }
    }
}

internal data class Measurement(val kbps: Long, val rtt: Long)

internal class XModel(private val app: Application, private val model: MobileModel,
                      private val scope: CoroutineScope) {
    val profiles = mutableStateMapOf<String, XProfile>()
    var details by mutableStateOf("")
    var checking by mutableStateOf("")
    var approvalError by mutableStateOf(false)
    var measuring by mutableStateOf("")
    val measurements = mutableStateMapOf<String, Measurement>()
    private val loads = mutableMapOf<String, Int>()

    fun open(node: Node) {
        details = node.id
        approvalError = false
        measurements.clear()
        load(node)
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
                }, "", "", "")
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
                model.update(c.copy(nodes = c.nodes + node, selected = node.id))
                open(node)
            } catch (_: Exception) {
                model.notice("Не удалось сохранить профиль xsteer")
            } finally { model.importing = false }
        }
    }

    fun enroll(node: Node) {
        if (checking.isNotEmpty() || profiles[node.id]?.pending != true) return
        checking = node.id
        approvalError = false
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
                approvalError = true
            } finally { checking = "" }
        }
    }

    fun choose(node: Node, choice: String = node.xsChoice, transport: String = node.xsTransport) {
        val c = model.config
        val next = node.copy(xsTransport = transport, xsChoice = choice)
        if (transport != node.xsTransport) measurements.clear()
        model.update(c.copy(nodes = c.nodes.map { if (it.id == node.id) next else it },
            selected = node.id), switch = transport == node.xsTransport)
    }

    fun probe(node: Node, name: String) {
        if (measuring.isNotEmpty()) return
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
                if (details == node.id) measurements[name] = Measurement(-1, -1)
            } finally { measuring = "" }
        }
    }
}
