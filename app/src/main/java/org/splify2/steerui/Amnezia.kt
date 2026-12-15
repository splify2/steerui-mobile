package org.splify2.steerui

import android.content.Context
import android.net.Uri
import java.util.UUID

private const val AMNEZIA_MAX = 1024 * 1024

internal fun String.isAmnezia(): Boolean {
    val first = removePrefix("\uFEFF").lineSequence().map { it.trim() }
        .firstOrNull { it.isNotEmpty() && !it.startsWith('#') } ?: return false
    return first.startsWith("vpn://", true) || first.startsWith("[Interface]", true)
}

internal class AmneziaFailure(val reason: String) : Exception()

internal fun Context.readAmnezia(uri: Uri): ByteArray =
    checkNotNull(contentResolver.openInputStream(uri)).use { input ->
        ByteArray(AMNEZIA_MAX + 1).secret { buf ->
            var used = 0
            while (used < buf.size) {
                val n = input.read(buf, used, buf.size - used)
                if (n < 0) break
                check(n > 0)
                used += n
            }
            if (used > AMNEZIA_MAX) throw AmneziaFailure("Файл больше 1 МиБ")
            buf.copyOf(used)
        }
    }

// The only user-visible exception text here comes from the core's import
// boundary. Neither the original export nor any extracted URL enters Settings.
internal fun storeAmnezia(context: Context, input: ByteArray, alias: String, room: Int): List<Node> {
    val outputs = try {
        input.secret { Core.amneziaImport(it) }
    } catch (e: IllegalArgumentException) {
        throw AmneziaFailure(e.message ?: "Проверьте экспорт AmneziaVPN")
    }
    val nodes = mutableListOf<Node>()
    try {
        if (outputs.size / 2 > room) throw AmneziaFailure("Можно сохранить до $MAX_NODES узлов")
        for (i in outputs.indices step 2) {
            val scheme = outputs[i].decodeToString()
            val profile = outputs[i + 1]
            val id = UUID.randomUUID().toString()
            val ref = "amnezia-profile:$id"
            val name = alias.trim().let { if (it.isNotEmpty() && outputs.size > 2) "$it · ${i / 2 + 1}" else it }
            val node = if (scheme == "awg") {
                val info = requireNotNull(Core.awgInfo(profile))
                Node(ref, scheme, name.ifEmpty { "${info[1]} · ${id.take(4)}" }, "", "", "")
            } else {
                val info = requireNotNull(Core.inspect(profile))
                Node(ref, scheme, name, info[2].decodeToString(), info[3].decodeToString(), "")
            }
            nodes.add(node)
            node.vault(context, create = true).save(profile)
        }
        return nodes
    } catch (e: Exception) {
        nodes.forEach { runCatching { it.erase(context) } }
        throw e
    } finally {
        outputs.forEach { it.fill(0) }
    }
}

internal data class AwgPath(val mtu: Int, val peers: Int, val tx: Long, val rx: Long,
                            val failed: Long, val outage: Boolean, val dnsBlocked: Boolean)
