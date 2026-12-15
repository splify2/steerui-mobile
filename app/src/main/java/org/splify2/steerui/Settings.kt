package org.splify2.steerui

import android.content.Context
import android.net.InetAddresses
import android.system.Os
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.IDN
import java.net.Inet4Address
import java.net.URL
import java.security.MessageDigest

internal const val MAX_NODES = 1024
internal const val MAX_BYTES = 4 * 1024 * 1024

internal fun String.digest() = MessageDigest.getInstance("SHA-256")
    .digest(toByteArray()).joinToString("") { "%02x".format(it) }

internal data class Node(
    val link: String, val protocol: String, val name: String, val host: String,
    val port: String, val source: String
) {
    val id = link.digest()
    val address get() = if (':' in host) "[$host]:$port" else "$host:$port"
    val title get() = name.ifBlank { address }
    fun json() = JSONObject().put("link", link).put("protocol", protocol).put("name", name)
        .put("host", host).put("port", port).put("source", source)
}

internal data class Rule(val kind: String, val pattern: String, val action: String) {
    fun json() = JSONObject().put("kind", kind).put("pattern", pattern).put("action", action)
}

internal fun normalize(kind: String, input: String): String? = runCatching {
    val text = input.trim()
    if (kind == "cidr") {
        val ip = InetAddresses.parseNumericAddress(text.substringBefore('/'))
        val bits = text.substringAfter('/', "").toInt()
        require(bits in 0..(ip.address.size * 8) && '%' !in text)
        "${ip.hostAddress}/$bits"
    } else {
        val name = IDN.toASCII(text.trim('.'), IDN.USE_STD3_ASCII_RULES).lowercase()
        require(name.length in 1..253 && name.split('.').all { it.length in 1..63 })
        name
    }
}.getOrNull()

internal fun validDns(value: String) = runCatching {
    val ip = InetAddresses.parseNumericAddress(value)
    ip is Inet4Address && !ip.isLoopbackAddress && !ip.isAnyLocalAddress && !ip.isMulticastAddress
}.getOrDefault(false)

internal data class Settings(
    val nodes: List<Node> = emptyList(),
    val selected: String = "",
    val urls: List<String> = emptyList(),
    val rules: List<Rule> = emptyList(),
    val fallback: String = "proxy",
    val dns: String = "1.1.1.1",
    val only: Boolean = false,
    val apps: Set<String> = emptySet()
) {
    val node get() = nodes.firstOrNull { it.id == selected }
    val policy get() = buildString {
        appendLine(fallback)
        for (r in rules) appendLine("${r.action} ${r.kind} ${r.pattern}")
    }
    val fingerprint = "$dns|$only|${apps.sorted()}|$policy".digest()
    fun withNodes(next: List<Node>) = copy(nodes = next, selected =
        next.find { it.id == selected }?.id ?: next.firstOrNull()?.id.orEmpty())

    fun save(context: Context) {
        val data = JSONObject().put("nodes", JSONArray(nodes.map { it.json() }))
            .put("selected", selected).put("urls", JSONArray(urls))
            .put("rules", JSONArray(rules.map { it.json() })).put("fallback", fallback)
            .put("dns", dns).put("only", only).put("apps", JSONArray(apps)).toString().toByteArray()
        require(data.size <= 12 * 1024 * 1024)
        // A single UI writer publishes a complete file across processes,
        // including API 29 where AtomicFile used a backup file.
        val temp = File(context.filesDir, "settings.json.new")
        FileOutputStream(temp).use {
            it.write(data)
            it.fd.sync()
        }
        Os.rename(temp.absolutePath, file(context).absolutePath)
    }

    companion object {
        private fun file(c: Context) = File(c.filesDir, "settings.json")
        fun read(c: Context): Settings {
            val file = file(c)
            if (!file.exists()) return Settings()
            val json = JSONObject(file.readText())
            fun strings(key: String) = json.getJSONArray(key).let { a -> List(a.length()) { a.getString(it) } }
            fun <T> list(key: String, make: (JSONObject) -> T) = json.getJSONArray(key).let { a ->
                List(a.length()) { make(a.getJSONObject(it)) }
            }
            return Settings(
                list("nodes") { n ->
                    Node(n.getString("link"), n.getString("protocol"), n.getString("name"),
                        n.getString("host"), n.getString("port"), n.getString("source"))
                },
                json.getString("selected"), strings("urls"),
                list("rules") { Rule(it.getString("kind"), it.getString("pattern"), it.getString("action")) },
                json.getString("fallback"), json.getString("dns"), json.getBoolean("only"), strings("apps").toSet()
            )
        }
    }
}

private fun fetch(url: String): ByteArray {
    val connection = URL(url).openConnection() as HttpURLConnection
    try {
        connection.connectTimeout = 10000
        connection.readTimeout = 15000
        connection.setRequestProperty("User-Agent", "SteerUI/0.1 (Android)")
        require(connection.responseCode in 200..299)
        return connection.inputStream.use { input ->
            val output = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(16384)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                require(output.size() + n <= MAX_BYTES)
                output.write(buffer, 0, n)
            }
            output.toByteArray()
        }
    } finally { connection.disconnect() }
}

internal fun importNodes(text: String, url: String): List<Node> {
    val body = if (url.isEmpty()) text.toByteArray() else fetch(url)
    require(body.size <= MAX_BYTES)
    val raw = requireNotNull(Core.subscription(body)).decodeToString()
    val source = if (url.isEmpty()) "" else url.digest()
    val result = linkedMapOf<String, Node>()
    for (line in raw.lineSequence()) {
        val link = line.trim()
        if (link.isEmpty() || link.length > 65536) continue
        val data = Core.inspect(link.toByteArray()) ?: continue
        val (scheme, name, host, port) = data.map { it.decodeToString().filterNot(Char::isISOControl) }
        val node = Node(link, scheme, name, host, port, source)
        result[node.id] = node
        require(result.size <= MAX_NODES)
    }
    return result.values.toList()
}
