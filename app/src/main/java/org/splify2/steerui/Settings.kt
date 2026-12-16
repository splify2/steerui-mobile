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
import java.net.URL
import java.security.MessageDigest

internal const val MAX_NODES = 1024

internal fun String.digest() = MessageDigest.getInstance("SHA-256")
    .digest(toByteArray()).joinToString("") { "%02x".format(it) }

internal data class Node(
    val link: String, val protocol: String, val name: String, val host: String,
    val port: String, val source: String,
    val xsTransport: String = "auto", val xsChoice: String = "",
    val onFail: String = "drop", val bootstrap: Boolean = false
) {
    val id = link.digest()
    val subscription get() = link.startsWith("steer-sub:")
    val xs get() = subscription || link.startsWith("xs-profile:")
    val amnezia get() = link.startsWith("amnezia-profile:")
    val encrypted get() = xs || amnezia
    val awg get() = amnezia && protocol == "awg"
    val packet get() = xs || awg
    val address get() = when {
        xs -> xsChoice.ifEmpty { "Авто" }
        awg -> "Профиль на устройстве"
        ':' in host -> "[$host]:$port"
        else -> "$host:$port"
    }
    val title get() = name.ifBlank { address }
    fun json() = JSONObject().put("link", link).put("protocol", protocol).put("name", name)
        .put("host", host).put("port", port).put("source", source)
        .apply { if (xs) put("xsTransport", xsTransport).put("xsChoice", xsChoice)
            .put("on_fail", onFail).put("bootstrap", bootstrap) }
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
    '%' !in value && !ip.isLoopbackAddress && !ip.isAnyLocalAddress && !ip.isMulticastAddress
}.getOrDefault(false)

internal data class Settings(
    val nodes: List<Node> = emptyList(),
    val selected: String = "",
    val urls: List<String> = emptyList(),
    val rules: List<Rule> = emptyList(),
    val fallback: String = "proxy",
    val dns: String = "1.1.1.1",
    val only: Boolean = false,
    val apps: Set<String> = emptySet(),
    val lists: List<Destination> = emptyList(),
    val trace: Boolean = false
) {
    val node get() = nodes.firstOrNull { it.id == selected }
    val byId = lists.associateBy { it.id }
    val referenced = rules.filter { it.kind == "list" }.map { byId.getValue(it.pattern) }
    val withinLimits get() = lists.size <= MAX_LISTS && rules.size <= 512 &&
        lists.sumOf { it.content.count } <= ListParser.MAX_ITEMS &&
        lists.sumOf { it.content.lines.length } <= ListParser.MAX_POLICY &&
        rules.size - referenced.size + referenced.sumOf { it.content.count } <= ListParser.MAX_ITEMS &&
        fallback.length + 1L + referenced.sumOf { it.content.lines.length.toLong() } +
            rules.sumOf { it.action.length + it.kind.length + 3 +
                if (it.kind == "list") byId.getValue(it.pattern).filter.length else it.pattern.length } <= ListParser.MAX_POLICY
    val policy get() = buildString {
        require(withinLimits)
        appendLine(fallback)
        for (r in rules) {
            if (r.kind == "list") {
                val list = byId.getValue(r.pattern)
                require(list.content.count > 0)
                appendLine("${r.action} list ${list.filter}")
                append(list.content.lines)
            } else appendLine("${r.action} ${r.kind} ${r.pattern}")
        }
    }
    // Fingerprint small references on UI edits. Materialize the full policy only in :vpn.
    val fingerprint = buildString {
        appendLine("$dns|$only|${apps.sorted()}|$fallback")
        for (r in rules) {
            if (r.kind == "list") {
                val list = byId.getValue(r.pattern)
                appendLine("${r.action} list ${list.filter} ${list.content.hash}")
            } else appendLine("${r.action} ${r.kind} ${r.pattern}")
        }
    }.digest()

    fun replacing(list: Destination): Settings = copy(lists =
        if (list.id in byId) lists.map { if (it.id == list.id) list else it } else lists + list)

    fun withNodes(next: List<Node>) = copy(nodes = next, selected =
        next.find { it.id == selected }?.id ?: next.firstOrNull()?.id.orEmpty())

    fun save(context: Context) {
        require(withinLimits)
        val data = JSONObject().put("version", 2).put("lists", JSONArray(lists.map { it.json() }))
            .put("nodes", JSONArray(nodes.map { it.json() }))
            .put("trace", trace).put("selected", selected).put("urls", JSONArray(urls))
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
                        n.getString("host"), n.getString("port"), n.getString("source"),
                        n.optString("xsTransport", "auto"), n.optString("xsChoice", ""),
                        if (n.optString("on_fail") == "direct") "direct" else "drop",
                        n.optBoolean("bootstrap", false))
                },
                json.getString("selected"), strings("urls"),
                list("rules") { Rule(it.getString("kind"), it.getString("pattern"), it.getString("action")) },
                json.getString("fallback"), json.getString("dns"), json.getBoolean("only"), strings("apps").toSet(),
                // v1 stored the same ordered single rules, without a list registry.
                if (json.has("lists")) list("lists") { Destination.read(it) } else emptyList(),
                json.optBoolean("trace", false)
            )
        }
    }
}

internal fun fetch(url: String, list: Boolean = false): ByteArray {
    val start = System.nanoTime()
    val connection = URL(url).openConnection() as HttpURLConnection
    try {
        connection.connectTimeout = 10000
        connection.readTimeout = 15000
        connection.setRequestProperty("User-Agent", "SteerUI/0.1 (Android)")
        val code = connection.responseCode
        if (code !in 200..299 || list && code != 200) throw ListFailure("HTTP $code")
        if (list && (connection.url.protocol != "https" || connection.contentType.orEmpty().startsWith("text/html", true)))
            throw ListFailure("Нужен список по HTTPS")
        return connection.inputStream.use { input ->
            val output = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(16384)
            while (true) {
                if (list && System.nanoTime() - start > 20_000_000_000L)
                    throw java.net.SocketTimeoutException()
                val n = input.read(buffer)
                if (n < 0) break
                if (output.size() + n > MAX_BYTES) throw ListFailure("Файл больше 4 МиБ")
                output.write(buffer, 0, n)
            }
            output.toByteArray()
        }
    } finally { connection.disconnect() }
}

internal fun importNodes(text: String, url: String, downloaded: ByteArray? = null): List<Node> {
    val body = downloaded ?: if (url.isEmpty()) text.toByteArray() else fetch(url)
    require(body.size <= MAX_BYTES)
    val raw = requireNotNull(Core.subscription(body)).decodeToString()
    val source = if (url.isEmpty()) "" else url.digest()
    val result = linkedMapOf<String, Node>()
    for (line in raw.lineSequence()) {
        val link = line.trim()
        if (link.isEmpty() || link.length > 65536) continue
        if (link.startsWith("xs://", true) || link.startsWith("xs2://", true) ||
            link.startsWith("vpn://", true) || link.startsWith("{")) continue
        val data = Core.inspect(link.toByteArray()) ?: continue
        val (scheme, name, host, port) = data.map { it.decodeToString().filterNot(Char::isISOControl) }
        val node = Node(link, scheme, name, host, port, source)
        result[node.id] = node
        require(result.size <= MAX_NODES)
    }
    return result.values.toList()
}
