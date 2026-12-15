package org.splify2.steerui

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.URL
import java.util.UUID

internal const val MAX_LISTS = 64
internal const val MAX_MANUAL = 65536

internal data class CatalogEntry(
    val name: String, val kind: String, val source: String, val url: String,
    val sample: String, val partial: Boolean
)

internal fun readCatalog(context: Context): List<CatalogEntry> {
    val index = context.assets.open("catalog.json").bufferedReader().use { JSONObject(it.readText()) }
    val entries = index.getJSONArray("entries")
    return List(entries.length()) { i ->
        val item = entries.getJSONObject(i)
        // Search samples don't say which individual records carry conditions.
        // For those entries only the publisher's SRS can reproduce the rule.
        val sample = buildString {
            if (!item.has("conditions")) for (key in listOf("domains", "prefixes")) {
                val rows = item.optJSONArray(key) ?: continue
                for (j in 0 until rows.length()) appendLine(rows.getString(j))
            }
        }
        CatalogEntry(item.getString("name"), item.getString("kind"), item.getString("source"),
            item.getString("url"), sample, item.optBoolean("partial"))
    }
}

internal data class ListContent(
    val lines: String = "", val size: Int = 0, val updated: Long = 0,
    val skipped: Int = 0, val manual: String = ""
) {
    val count = lines.count { it == '\n' }
    val hash = lines.digest()
}

internal data class Destination(
    val id: String = UUID.randomUUID().toString(),
    val name: String, val url: String = "", val hours: Int = 24,
    val proto: String = "both", val ports: String = "",
    val content: ListContent = ListContent(), val error: String = "", val snapshot: String = ""
) {
    val filter = requireNotNull(ListParser.filter(proto, ports))
    fun due(now: Long) = url.isNotEmpty() && hours > 0 &&
        (content.updated == 0L || now < content.updated || now - content.updated >= hours * 3600000L)

    fun json() = JSONObject().put("id", id).put("name", name).put("url", url)
        .put("hours", hours).put("proto", proto).put("ports", ports).put("error", error)
        .put("snapshot", snapshot).put("manual", content.manual).put("lines", content.lines).put("size", content.size)
        .put("updated", content.updated).put("skipped", content.skipped)

    companion object {
        fun read(j: JSONObject) = Destination(j.getString("id"), j.getString("name"), j.getString("url"),
            j.getInt("hours"), j.getString("proto"), j.getString("ports"),
            ListContent(j.getString("lines"), j.getInt("size"), j.getLong("updated"),
                j.getInt("skipped"), j.getString("manual")), j.getString("error"), j.optString("snapshot", ""))
    }
}

internal fun validUrl(input: String, httpsOnly: Boolean = false) = runCatching {
    val url = URL(input)
    (url.protocol == "https" || !httpsOnly && url.protocol == "http") &&
        url.host.isNotEmpty() && input.none(Char::isWhitespace) && input.length <= 4096
}.getOrDefault(false)

internal fun manualContent(text: String): ListContent {
    val parsed = ListParser.parse(text)
    return ListContent(parsed.lines, text.toByteArray().size, System.currentTimeMillis(), parsed.skipped, text)
}

internal class ListFailure(message: String) : IOException(message)

internal fun Destination.download(context: Context): Destination {
    return try {
        require(validUrl(url, httpsOnly = true))
        val data = fetch(url, list = true)
        val now = System.currentTimeMillis()
        val content = if (URL(url).path.endsWith(".srs", true) ||
            data.size >= 3 && data.decodeToString(0, 3) == "SRS") {
            // Limit the expanded stream before Steer allocates a succinct tree.
            if (data.size < 6) throw ListFailure("Повреждённый SRS")
            try {
                java.util.zip.InflaterInputStream(data.inputStream(4, data.size - 4)).use { input ->
                    val buffer = ByteArray(16384)
                    var size = 0
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        size += n
                        if (size > 8 * 1024 * 1024) throw ListFailure("SRS больше 8 МиБ после распаковки")
                    }
                }
            } catch (e: ListFailure) { throw e }
            catch (_: IOException) { throw ListFailure("Повреждённый SRS") }
            val file = File.createTempFile("rules-", ".srs", context.cacheDir)
            try {
                file.writeBytes(data)
                val lines = Core.readSrs(file.absolutePath.toByteArray())
                    ?: throw ListFailure("Неподдерживаемый, повреждённый или слишком большой SRS")
                ListContent(lines.decodeToString(), data.size, now)
            } finally { file.delete() }
        } else {
            val text = data.decodeToString(throwOnInvalidSequence = true)
            if (text.trimStart().startsWith("<")) throw ListFailure("Вместо списка пришла веб-страница")
            val parsed = try { ListParser.parse(text) }
                catch (e: IOException) { throw ListFailure(e.message ?: "Ошибка разбора") }
            ListContent(parsed.lines, data.size, now, parsed.skipped)
        }
        copy(content = content, error = "")
    } catch (e: Exception) {
        copy(error = when (e) {
            is ListFailure -> e.message ?: "Ошибка списка"
            is java.net.SocketTimeoutException -> "Время ожидания истекло"
            is java.nio.charset.CharacterCodingException -> "Нужен текст UTF-8"
            else -> "Не удалось загрузить список"
        })
    }
}
