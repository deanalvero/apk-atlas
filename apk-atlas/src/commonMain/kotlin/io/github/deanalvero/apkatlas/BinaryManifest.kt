package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield

private const val ANDROID = "http://schemas.android.com/apk/res/android"
private const val NONE = -1
private const val MAX_TEXT = 8 * 1024 * 1024

internal fun String.escapedXml(): String = replace("&", "&amp;").replace("<", "&lt;")
    .replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&apos;")

private fun valid(condition: Boolean) = checkApk(condition, "Invalid binary Android manifest.")

internal class BinaryManifest(private val data: ByteArray) {
    private val xml = StringBuilder()
    private val info = ManifestBuilder()
    private val elements = mutableListOf<String>()
    private val namespaces = mutableListOf<Namespace>()
    private var pending = 0
    private var pool: StringPool? = null
    private var textBudget = MAX_TEXT
    private var rootSeen = false

    private data class Namespace(val prefix: String, val uri: String)

    private fun index(at: Int) = data.u32(at).toInt()

    private fun string(id: Int): String {
        val value = pool?.get(id) ?: throw InvalidApkException("Missing manifest string pool.")
        textBudget -= value.length
        checkApk(textBudget >= 0, "Manifest text exceeds the analysis limit.")
        return value
    }

    private fun name(uri: String?, local: String): String {
        valid(local.isNotEmpty() && local.length <= 1024)
        if (uri == null) return local
        val prefix = namespaces.lastOrNull { it.uri == uri }?.prefix
            ?: throw InvalidApkException("Unknown manifest namespace.")
        return if (prefix.isEmpty()) local else "$prefix:$local"
    }

    private fun value(at: Int): String {
        val raw = index(at + 8)
        if (raw != NONE) return string(raw)
        val number = index(at + 16)
        fun hex() = number.toUInt().toString(16).padStart(8, '0')
        return when (data[at + 15].toInt() and 255) {
            0 -> "@null"
            1, 7 -> if (number == 0) "@null" else "@0x${hex()}"
            2, 8 -> "?0x${hex()}"
            3 -> string(number)
            4 -> Float.fromBits(number).toString()
            16 -> number.toString()
            17 -> "0x${hex()}"
            18 -> (number != 0).toString()
            in 28..31 -> "#${hex()}"
            else -> "0x${hex()}"
        }
    }

    private fun attribute(key: String, value: String) {
        xml.append(' ').append(key).append("=\"").append(value.escapedXml()).append('"')
        checkApk(xml.length <= MAX_TEXT, "Manifest XML exceeds the analysis limit.")
    }

    private fun open(at: Int, end: Int) {
        valid(at <= end - 20 && elements.size < 64)
        val uri = index(at).takeUnless { it == NONE }?.let(::string)
        val local = string(index(at + 4))
        val tag = name(uri, local)
        if (elements.isEmpty()) {
            valid(!rootSeen && tag == "manifest")
            rootSeen = true
        }
        xml.append("  ".repeat(elements.size)).append('<').append(tag)
        for (i in namespaces.size - pending until namespaces.size) {
            val (prefix, value) = namespaces[i]
            attribute(if (prefix.isEmpty()) "xmlns" else "xmlns:$prefix", value)
        }
        pending = 0
        val start = at + data.u16(at + 8)
        val stride = data.u16(at + 10)
        val count = data.u16(at + 12)
        valid(start >= at + 20 && stride >= 20 && start + stride.toLong() * count <= end)
        val attributes = mutableMapOf<String, String>()
        repeat(count) { i ->
            val pos = start + i * stride
            val ns = index(pos).takeUnless { it == NONE }?.let(::string)
            val key = string(index(pos + 4))
            val text = value(pos)
            attribute(name(ns, key), text)
            if (ns == ANDROID || (ns == null && key == "package")) attributes[key] = text
        }
        xml.append(">\n")
        info.open(tag, elements.lastOrNull(), attributes)
        elements += tag
    }

    suspend fun read(): ManifestInfo {
        checkApk(data.size >= 8 && data.u16(0) == 3 && index(4) == data.size,
            "Expected a compiled binary Android manifest.")
        var offset = data.u16(2)
        valid(offset >= 8)
        var chunks = 0
        while (offset < data.size) {
            if (chunks++ % 256 == 0) yield()
            valid(offset <= data.size - 8)
            val type = data.u16(offset)
            val header = data.u16(offset + 2)
            val size = index(offset + 4)
            valid(header >= 8 && size in header..data.size - offset)
            val at = offset + header
            val end = offset + size
            when (type) {
                1 -> {
                    valid(pool == null && header >= 28)
                    pool = StringPool(data, offset, at, end)
                }
                0x180 -> Unit
                0x100, 0x101 -> {
                    valid(at <= end - 8)
                    val prefix = index(at).takeUnless { it == NONE }?.let(::string).orEmpty()
                    valid(prefix.length <= 256)
                    val ns = Namespace(prefix, string(index(at + 4)))
                    if (type == 0x100) {
                        valid(namespaces.size < 64)
                        namespaces += ns
                        pending++
                    } else {
                        valid(pending == 0 && namespaces.remove(ns))
                    }
                }
                0x102 -> open(at, end)
                0x103 -> {
                    valid(at <= end - 8 && elements.isNotEmpty())
                    val uri = index(at).takeUnless { it == NONE }?.let(::string)
                    val tag = name(uri, string(index(at + 4)))
                    valid(elements.removeAt(elements.lastIndex) == tag)
                    info.close(tag)
                    xml.append("  ".repeat(elements.size)).append("</").append(tag).append(">\n")
                }
                0x104 -> {
                    valid(at <= end - 12 && elements.isNotEmpty())
                    xml.append("  ".repeat(elements.size)).append(string(index(at)).escapedXml()).append('\n')
                }
                else -> throw InvalidApkException("Unsupported binary manifest chunk.")
            }
            checkApk(xml.length <= MAX_TEXT, "Manifest XML exceeds the analysis limit.")
            offset = end
        }
        valid(rootSeen && elements.isEmpty() && namespaces.isEmpty())
        return info.build(xml.toString())
    }
}

private class StringPool(
    private val data: ByteArray,
    start: Int,
    private val offsets: Int,
    private val end: Int,
) {
    private val count = data.u32(start + 8)
    private val utf8 = data.u32(start + 16) and 256L != 0L
    private val base = start + data.u32(start + 20).toInt()

    init {
        valid(base <= end && offsets + count * 4 <= base)
    }

    operator fun get(id: Int): String {
        valid(id >= 0 && id < count)
        var pos = base + data.u32(offsets + id * 4).toInt()
        valid(pos in base until end)
        fun unit(): Int {
            valid(pos <= end - if (utf8) 1 else 2)
            if (utf8) return data[pos++].toInt() and 255
            pos += 2
            return data.u16(pos - 2)
        }
        fun length(): Int {
            val first = unit()
            val mask = if (utf8) 0x80 else 0x8000
            return if (first < mask) first else (first - mask) * mask * 2 + unit()
        }
        val chars = length()
        if (utf8) {
            val bytes = length()
            valid(bytes < end - pos && data[pos + bytes].toInt() == 0)
            return data.decodeToString(pos, pos + bytes).also { valid(it.length == chars) }
        }
        valid(chars <= (end - pos - 2) / 2 && end - pos >= 2)
        return CharArray(chars) { unit().toChar() }.concatToString().also { valid(unit() == 0) }
    }
}
