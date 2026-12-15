package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield
import kotlinx.serialization.Serializable

internal const val RESOURCE_TABLE = "resources.arsc"

@Serializable
data class ResourceValue(
    val id: String,
    val packageName: String,
    val type: String,
    val name: String,
    val configuration: String,
    val value: String,
    val reference: String? = null,
)

internal fun List<ResourceValue>.resolveDefault(raw: String?): String? {
    if (raw == null || !raw.startsWith("@0x")) return raw
    var id = raw.drop(1)
    val visited = mutableSetOf<String>()
    while (visited.size < 32 && visited.add(id)) {
        val entry = firstOrNull { it.id == id && it.configuration == "default" } ?: return raw
        id = entry.reference ?: return entry.value
    }
    return raw
}

private fun validResource(condition: Boolean) = checkApk(condition, "Invalid Android resource table.")
private fun Int.hexId() = "0x" + toUInt().toString(16).padStart(8, '0')

internal class ResourceTable(private val bytes: ByteArray) {
    private data class Chunk(val type: Int, val start: Int, val body: Int, val end: Int)
    private val values = mutableListOf<ResourceValue>()
    private var strings: StringPool? = null
    private var textBudget = 12 * 1024 * 1024
    private var slots = 8_000_000
    private var maps = 200_000

    private fun word(pos: Int) = bytes.u32(pos).toInt()
    private fun byte(pos: Int) = bytes[pos].toInt() and 255

    private fun chunk(pos: Int, end: Int): Chunk {
        validResource(pos in 0..end - 8)
        val header = bytes.u16(pos + 2)
        val size = word(pos + 4)
        validResource(header >= 8 && size in header..end - pos)
        return Chunk(bytes.u16(pos), pos, pos + header, pos + size)
    }

    private fun Chunk.pool(): StringPool {
        validResource(type == 1 && body - start >= 28)
        return StringPool(bytes, start, body, end)
    }

    private fun track(value: String): String {
        textBudget -= value.length
        checkApk(textBudget >= 0, "Resource text exceeds the index limit.")
        return value
    }

    suspend fun read(): List<ResourceValue> {
        val root = chunk(0, bytes.size)
        validResource(root.type == 2 && root.body >= 12 && root.end == bytes.size)
        var pos = root.body
        var packages = 0
        while (pos < root.end) {
            yield()
            val part = chunk(pos, root.end)
            when (part.type) {
                1 -> strings = part.pool()
                0x200 -> {
                    readPackage(part)
                    packages++
                }
            }
            pos = part.end
        }
        validResource(packages == word(8))
        return values
    }

    private suspend fun readPackage(pkg: Chunk) {
        val start = pkg.start
        validResource(pkg.body - start >= 284)
        val id = word(start + 8)
        val shift = if (pkg.body - start >= 288) word(start + 284) else 0
        validResource(id in 0..255 && shift in 0..255)
        val name = CharArray(128) { bytes.u16(start + 12 + it * 2).toChar() }
            .concatToString().substringBefore('\u0000')
        fun pool(at: Int): StringPool {
            val pos = start + word(start + at)
            validResource(pos in pkg.body until pkg.end)
            return chunk(pos, pkg.end).pool()
        }
        val types = pool(268)
        val keys = pool(276)
        var pos = pkg.body
        while (pos < pkg.end) {
            val part = chunk(pos, pkg.end)
            if (part.type == 0x201) {
                validResource(part.body - pos >= 24)
                val typeId = byte(pos + 8)
                validResource(typeId > 0 && typeId + shift <= 255)
                val prefix = (id shl 24) or ((typeId + shift) shl 16)
                readType(part, prefix, name, track(types[typeId - 1]), keys)
            }
            pos = part.end
        }
    }

    private suspend fun readType(part: Chunk, prefix: Int, pkg: String, type: String, keys: StringPool) {
        val at = part.start
        validResource(part.body - at >= 24)
        val flags = byte(at + 9)
        val count = word(at + 12)
        val base = at + word(at + 16)
        val sparse = flags and 1 != 0
        val short = flags and 2 != 0
        validResource(count in 0..65536 && !(sparse && short))
        slots -= count
        checkApk(slots >= 0, "Too many resource configurations.")
        val stride = if (short) 2 else 4
        validResource(base in part.body + count * stride..part.end)
        val config = configuration(at + 20, part.body)
        repeat(count) { i ->
            if (i % 1024 == 0) yield()
            val slot = part.body + stride * i
            val index = if (sparse) bytes.u16(slot) else i
            val offset = when {
                sparse -> bytes.u16(slot + 2) * 4
                short -> bytes.u16(slot).let { if (it == 65535) -1 else it * 4 }
                else -> word(slot)
            }
            if (offset == -1) return@repeat
            validResource(offset in 0..part.end - base - 8)
            val pos = base + offset
            val entryFlags = bytes.u16(pos + 2)
            val compact = entryFlags and 8 != 0
            val key = if (compact) bytes.u16(pos) else word(pos + 4)
            val value = when {
                compact -> format(entryFlags ushr 8, word(pos + 4))
                else -> {
                    val size = bytes.u16(pos)
                    validResource(size in 8..part.end - pos)
                    if (entryFlags and 1 == 0) scalar(pos + size, part.end)
                    else bag(pos, size, part.end)
                }
            }
            checkApk(values.size < 150_000, "Too many resource values.")
            val ref = value.takeIf { it.startsWith("@0x") && it.length == 11 }?.drop(1)
            values += ResourceValue((prefix or index).hexId(), track(pkg), track(type), track(keys[key]),
                track(config), track(value), ref)
        }
    }

    private fun bag(pos: Int, size: Int, end: Int): String {
        validResource(size >= 16)
        val count = word(pos + 12)
        validResource(count in 0..(end - pos - size) / 12)
        maps -= count
        checkApk(maps >= 0, "Too many resource map values.")
        return buildString {
            val parent = word(pos + 8)
            if (parent != 0) append("parent=@").append(parent.hexId()).append(' ')
            append('{')
            repeat(count) { i ->
                val item = pos + size + 12 * i
                if (i > 0) append(", ")
                append(word(item).hexId()).append('=').append(scalar(item + 4, end))
                checkApk(length <= 1_048_576, "Resource map exceeds the text limit.")
            }
            append('}')
        }
    }

    private fun scalar(pos: Int, end: Int): String {
        validResource(pos <= end - 8 && bytes.u16(pos) == 8)
        return format(byte(pos + 3), word(pos + 4))
    }

    private fun format(type: Int, data: Int) = formatResource(type, data) { id ->
        strings?.get(id) ?: throw InvalidApkException("Missing resource string pool.")
    }

    private fun configuration(pos: Int, end: Int): String {
        val size = word(pos)
        validResource(size in 4..minOf(1024, end - pos))
        if ((4 until size).all { byte(pos + it) == 0 }) return "default"
        fun u8(i: Int) = if (i < size) byte(pos + i) else 0
        fun u16(i: Int) = if (i + 1 < size) bytes.u16(pos + i) else 0
        fun language(i: Int, base: Char): String {
            val a = u8(i)
            val b = u8(i + 1)
            if (a and 128 == 0) return "${a.toChar()}${b.toChar()}".trimEnd('\u0000')
            return charArrayOf(base + (b and 31), base + ((b ushr 5) or ((a and 3) shl 3)),
                base + ((a ushr 2) and 31)).concatToString()
        }
        return buildList {
            if (u16(4) != 0) add("mcc${u16(4)}")
            if (u16(6) != 0) add("mnc${u16(6)}")
            if (u8(8) != 0) add(language(8, 'a'))
            if (u8(10) != 0) add("r" + language(10, '0'))
            if (u16(30) != 0) add("sw${u16(30)}dp")
            if (u16(32) != 0) add("w${u16(32)}dp")
            if (u16(34) != 0) add("h${u16(34)}dp")
            when (u8(12)) { 1 -> add("port"); 2 -> add("land") }
            when (u8(29) and 48) { 16 -> add("notnight"); 32 -> add("night") }
            val density = u16(14)
            if (density != 0) add(densityNames[density] ?: "${density}dpi")
            if (u16(24) != 0) add("v${u16(24)}")
        }.joinToString("-").ifBlank { "other" }
    }

    private companion object {
        val densityNames = mapOf(120 to "ldpi", 160 to "mdpi", 213 to "tvdpi", 240 to "hdpi",
            320 to "xhdpi", 480 to "xxhdpi", 640 to "xxxhdpi", 65534 to "anydpi", 65535 to "nodpi")
    }
}

internal fun formatResource(type: Int, data: Int, string: (Int) -> String): String = when (type) {
    0 -> if (data == 1) "@empty" else "@null"
    1, 7 -> if (data == 0) "@null" else "@${data.hexId()}"
    2, 8 -> "?${data.hexId()}"
    3 -> string(data)
    4 -> Float.fromBits(data).toString()
    5, 6 -> {
        val divisor = 1 shl intArrayOf(0, 7, 15, 23)[data ushr 4 and 3]
        val number = (data shr 8).toDouble() / divisor
        val units = if (type == 5) listOf("px", "dp", "sp", "pt", "in", "mm") else listOf("%", "%p")
        val unit = units.getOrNull(data and 15)
        if (unit == null) data.hexId() else "${if (type == 6) number * 100 else number}$unit"
    }
    16 -> data.toString()
    18 -> (data != 0).toString()
    in 28..31 -> "#" + data.hexId().drop(2)
    else -> data.hexId()
}
