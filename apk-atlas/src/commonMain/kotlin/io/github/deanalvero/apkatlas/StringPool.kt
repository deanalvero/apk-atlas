package io.github.deanalvero.apkatlas

private fun valid(condition: Boolean) = checkApk(condition, "Invalid Android string pool.")

internal class StringPool(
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
