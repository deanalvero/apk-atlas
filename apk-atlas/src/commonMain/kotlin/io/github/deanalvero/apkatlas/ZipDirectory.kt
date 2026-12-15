package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield

private const val END_SIZE = 22
private const val MAX_COMMENT = 65_535
private const val HEADER_SIZE = 46
private const val UINT_MAX = 0xffff_ffffL
private const val MAX_DIRECTORY = 32L * 1024 * 1024
private const val MAX_RECORDS = 100_000

internal data class Payload(
    val path: String, val offset: Long, val packed: Long, val original: Long,
    val method: Int, val crc: Long, val limit: Long,
)

internal class ZipDirectory(private val size: Long, private val source: ApkSource) {
    private data class Directory(val count: Long, val length: Long, val start: Long)

    private suspend fun read(at: Long, length: Int): ByteArray {
        checkApk(length >= 0 && at >= 0 && at <= size - length)
        val bytes = source.read(at, length)
        checkApk(bytes.size == length)
        return bytes
    }

    private suspend fun locate(): Directory {
        checkApk(size >= END_SIZE, "Choose an APK file with a complete ZIP directory.")
        val length = minOf(size, (MAX_COMMENT + END_SIZE).toLong()).toInt()
        val tail = read(size - length, length)
        val end = (length - END_SIZE downTo 0).firstOrNull {
            tail.u32(it) == 0x06054b50L && it + END_SIZE + tail.u16(it + 20) == length
        } ?: throw InvalidApkException("This file is not a complete APK archive.")
        checkApk(tail.u32(end + 4) == 0L && tail.u16(end + 8) == tail.u16(end + 10),
            "Multi-volume archives are unsupported.")
        val count = tail.u16(end + 10)
        val bytes = tail.u32(end + 12)
        val start = tail.u32(end + 16)
        val endOffset = size - length + end
        if (count != 0xffff && bytes != UINT_MAX && start != UINT_MAX) {
            checkApk(start + bytes == endOffset)
            return Directory(count.toLong(), bytes, start)
        }

        val locator = read(endOffset - 20, 20)
        checkApk(locator.u32(0) == 0x07064b50L && locator.u32(4) == 0L && locator.u32(16) == 1L,
            "Missing or unsupported ZIP64 locator.")
        val offset = locator.u64(8)
        val record = read(offset, 56)
        checkApk(record.u32(0) == 0x06064b50L && record.u64(4) == endOffset - 32 - offset &&
            record.u32(16) == 0L && record.u32(20) == 0L &&
            record.u64(24) == record.u64(32))
        val directory = Directory(record.u64(32), record.u64(40), record.u64(48))
        checkApk(directory.start == offset - directory.length)
        return directory
    }

    suspend fun visit(includeFiles: Boolean, accept: (String, Long, Long, Int, Long) -> Unit): List<Payload> {
        val directory = locate()
        checkApk(directory.count <= MAX_RECORDS && directory.length <= MAX_DIRECTORY,
            "This archive exceeds the directory limit of 100,000 records or 32 MiB.")
        checkApk(directory.count * HEADER_SIZE <= directory.length)
        val data = read(directory.start, directory.length.toInt())
        var cursor = 0
        val payloads = mutableListOf<Payload>()
        repeat(directory.count.toInt()) { index ->
            if (index % 256 == 0) yield()
            val pos = cursor
            checkApk(pos <= data.size - HEADER_SIZE && data.u32(pos) == 0x02014b50L)
            checkApk(data.u16(pos + 8) and 1 == 0, "Encrypted APK entries are unsupported.")
            checkApk(data.u16(pos + 34) == 0)
            val method = data.u16(pos + 10)
            var packed = data.u32(pos + 20)
            var original = data.u32(pos + 24)
            var offset = data.u32(pos + 42)
            val nameStart = pos + HEADER_SIZE
            val nameLength = data.u16(pos + 28)
            val extra = nameStart + nameLength
            val extraEnd = extra + data.u16(pos + 30)
            cursor = extraEnd + data.u16(pos + 32)
            checkApk(cursor <= data.size && nameLength <= 4096)
            if (nameLength == 0) return@repeat
            if (packed == UINT_MAX || original == UINT_MAX || offset == UINT_MAX) {
                var i = extra
                while (i + 4 <= extraEnd && data.u16(i) != 1) i += 4 + data.u16(i + 2)
                checkApk(i + 4 <= extraEnd)
                val limit = i + 4 + data.u16(i + 2)
                checkApk(limit <= extraEnd)
                i += 4
                fun next(): Long {
                    checkApk(i + 8 <= limit)
                    val value = data.u64(i)
                    i += 8
                    return value
                }
                if (original == UINT_MAX) original = next()
                if (packed == UINT_MAX) packed = next()
                if (offset == UINT_MAX) offset = next()
            }
            checkApk(offset <= directory.start - 30 && packed <= directory.start - offset - 30 - nameLength)
            val path = data.decodeToString(nameStart, extra)
            checkApk('\uFFFD' !in path, "An entry name is not valid UTF-8.")
            if (path == MANIFEST || path == RESOURCE_TABLE || path.matches(dexName) ||
                (includeFiles && !path.endsWith('/')) || path.isNativeLibrary()) {
                payloads += Payload(path, offset, packed, original, method, data.u32(pos + 16), directory.start)
            }
            accept(path, packed, original, method, data.u32(pos + 16))
        }
        checkApk(cursor == data.size)
        val manifest = payloads.firstOrNull { it.path == MANIFEST }
            ?: throw InvalidApkException("No AndroidManifest.xml at the APK root.")
        payloadStart(manifest)
        return payloads
    }

    suspend fun payloadStart(file: Payload): Long {
        val nameSize = file.path.encodeToByteArray().size
        val local = read(file.offset, 30 + nameSize)
        checkApk(local.u32(0) == 0x04034b50L && local.u16(6) and 1 == 0 &&
            local.u16(8) == file.method && local.u16(26) == nameSize &&
            local.decodeToString(30) == file.path, "Invalid local header for ${file.path}.")
        val start = file.offset + local.size + local.u16(28)
        checkApk(start <= file.limit - file.packed, "Entry overlaps the ZIP directory.")
        return start
    }

    suspend fun storedRange(file: Payload, start: Long, offset: Long, length: Int): ByteArray {
        checkApk(file.method == 0 && file.original == file.packed && offset >= 0 && offset <= file.original - length,
            "Invalid stored entry range.")
        return read(start + offset, length)
    }

    suspend fun contents(file: Payload): ByteArray {
        val maxBytes = (if (file.path == MANIFEST) 4L else 64L) * 1024 * 1024
        checkApk(file.original in 0..maxBytes && file.packed in 0..maxBytes + 65536,
            "Entry exceeds the ${maxBytes / 1048576} MiB analysis limit.")
        val start = payloadStart(file)
        val result = when (file.method) {
            0 -> {
                checkApk(file.packed == file.original, "Stored entry sizes disagree.")
                read(start, file.original.toInt())
            }
            8 -> ByteArray(file.original.toInt()).also { destination ->
                checkApk(file.packed > 0, "Empty DEFLATE stream.")
                rawCodec(destination).use { decoder ->
                    stream(start, file.packed) { bytes, end ->
                        decoder.push(bytes, end == file.packed)
                    }
                    checkApk(decoder.written == file.original, "Truncated DEFLATE data.")
                }
            }
            else -> throw InvalidApkException("Unsupported ZIP compression method ${file.method}.")
        }
        checkApk(result.crc32() == file.crc, "Entry CRC-32 mismatch.")
        return result
    }

    suspend fun downloadSize(progress: (AnalysisProgress) -> Unit): Long =
        rawCodec(null).use { encoder ->
            stream(0, size) { bytes, end ->
                encoder.push(bytes, end == size)
                progress(AnalysisProgress(AnalysisStage.DOWNLOAD, end, size))
            }
            encoder.written + 18L
        }

    private suspend inline fun stream(start: Long, length: Long, consume: (ByteArray, Long) -> Unit) {
        var done = 0L
        while (done < length) {
            yield()
            val chunk = read(start + done, minOf(256 * 1024L, length - done).toInt())
            done += chunk.size
            consume(chunk, done)
        }
    }
}

internal fun ByteArray.u16(i: Int): Int =
    (this[i].toInt() and 255) or ((this[i + 1].toInt() and 255) shl 8)

internal fun ByteArray.u32(i: Int): Long = u16(i).toLong() or (u16(i + 2).toLong() shl 16)

private fun ByteArray.u64(i: Int): Long {
    val value = u32(i) or (u32(i + 4) shl 32)
    checkApk(value >= 0, "ZIP64 value exceeds supported range.")
    return value
}

private val crcTable = IntArray(256) { value ->
    var v = value
    repeat(8) { v = (v ushr 1) xor if (v and 1 != 0) 0xedb88320.toInt() else 0 }
    v
}

private suspend fun ByteArray.crc32(): Long {
    var crc = -1
    for (i in indices) {
        if (i and 0x3ffff == 0) yield()
        crc = (crc ushr 8) xor crcTable[(crc xor this[i].toInt()) and 255]
    }
    return crc.inv().toLong() and UINT_MAX
}
