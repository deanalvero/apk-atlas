package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield
import kotlinx.serialization.Serializable

@Serializable
data class ElfInfo(
    val bits: Int,
    val machine: String,
    val loadSegments: Int,
    val minimumAlignment: Long,
    val alignedFor16KiB: Boolean,
    val storedOffset: Long?,
) {
    val zipAlignedFor16KiB: Boolean? = storedOffset?.let { it % 16384 == 0L }
}

internal suspend fun ZipDirectory.inspectLibraries(
    libraries: List<NativeLibrary>,
    payloads: List<Payload>,
): List<NativeLibrary> {
    if (libraries.isEmpty()) return emptyList()
    val files = payloads.filter { it.path.isNativeLibrary() }.associateBy { it.path }
    var budget = 128L * 1024 * 1024
    return libraries.mapIndexed { index, lib ->
        yield()
        val file = files.getValue("lib/${lib.abi}/${lib.name}")
        try {
            checkApk(index < 512, "Limited to 512 native libraries.")
            val elf = if (file.method == 0) {
                val start = payloadStart(file)
                readElf(file.original, start) { offset, length -> storedRange(file, start, offset, length) }
            } else {
                checkApk(file.original <= budget, "Reached the 128 MiB native decompression budget.")
                budget -= file.original
                val data = contents(file)
                readElf(file.original, null) { offset, length ->
                    data.copyOfRange(offset.toInt(), offset.toInt() + length)
                }
            }
            lib.copy(elf = elf)
        } catch (error: InvalidApkException) {
            lib.copy(analysisError = error.message)
        }
    }
}

internal suspend fun readElf(size: Long, storedOffset: Long?, source: ApkSource): ElfInfo {
    fun valid(ok: Boolean) = checkApk(ok, "Invalid ELF header or segment table.")
    valid(size >= 52)
    val header = source.read(0, minOf(size, 64).toInt())
    valid(header.size >= 52 && header.u32(0) == 0x464c457fL && header[6].toInt() == 1)
    checkApk(header[5].toInt() == 1, "Expected a little-endian Android ELF.")
    val wide = header[4].toInt() == 2
    valid(if (wide) header.size >= 64 else header[4].toInt() == 1)
    val machine = when (val machineId = header.u16(18)) {
        3 -> "x86"
        40 -> "ARM"
        62 -> "x86-64"
        183 -> "AArch64"
        243 -> "RISC-V"
        else -> "Machine $machineId"
    }
    fun ByteArray.word(at: Int): Long {
        val value = if (wide) u32(at) or (u32(at + 4) shl 32) else u32(at)
        valid(value >= 0)
        return value
    }
    val offset = header.word(if (wide) 32 else 28)
    val stride = header.u16(if (wide) 54 else 42)
    val count = header.u16(if (wide) 56 else 44)
    valid(stride == (if (wide) 56 else 32) && count in 1..1024)
    valid(offset >= (if (wide) 64 else 52) && offset <= size - stride * count)
    val table = source.read(offset, stride * count)
    valid(table.size == stride * count)
    var segments = 0
    var minimum = Long.MAX_VALUE
    var aligned = true
    repeat(count) { i ->
        val base = i * stride
        if (table.u32(base) == 1L) {
            val fileOffset = table.word(base + if (wide) 8 else 4)
            val address = table.word(base + if (wide) 16 else 8)
            val length = table.word(base + if (wide) 32 else 16)
            val alignment = table.word(base + if (wide) 48 else 28)
            valid(fileOffset <= size - length && alignment and (alignment - 1) == 0L)
            minimum = minOf(minimum, alignment)
            if (alignment < 16384 || fileOffset % 16384 != address % 16384) aligned = false
            segments++
        }
    }
    valid(segments > 0)
    return ElfInfo(if (wide) 64 else 32, machine, segments, minimum, aligned, storedOffset)
}
