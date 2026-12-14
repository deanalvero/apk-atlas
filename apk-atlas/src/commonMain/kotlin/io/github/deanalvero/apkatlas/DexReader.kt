package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield

internal class DexReader(private val bytes: ByteArray) {
    private fun number(at: Int): Int {
        val value = bytes.u32(at)
        checkApk(value <= Int.MAX_VALUE, "DEX count or offset is too large.")
        return value.toInt()
    }

    private fun table(at: Int, stride: Int): Int {
        val count = number(at)
        val start = number(at + 4)
        checkApk(
            (count == 0 && start == 0) || (count > 0 && start >= 112 &&
                start % 4 == 0 && count.toLong() * stride <= bytes.size - start),
            "Invalid DEX table boundaries.",
        )
        return count
    }

    private val methods = mutableMapOf<Int, Declaration>()
    private val fields = mutableMapOf<Int, Declaration>()

    internal data class Declaration(val owner: Int, val flags: Int, val code: Int, val direct: Boolean)

    suspend fun symbols(summary: DexSummary, budget: SymbolBudget): List<DexClass> =
        DexSymbols(bytes, summary, budget).read(methods, fields)

    fun body(id: Int): Dalvik {
        val code = methods[id]?.code ?: 0
        checkApk(code >= maxOf(112, number(108)) && code % 4 == 0, "No valid method body in this DEX.")
        return Dalvik(bytes, code)
    }

    private var cursor = 0
    private fun uleb(): Int {
        var result = 0
        for (shift in 0..28 step 7) {
            checkApk(cursor < bytes.size, "Truncated DEX class data.")
            val part = bytes[cursor++].toInt() and 255
            checkApk(shift != 28 || part <= 15, "Invalid DEX ULEB128 value.")
            result = result or ((part and 127) shl shift)
            if (part < 128) return result
        }
        throw InvalidApkException("Invalid DEX ULEB128 value.")
    }

    private fun members(count: Int, total: Int, owner: Int, method: Boolean, direct: Boolean = false) {
        var id = 0L
        repeat(count) { index ->
            val delta = uleb()
            checkApk(delta >= 0 && (index == 0 || delta > 0), "Invalid DEX member index.")
            id += delta
            checkApk(id < total, "DEX member index exceeds the table size.")
            val flags = uleb()
            val code = if (method) uleb() else 0
            val declarations = if (method) methods else fields
            val previous = declarations.put(id.toInt(), Declaration(owner, flags, code, direct))
            checkApk(previous == null, "Duplicate DEX member definition.")
        }
    }

    suspend fun read(name: String): DexSummary {
        checkApk(bytes.size >= 112 && bytes.decodeToString(0, 4) == "dex\n" && bytes[7] == 0.toByte(),
            "Missing standard DEX header.")
        val version = bytes.decodeToString(4, 7)
        checkApk(version in setOf("035", "037", "038", "039", "040"), "Unsupported DEX version $version.")
        checkApk(number(32) == bytes.size && number(36) == 112 && bytes.u32(40) == 0x12345678L,
            "Invalid DEX size, header or byte order.")
        val strings = table(56, 4)
        val types = table(64, 4)
        val prototypes = table(72, 12)
        val fields = table(80, 8)
        val references = table(88, 8)
        val classes = table(96, 32)
        checkApk(maxOf(types, prototypes, fields, references, classes) <= 65_536, "DEX identifier limit exceeded.")
        val start = number(100)
        val dataStart = number(108)
        checkApk(number(104) == bytes.size - dataStart || (dataStart == 0 && number(104) == 0),
            "Invalid DEX data region.")
        var definitions = 0
        var fieldDefinitions = 0
        repeat(classes) { index ->
            if (index % 256 == 0) yield()
            val record = start + index * 32
            val owner = number(record)
            checkApk(owner < types, "Invalid DEX class type.")
            cursor = number(record + 24)
            if (cursor == 0) return@repeat
            checkApk(cursor in maxOf(dataStart, 112) until bytes.size, "Invalid DEX class data offset.")
            val static = uleb()
            val instance = uleb()
            val direct = uleb()
            val virtual = uleb()
            checkApk(static >= 0 && instance >= 0 && direct >= 0 && virtual >= 0 &&
                static.toLong() + instance <= fields - fieldDefinitions &&
                direct.toLong() + virtual <= references - definitions, "Inconsistent DEX member counts.")
            members(static, fields, owner, false)
            members(instance, fields, owner, false)
            members(direct, references, owner, true, direct = true)
            members(virtual, references, owner, true)
            definitions += direct + virtual
            fieldDefinitions += static + instance
        }
        return DexSummary(name, version, bytes.size.toLong(), strings, types, prototypes, fields,
            classes, definitions, references)
    }
}
