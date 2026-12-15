package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield
import kotlinx.serialization.Serializable

@Serializable
data class DexMember(
    val signature: String,
    val accessFlags: Int?,
    val instructionBytes: Int = 0,
    val dispatch: String? = null,
    val index: Int = -1,
    val originalSignature: String? = null,
)

@Serializable
data class DexClass(
    val dex: String,
    val name: String,
    val accessFlags: Int?,
    val superClass: String?,
    val interfaces: List<String>,
    val fields: List<DexMember>,
    val methods: List<DexMember>,
    val originalName: String? = null,
) {
    val displayName: String get() = originalName ?: name
    val packageName: String get() = displayName.substringBeforeLast('.', "")
    val definedMethods: Int get() = methods.count { it.accessFlags != null }
    val instructionBytes: Long get() = methods.sumOf { it.instructionBytes.toLong() }
}

@Serializable
data class DexPackage(
    val name: String,
    val classes: Int,
    val definedMethods: Int,
    val referencedMethods: Int,
    val fields: Int,
    val instructionBytes: Long,
)

fun List<DexClass>.packageStats(): List<DexPackage> = groupBy { it.packageName }.map { (name, classes) ->
    DexPackage(name, classes.count { it.accessFlags != null }, classes.sumOf { it.definedMethods },
        classes.sumOf { it.methods.size }, classes.sumOf { it.fields.size }, classes.sumOf { it.instructionBytes })
}.sortedByDescending { it.instructionBytes }

internal class SymbolBudget {
    private var remaining = 450_000
    private var text = 32 * 1024 * 1024
    fun spend(objects: Int = 0, chars: Int = 0) {
        remaining -= objects
        text -= chars
        checkApk(remaining >= 0 && text >= 0, "DEX symbol index limit reached. File totals are still available.")
    }
}

private fun validSymbol(ok: Boolean) = checkApk(ok, "Invalid DEX symbol or code offset.")

internal class DexSymbols(
    private val bytes: ByteArray,
    private val stats: DexSummary,
    private val budget: SymbolBudget,
) {
    private val data = offset(108)
    private val strings = mutableMapOf<Int, String>()
    private val types = mutableMapOf<Int, String>()
    private val classes = mutableMapOf<Int, Owner>()

    private class Owner(val name: String) {
        var flags: Int? = null
        var parent: String? = null
        var interfaces = emptyList<String>()
        val methods = mutableListOf<DexMember>()
        val fields = mutableListOf<DexMember>()
    }

    private fun offset(at: Int) = bytes.u32(at).toInt()

    private fun string(id: Int): String = strings.getOrPut(id) { readString(id, null) }

    internal fun literal(id: Int, limit: Int): String = readString(id, limit)

    private fun readString(id: Int, limit: Int?): String {
        validSymbol(id in 0 until stats.strings)
        var pos = offset(offset(60) + id * 4)
        validSymbol(pos in maxOf(112, data) until bytes.size)
        fun next(): Int {
            validSymbol(pos < bytes.size)
            return bytes[pos++].toInt() and 255
        }
        var count = 0
        var shift = 0
        while (true) {
            val b = next()
            validSymbol(shift < 28 || shift == 28 && b <= 7)
            count = count or ((b and 127) shl shift)
            if (b < 128) break
            shift += 7
        }
        validSymbol(count < bytes.size - pos && (limit != null || count in 1..16384))
        val length = minOf(count, limit ?: count)
        budget.spend(chars = length)
        fun tail(): Int {
            val b = next()
            validSymbol(b in 128..191)
            return b and 63
        }
        return CharArray(length) {
            val first = next()
            when (first) {
                in 1..127 -> first
                in 192..223 -> ((first and 31) shl 6) or tail()
                in 224..239 -> ((first and 15) shl 12) or (tail() shl 6) or tail()
                else -> throw InvalidApkException("Invalid DEX identifier encoding.")
            }.toChar()
        }.concatToString().also { if (length == count) validSymbol(next() == 0) }
    }

    private fun type(id: Int): String = types.getOrPut(id) {
        validSymbol(id in 0 until stats.types)
        val descriptor = string(offset(offset(68) + id * 4))
        val raw = descriptor.trimStart('[')
        val dimensions = descriptor.length - raw.length
        validSymbol(dimensions <= 255)
        val name = when (raw) {
            "V" -> "void"
            "B" -> "byte"
            "S" -> "short"
            "C" -> "char"
            "I" -> "int"
            "J" -> "long"
            "Z" -> "boolean"
            "F" -> "float"
            "D" -> "double"
            else -> {
                validSymbol(raw.length >= 3 && raw.startsWith('L') && raw.endsWith(';'))
                raw.substring(1, raw.lastIndex).replace('/', '.')
            }
        }
        name + "[]".repeat(dimensions)
    }

    private fun typeList(pos: Int): List<String> {
        if (pos == 0) return emptyList()
        validSymbol(pos >= data && pos <= bytes.size - 4 && pos % 4 == 0)
        val size = offset(pos)
        validSymbol(size in 0..4096 && size * 2 <= bytes.size - pos - 4)
        var length = 0
        return List(size) {
            val value = type(bytes.u16(pos + 4 + 2 * it))
            length += value.length + 2
            validSymbol(length <= 65536)
            budget.spend(chars = value.length + 2)
            value
        }
    }

    private fun owner(id: Int) = classes.getOrPut(id) {
        val name = type(id)
        budget.spend(1, name.length)
        Owner(name)
    }

    fun resolve(pool: Pool, id: Int): String = when (pool) {
        Pool.TYPE -> type(id)
        Pool.STRING -> {
            val value = literal(id, 513)
            val preview = value.take(512).replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
            "\"$preview\"" + if (value.length > 512) " …" else ""
        }
        Pool.PROTOTYPE -> prototype(id)
        Pool.FIELD, Pool.METHOD -> {
            val method = pool == Pool.METHOD
            validSymbol(id in 0 until (if (method) stats.referencedMethods else stats.fields))
            val at = offset(if (method) 92 else 84) + id * 8
            val owner = type(bytes.u16(at))
            val name = string(offset(at + 4))
            val descriptor = bytes.u16(at + 2)
            val suffix = if (method) prototype(descriptor) else ": ${type(descriptor)}"
            "$owner.$name$suffix"
        }
    }

    private fun prototype(id: Int): String {
        validSymbol(id in 0 until stats.prototypes)
        val start = offset(76) + id * 12
        val args = typeList(offset(start + 8)).joinToString()
        return "($args): ${type(offset(start + 4))}"
    }

    private fun codeBytes(code: Int): Int {
        if (code == 0) return 0
        validSymbol(code >= data && code % 4 == 0 && code <= bytes.size - 16)
        val units = offset(code + 12)
        validSymbol(units in 0..(bytes.size - code - 16) / 2)
        return units * 2
    }

    suspend fun read(
        methods: Map<Int, DexReader.Declaration>,
        fields: Map<Int, DexReader.Declaration>,
    ): List<DexClass> {
        budget.spend(stats.fields + stats.referencedMethods)
        repeat(stats.classes) { i ->
            if (i % 256 == 0) yield()
            val at = offset(100) + i * 32
            val cls = owner(offset(at))
            validSymbol(cls.flags == null)
            cls.flags = offset(at + 4)
            cls.parent = offset(at + 8).takeUnless { it == -1 }?.let(::type)
            budget.spend(chars = cls.parent?.length ?: 0)
            cls.interfaces = typeList(offset(at + 12))
        }
        repeat(stats.fields) { i ->
            if (i % 512 == 0) yield()
            val at = offset(84) + i * 8
            val id = bytes.u16(at)
            val field = fields[i]
            validSymbol(field == null || field.owner == id)
            val signature = "${string(offset(at + 4))}: ${type(bytes.u16(at + 2))}"
            budget.spend(chars = signature.length)
            owner(id).fields += DexMember(signature, field?.flags, index = i)
        }
        repeat(stats.referencedMethods) { i ->
            if (i % 256 == 0) yield()
            val at = offset(92) + i * 8
            val id = bytes.u16(at)
            val method = methods[i]
            val proto = bytes.u16(at + 2)
            validSymbol(proto < stats.prototypes && (method == null || method.owner == id))
            val signature = "${string(offset(at + 4))}${prototype(proto)}"
            budget.spend(chars = signature.length)
            owner(id).methods += DexMember(signature, method?.flags, codeBytes(method?.code ?: 0),
                method?.let { if (it.direct) "direct" else "virtual" }, index = i)
        }
        return classes.values.map {
            DexClass(stats.name, it.name, it.flags, it.parent, it.interfaces, it.fields, it.methods)
        }
    }
}
