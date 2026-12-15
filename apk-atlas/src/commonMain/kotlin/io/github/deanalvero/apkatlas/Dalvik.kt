package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield
import kotlinx.serialization.Serializable

@Serializable
data class DexInstruction(
    val offset: Int,
    val width: Int,
    val mnemonic: String,
    val operands: String,
    val target: Int? = null,
)

internal fun Int.address() = "0x" + toString(16).padStart(4, '0')

private val mnemonics = arrayOfNulls<String>(256).apply {
    fun put(start: Int, names: String) = names.split(' ').forEachIndexed { i, name -> this[start + i] = name }
    put(0x00, "nop move move/from16 move/16 move-wide move-wide/from16 move-wide/16 move-object move-object/from16 move-object/16")
    put(0x0a, "move-result move-result-wide move-result-object move-exception return-void return return-wide return-object")
    put(0x12, "const/4 const/16 const const/high16 const-wide/16 const-wide/32 const-wide const-wide/high16")
    put(0x1a, "const-string const-string/jumbo const-class monitor-enter monitor-exit check-cast instance-of array-length")
    put(0x22, "new-instance new-array filled-new-array filled-new-array/range fill-array-data throw goto goto/16 goto/32")
    put(0x2b, "packed-switch sparse-switch cmpl-float cmpg-float cmpl-double cmpg-double cmp-long")
    put(0x32, "if-eq if-ne if-lt if-ge if-gt if-le if-eqz if-nez if-ltz if-gez if-gtz if-lez")
    listOf("aget", "aput", "iget", "iput", "sget", "sput").forEachIndexed { i, op ->
        put(0x44 + 7 * i, "$op $op-wide $op-object $op-boolean $op-byte $op-char $op-short")
    }
    val invokes = "invoke-virtual invoke-super invoke-direct invoke-static invoke-interface"
    put(0x6e, invokes)
    put(0x74, invokes.split(' ').joinToString(" ") { "$it/range" })
    put(0x7b, "neg-int not-int neg-long not-long neg-float neg-double int-to-long int-to-float int-to-double")
    put(0x84, "long-to-int long-to-float long-to-double float-to-int float-to-long float-to-double")
    put(0x8a, "double-to-int double-to-long double-to-float int-to-byte int-to-char int-to-short")
    val math = "add sub mul div rem"
    val integer = "$math and or xor shl shr ushr"
    var index = 0x90
    for (type in listOf("int", "long", "float", "double")) {
        for (op in (if (type == "int" || type == "long") integer else math).split(' ')) {
            this[index] = "$op-$type"
            this[index + 32] = "$op-$type/2addr"
            index++
        }
    }
    put(0xd0, "add-int/lit16 rsub-int mul-int/lit16 div-int/lit16 rem-int/lit16 and-int/lit16 or-int/lit16 xor-int/lit16")
    put(0xd8, integer.split(' ').joinToString(" ") { if (it == "sub") "rsub-int/lit8" else "$it-int/lit8" })
    put(0xfa, "invoke-polymorphic invoke-polymorphic/range invoke-custom invoke-custom/range const-method-handle const-method-type")
}

private val widths = IntArray(256) { op ->
    when (op) {
        0x18 -> 5
        0xfa, 0xfb -> 4
        3, 6, 9, 0x14, 0x17, 0x1b, in 0x24..0x26, in 0x2a..0x2c,
        in 0x6e..0x78, 0xfc, 0xfd -> 3
        2, 5, 8, 0x13, 0x15, 0x16, 0x19, 0x1a, 0x1c, 0x1f, 0x20, 0x22, 0x23, 0x29,
        in 0x2d..0x6d, in 0x90..0xaf, in 0xd0..0xe2, 0xfe, 0xff -> 2
        else -> 1
    }
}

internal enum class Pool { STRING, TYPE, FIELD, METHOD, PROTOTYPE }

internal class Dalvik(private val bytes: ByteArray, code: Int) {
    init {
        checkApk(code >= 0 && code <= bytes.size - 16 && code % 4 == 0, "Invalid DEX code item.")
    }
    val registers = bytes.u16(code)
    val inputs = bytes.u16(code + 2)
    val outputs = bytes.u16(code + 4)
    val size = bytes.u32(code + 12).toInt()
    private val start = code + 16

    init {
        checkApk(size in 1..(bytes.size - start) / 2 && registers >= inputs, "Invalid DEX instruction block.")
    }

    internal fun unit(pc: Int) = bytes.u16(start + pc * 2)
    internal fun int(pc: Int) = bytes.u32(start + pc * 2).toInt()
    private fun payloadWidth(pc: Int, tag: Int): Int {
        val left = size - pc
        checkApk(pc % 2 == 0 && left >= 2, "Truncated or misaligned DEX payload.")
        val count = unit(pc + 1)
        return when (tag) {
            0x100 -> 4 + count * 2
            0x200 -> 2 + count * 4
            0x300 -> {
                checkApk(left >= 4 && (count == 1 || count == 2 || count == 4 || count == 8), "Invalid DEX array payload.")
                val length = bytes.u32(start + (pc + 2) * 2) * count
                checkApk(length <= (left - 4) * 2L, "Truncated DEX array payload.")
                4 + ((length + 1) / 2).toInt()
            }
            else -> throw InvalidApkException("Unknown DEX payload.")
        }
    }

    suspend fun walk(visit: (pc: Int, op: Int, width: Int) -> Unit) {
        var pc = 0
        var nextYield = 8192
        while (pc < size) {
            if (pc >= nextYield) {
                yield()
                nextYield = pc + 8192
            }
            val first = unit(pc)
            val op = first and 255
            val width = if (op == 0 && first != 0) payloadWidth(pc, first) else widths[op]
            checkApk(mnemonics[op] != null && width <= size - pc, "Unknown or truncated DEX instruction.")
            visit(pc, op, width)
            pc += width
        }
    }

    fun matches(pc: Int, op: Int, method: Boolean, id: Int): Boolean {
        val relevant = if (method) op in 0x6e..0x72 || op in 0x74..0x78 || op == 0xfa || op == 0xfb
            else op in 0x52..0x6d
        return relevant && unit(pc + 1) == id
    }

    fun mnemonic(op: Int): String = checkNotNull(mnemonics[op])

    suspend fun decode(resolve: (Pool, Int) -> String): List<DexInstruction> {
        val rows = mutableListOf<DexInstruction>()
        var remaining = 2 * 1024 * 1024
        walk { pc, op, width ->
            val row = instruction(pc, op, width, resolve)
            remaining -= row.operands.length
            checkApk(rows.size < 65_536 && remaining >= 0, "Method exceeds the bytecode display limit.")
            rows += row
        }
        for (row in rows) {
            val target = row.target ?: continue
            val index = rows.binarySearchBy(target) { it.offset }
            checkApk(index >= 0, "Branch does not point to an instruction boundary.")
            val tag = when (row.mnemonic) {
                "packed-switch" -> 0x100
                "sparse-switch" -> 0x200
                "fill-array-data" -> 0x300
                else -> null
            }
            if (tag != null) checkApk(unit(target) == tag, "Wrong DEX payload type.")
        }
        return rows
    }

    private fun instruction(pc: Int, op: Int, width: Int, resolve: (Pool, Int) -> String): DexInstruction {
        val first = unit(pc)
        val aa = first ushr 8
        val a = aa and 15
        val b = aa ushr 4
        val second = if (width > 1) unit(pc + 1) else 0
        val low = second and 255
        val high = second ushr 8
        var target: Int? = null
        fun branch(delta: Int): String {
            val dest = pc + delta
            checkApk(dest in 0 until size, "Branch outside the method.")
            target = dest
            return dest.address()
        }
        fun ref(pool: Pool) = resolve(pool, second)
        fun arguments(): String {
            val regs = unit(pc + 2)
            if (op == 0x25 || op in 0x74..0x78 || op == 0xfb || op == 0xfd) {
                return if (aa == 0) "{}" else "{v$regs .. v${regs + aa - 1}}"
            }
            checkApk(b <= 5, "Invalid DEX argument count.")
            return (0 until b).joinToString(", ", "{", "}") { i ->
                "v" + if (i == 4) a else ((regs ushr (i * 4)) and 15)
            }
        }
        val name = when (first) {
            0x100 -> "packed-switch-payload"
            0x200 -> "sparse-switch-payload"
            0x300 -> "array-data-payload"
            else -> mnemonic(op)
        }
        val operands = when (op) {
            0 -> when (first) {
                0x100, 0x200 -> {
                    val cases = (0 until minOf(second, 64)).joinToString { i ->
                        val key = if (first == 0x100) int(pc + 2) + i else int(pc + 2 + i * 2)
                        val base = if (first == 0x100) 4 else 2 + second * 2
                        "$key: ${int(pc + base + i * 2)}"
                    }
                    "$second cases (relative to switch)  $cases" + if (second > 64) " …" else ""
                }
                0x300 -> "${int(pc + 2)} elements, $second bytes each"
                else -> ""
            }
            0x0e -> ""
            1, 4, 7, 0x21, in 0x7b..0x8f, in 0xb0..0xcf -> "v$a, v$b"
            2, 5, 8 -> "v$aa, v$second"
            3, 6, 9 -> "v$second, v${unit(pc + 2)}"
            0x12 -> "v$a, #${first.toShort().toInt() shr 12}"
            0x13, 0x16 -> "v$aa, #${second.toShort()}"
            0x14, 0x17 -> "v$aa, #${int(pc + 1)}"
            0x15 -> "v$aa, #${second shl 16}"
            0x18 -> "v$aa, #${(int(pc + 3).toLong() shl 32) or bytes.u32(start + 2 * (pc + 1))}"
            0x19 -> "v$aa, #${second.toLong() shl 48}"
            0x1a -> "v$aa, ${ref(Pool.STRING)}"
            0x1b -> "v$aa, ${resolve(Pool.STRING, int(pc + 1))}"
            0x1c, 0x1f, 0x22 -> "v$aa, ${ref(Pool.TYPE)}"
            0x20, 0x23 -> "v$a, v$b, ${ref(Pool.TYPE)}"
            0x24, 0x25 -> "${arguments()}, ${ref(Pool.TYPE)}"
            0x26, 0x2b, 0x2c -> "v$aa, ${branch(int(pc + 1))}"
            0x28 -> branch(aa.toByte().toInt())
            0x29 -> branch(second.toShort().toInt())
            0x2a -> branch(int(pc + 1))
            in 0x2d..0x31, in 0x44..0x51, in 0x90..0xaf -> "v$aa, v$low, v$high"
            in 0x32..0x37 -> "v$a, v$b, ${branch(second.toShort().toInt())}"
            in 0x38..0x3d -> "v$aa, ${branch(second.toShort().toInt())}"
            in 0x52..0x5f -> "v$a, v$b, ${ref(Pool.FIELD)}"
            in 0x60..0x6d -> "v$aa, ${ref(Pool.FIELD)}"
            in 0x6e..0x78 -> "${arguments()}, ${ref(Pool.METHOD)}"
            in 0xd0..0xd7 -> "v$a, v$b, #${second.toShort()}"
            in 0xd8..0xe2 -> "v$aa, v$low, #${high.toByte()}"
            0xfa, 0xfb -> "${arguments()}, ${ref(Pool.METHOD)}, ${resolve(Pool.PROTOTYPE, unit(pc + 3))}"
            0xfc, 0xfd -> "${arguments()}, call-site@$second"
            0xfe -> "v$aa, method-handle@$second"
            0xff -> "v$aa, ${ref(Pool.PROTOTYPE)}"
            else -> "v$aa"
        }
        return DexInstruction(pc, width, name, operands, target)
    }
}
