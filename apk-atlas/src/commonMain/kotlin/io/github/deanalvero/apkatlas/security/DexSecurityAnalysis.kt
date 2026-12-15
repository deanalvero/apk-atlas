package io.github.deanalvero.apkatlas

import io.github.deanalvero.apkatlas.SecurityEvidence.*
import kotlinx.coroutines.yield

private data class WatchedMember(
    val target: DexTarget,
    val rule: SecurityRule?,
    val flags: List<SecurityRule>,
)

private fun ancestorsOf(cls: DexClass, hierarchy: Map<String, DexClass>): Set<String> {
    val seen = mutableSetOf<String>()
    val next = ArrayDeque<String>()
    fun enqueue(name: String) {
        if (seen.add(name)) next.addLast(name)
        checkApk(seen.size <= 512, "Class hierarchy exceeds the review limit.")
    }
    cls.superClass?.let(::enqueue)
    cls.interfaces.forEach(::enqueue)
    while (next.isNotEmpty()) {
        val name = next.removeFirst()
        val parent = hierarchy[name]
        parent?.superClass?.let(::enqueue)
        parent?.interfaces?.forEach(::enqueue)
        when (name) {
            "javax.net.ssl.X509ExtendedTrustManager" -> enqueue("javax.net.ssl.X509TrustManager")
            "android.app.Activity", "android.app.Application", "android.app.Service", "android.content.ContextWrapper" ->
                enqueue("android.content.Context")
        }
    }
    return seen
}

internal suspend fun SecurityCollector.inspectDex(
    path: String, bytes: ByteArray, owners: List<DexClass>, hierarchy: Map<String, DexClass>,
) {
    val reader = DexReader(bytes)
    val summary = reader.read(path)
    val symbols = DexSymbols(bytes, summary, SymbolBudget())
    val calls = arrayOfNulls<WatchedMember>(summary.referencedMethods)
    val fields = arrayOfNulls<WatchedMember>(summary.fields)
    val definitions = arrayOfNulls<DexTarget>(summary.referencedMethods)
    val native = index.code(NATIVE_DECLARATION, "*")
    var work = 0
    for (cls in owners) {
        if (work++ % 256 == 0) yield()
        val owner = cls.name
        val bases = ancestorsOf(hierarchy[owner] ?: cls, hierarchy)
        val context = owner == "android.app.Activity" || owner == "android.content.ContextWrapper" ||
            owner == "android.app.Service" || "android.content.Context" in bases
        if (cls.accessFlags != null) {
            cls.superClass?.let { parent ->
                index.code(CLASS_INHERITANCE, parent)?.let { add(it, CLASS_INHERITANCE, parent, path, owner) }
            }
            for (parent in cls.interfaces) {
                index.code(INTERFACE_IMPLEMENTATION, parent)?.let { add(it, INTERFACE_IMPLEMENTATION, parent, path, owner) }
            }
        }
        for (field in cls.fields) {
            val rule = index.code(FIELD_REFERENCE, owner, field.signature) ?: continue
            fields[field.index] = WatchedMember(DexTarget(path, owner, field.signature, false), rule, emptyList())
        }
        val callbacks = bases.filter { index.hasOwner(METHOD_OVERRIDE, it) }
        for (method in cls.methods) {
            if (work++ % 512 == 0) yield()
            val signature = method.signature
            val target = DexTarget(path, owner, signature)
            val name = signature.substringBefore('(')
            val kind = if (name == "<init>") CONSTRUCTOR else METHOD_INVOCATION
            val rule = index.code(kind, owner, signature)
                ?: if (context) index.code(kind, "android.content.Context", signature) else null
            val flags = index.flags[owner].orEmpty().filter { name in (it.selector as Selector.Flag).members }
            if (rule != null || flags.isNotEmpty()) calls[method.index] = WatchedMember(target, rule, flags)
            val access = method.accessFlags ?: continue
            definitions[method.index] = target
            if (native != null && access and 0x100 != 0) {
                add(native, NATIVE_DECLARATION, "native $name", path, owner, target)
            }
            if (access and 0x40a == 0) {
                for (base in callbacks) {
                    val callback = index.code(METHOD_OVERRIDE, base, signature) ?: continue
                    add(callback, METHOD_OVERRIDE, "$base.$name", path, owner, target)
                }
            }
        }
    }
    bytes.methodAnnotations(summary, symbols, definitions) { type, target ->
        index.code(ANNOTATION, type)?.let { add(it, ANNOTATION, "@$type", path, target.owner, target) }
    }
    val literals = mutableMapOf<Int, Pair<SecurityRule, String>?>()
    for (cls in owners) {
        for (method in cls.methods) {
            if (method.instructionBytes == 0) continue
            if (methods % 128 == 0) yield()
            val caller = checkNotNull(definitions[method.index])
            val body = reader.body(method.index)
            reserveCode(body.size)
            val constants = LocalConstants()
            body.walk { pc, op, _ ->
                when (op) {
                    in 0x6e..0x72, in 0x74..0x78, 0xfa, 0xfb, in 0x52..0x6d -> {
                        val id = body.unit(pc + 1)
                        val pool = if (op in 0x52..0x6d) fields else calls
                        checkApk(id in pool.indices, "Invalid DEX member reference.")
                        val hit = pool[id]
                        if (hit != null) {
                            val target = hit.target
                            val api = "${target.owner}.${target.signature.substringBefore('(').substringBefore(':')}"
                            hit.rule?.let { rule ->
                                val evidence = (rule.selector as Selector.Code).kind
                                add(rule, evidence, api, path, cls.name, caller, pc, target, body.mnemonic(op))
                            }
                            for (flag in hit.flags) {
                                val spec = flag.selector as Selector.Flag
                                val value = constants.argument(body, pc, op, spec.argument) ?: continue
                                if (value and spec.mask == spec.mask) {
                                    add(flag, CONSTANT, spec.name, path, cls.name, caller, pc, target,
                                        "Adjacent literal argument · $api")
                                }
                            }
                        }
                    }
                    0x1a, 0x1b -> {
                        val id = if (op == 0x1a) body.unit(pc + 1) else body.int(pc + 1)
                        if (id !in literals) {
                            checkApk(literals.size < 150_000, "DEX literal review limit reached.")
                            literals[id] = index.literal(symbols.literal(id, MAX_REVIEW_LITERAL + 1))
                        }
                        literals[id]?.let { (rule, label) ->
                            add(rule, STRING_LITERAL, label, path, cls.name, caller, pc, detail = body.mnemonic(op))
                        }
                    }
                    0x1c, 0x1f, 0x20, 0x22, 0x23, 0x24, 0x25 -> {
                        val name = symbols.resolve(Pool.TYPE, body.unit(pc + 1)).substringBefore('[')
                        index.code(CLASS_REFERENCE, name)?.let {
                            add(it, CLASS_REFERENCE, name, path, cls.name, caller, pc, detail = body.mnemonic(op))
                        }
                    }
                }
                constants.observe(body, pc, op)
            }
            methods++
        }
    }
}

private class LocalConstants {
    private val registers = IntArray(5)
    private val values = IntArray(5)
    private var count = 0

    fun observe(body: Dalvik, pc: Int, op: Int) {
        if (op !in 0x12..0x15) {
            count = 0
            return
        }
        if (count == registers.size) count = 0
        val high = body.unit(pc) ushr 8
        registers[count] = if (op == 0x12) high and 15 else high
        values[count++] = when (op) {
            0x12 -> high.toByte().toInt() shr 4
            0x13 -> body.unit(pc + 1).toShort().toInt()
            0x14 -> body.int(pc + 1)
            else -> body.unit(pc + 1) shl 16
        }
    }

    fun argument(body: Dalvik, pc: Int, op: Int, position: Int): Int? {
        val word = if (op == 0x71 || op == 0x77) position else position + 1
        val high = body.unit(pc) ushr 8
        val range = op in 0x74..0x78
        if (word >= (if (range) high else high ushr 4)) return null
        val packed = body.unit(pc + 2)
        val register = when {
            range -> packed + word
            word == 4 -> high and 15
            else -> packed ushr (word * 4) and 15
        }
        for (i in count - 1 downTo 0) if (registers[i] == register) return values[i]
        return null
    }
}

private suspend fun ByteArray.methodAnnotations(
    summary: DexSummary, symbols: DexSymbols, definitions: Array<DexTarget?>, visit: (String, DexTarget) -> Unit,
) {
    fun valid(value: Boolean) = checkApk(value, "Invalid DEX method annotation directory.")
    fun word(offset: Int): Int {
        valid(offset in 0..size - 4)
        val result = u32(offset).toInt()
        valid(result >= 0)
        return result
    }
    fun typeAt(at: Int): String {
        valid(at in 1 until size && this[at].toInt() in 0..2)
        var type = 0
        for (part in 0..2) {
            val pos = at + 1 + part
            valid(pos < size)
            val b = this[pos].toInt() and 255
            type = type or ((b and 127) shl (part * 7))
            if (b < 128) return symbols.resolve(Pool.TYPE, type)
        }
        throw InvalidApkException("Invalid DEX annotation type.")
    }
    val start = word(100)
    var remaining = 250_000
    repeat(summary.classes) { i ->
        if (i % 256 == 0) yield()
        val record = start + i * 32
        val directory = word(record + 20)
        if (directory == 0) return@repeat
        valid(directory <= size - 16)
        val fields = word(directory + 4)
        val methods = word(directory + 8)
        valid(fields + methods.toLong() <= (size - directory - 16) / 8 && methods <= remaining)
        remaining -= methods
        val owner = symbols.resolve(Pool.TYPE, word(record))
        for (m in 0 until methods) {
            val entry = directory + 16 + (fields + m) * 8
            val target = definitions.getOrNull(word(entry))
            valid(target != null && target.owner == owner)
            val set = word(entry + 4)
            val amount = word(set)
            valid(amount <= (size - set - 4) / 4 && amount <= remaining)
            remaining -= amount
            for (j in 0 until amount) visit(typeAt(word(set + 4 + j * 4)), checkNotNull(target))
        }
    }
}
