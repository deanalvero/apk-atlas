package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield
import kotlinx.serialization.Serializable

@Serializable
data class DexTarget(val dex: String, val owner: String, val signature: String, val method: Boolean = true)

@Serializable
data class DexBytecode(
    val target: DexTarget,
    val registers: Int,
    val inputWords: Int,
    val outputWords: Int,
    val instructions: List<DexInstruction>,
)

@Serializable
data class DexUsage(val caller: DexTarget, val offset: Int, val opcode: String)

@Serializable
data class DexUsages(
    val target: DexTarget,
    val sites: List<DexUsage>,
    val unindexedFiles: Int,
    val truncated: Boolean,
)

private fun List<DexClass>.member(target: DexTarget): DexMember? {
    val cls = firstOrNull { it.name == target.owner } ?: return null
    val members = if (target.method) cls.methods else cls.fields
    return members.singleOrNull { it.signature == target.signature }
}

private class DexInput(val zip: ZipDirectory, val files: Map<String, Payload>) {
    suspend fun read(name: String): ByteArray = zip.contents(files.getValue(name))
}

private suspend fun ApkReport.openDex(size: Long, source: ApkSource): DexInput {
    val changed = "The APK changed. Import it again before inspecting bytecode."
    checkApk(size == apkSizeBytes, changed)
    val zip = ZipDirectory(size, source)
    val payloads = zip.visit(false) { _, _, _, _, _ -> }.filter { it.path.matches(dexName) }
    val files = payloads.associateBy { it.path }
    val expected = entries.filter { !it.isDirectory && it.path.matches(dexName) }
    checkApk(files.size == payloads.size && files.size == expected.size, changed)
    for (entry in expected) {
        val file = files[entry.path]
        checkApk(file != null && file.crc == entry.crc32 && file.original == entry.uncompressedBytes, changed)
    }
    return DexInput(zip, files)
}

suspend fun ApkReport.disassemble(target: DexTarget, size: Long, source: ApkSource): DexBytecode {
    val member = dexClasses.filter { it.dex == target.dex }.member(target)
    checkApk(target.method && member != null && member.instructionBytes > 0, "Select a method with bytecode.")
    val bytes = openDex(size, source).read(target.dex)
    val reader = DexReader(bytes)
    val stats = reader.read(target.dex)
    val code = reader.body(checkNotNull(member).index)
    val symbols = DexSymbols(bytes, stats, SymbolBudget())
    return DexBytecode(target, code.registers, code.inputs, code.outputs, code.decode(symbols::resolve))
}

suspend fun ApkReport.findUsages(target: DexTarget, size: Long, source: ApkSource): DexUsages {
    val classes = dexClasses.groupBy { it.dex }
    checkApk(classes[target.dex]?.member(target) != null, "Select an indexed DEX member.")
    val archive = openDex(size, source)
    val missing = archive.files.keys.count { it !in classes }
    val sites = mutableListOf<DexUsage>()
    var textBudget = 2 * 1024 * 1024
    var remainingUnits = 256L * 1024 * 1024
    var methods = 0
    for ((dex, owners) in classes) {
        val index = owners.member(target)?.index ?: continue
        val reader = DexReader(archive.read(dex))
        reader.read(dex)
        for (owner in owners) {
            for (method in owner.methods) {
                if (method.instructionBytes == 0) continue
                if (methods++ % 128 == 0) yield()
                val body = reader.body(method.index)
                remainingUnits -= body.size
                checkApk(remainingUnits >= 0, "DEX instruction scan limit exceeded.")
                var truncated = false
                body.walk { pc, op, _ ->
                    if (!truncated && body.matches(pc, op, target.method, index)) {
                        textBudget -= owner.name.length + method.signature.length
                        if (sites.size >= 10_000 || textBudget < 0) {
                            truncated = true
                        } else {
                            val caller = DexTarget(dex, owner.name, method.signature)
                            sites += DexUsage(caller, pc, body.mnemonic(op))
                        }
                    }
                }
                if (truncated) return DexUsages(target, sites, missing, true)
            }
        }
    }
    return DexUsages(target, sites, missing, false)
}
