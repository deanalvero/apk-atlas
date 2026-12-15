package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield
import kotlinx.serialization.Serializable

@Serializable
data class MappingSummary(
    val fileName: String,
    val matchedClasses: Int,
    val matchedMembers: Int,
    val skippedLines: Int,
)

private class ClassMapping(val original: String) {
    val members = mutableMapOf<String, String?>()

    fun record(declaration: String, alias: String): Boolean {
        val returnType = declaration.substringBefore(' ').substringAfterLast(':')
        val member = declaration.substringAfter(' ', "").trim()
        if (returnType.isEmpty() || member.isEmpty()) return false
        val name = member.substringBefore('(')
        if ('.' in name) return false
        val args = if ('(' in member) {
            if (')' !in member) return false
            val values = member.substringAfter('(').substringBefore(')').split(',').joinToString { it.trim() }
            "($values)"
        } else ""
        val signature = "$alias$args: $returnType"
        members[signature] = if (signature in members && members[signature] != name) null else name
        return true
    }
}

suspend fun ApkReport.withMapping(fileName: String, bytes: ByteArray): ApkReport {
    checkApk(bytes.size in 1..MAX_MAPPING_BYTES, "Choose a mapping file of up to 32 MiB.")
    val text = bytes.decodeToString().removePrefix("\uFEFF")
    checkApk('\u0000' !in text && '\uFFFD' !in text, "Choose a UTF-8 R8 or ProGuard mapping file.")
    val classes = dexClasses.mapTo(mutableSetOf()) { it.name }
    val mappings = mutableMapOf<String, ClassMapping>()
    val types = mutableMapOf<String, String>()
    var current: ClassMapping? = null
    var skipped = 0
    text.lineSequence().forEachIndexed { index, raw ->
        if (index % 512 == 0) yield()
        checkApk(index < 1_000_000 && raw.length <= 65_536, "Mapping file exceeds the line limit.")
        val line = raw.trim()
        if (line.isEmpty() || line.startsWith('#')) return@forEachIndexed
        val member = raw.first().isWhitespace()
        if (!member) current = null
        val separator = line.lastIndexOf(" -> ")
        if (separator <= 0 || separator + 4 >= line.length) {
            skipped++
            return@forEachIndexed
        }
        val original = line.substring(0, separator).trim()
        val alias = line.substring(separator + 4).trim()
        if (member) {
            if (current?.record(original, alias) == false) skipped++
        } else if (!alias.endsWith(':') || original.length > 4096 || original.any { it.isWhitespace() }) {
            skipped++
        } else {
            val name = alias.dropLast(1)
            checkApk(types.size < 200_000, "Mapping file exceeds 200,000 class names.")
            checkApk(types.put(name, original) == null, "Duplicate class alias in mapping file.")
            if (name in classes) {
                current = ClassMapping(original).also { mappings[name] = it }
            }
        }
    }
    checkApk(mappings.isNotEmpty(), "No classes match this APK. Choose the mapping from the same build.")
    var budget = 32 * 1024 * 1024
    var matched = 0
    fun restoreType(type: String): String {
        val name = type.substringBefore('[')
        val original = types[name] ?: return type
        budget -= original.length
        checkApk(budget >= 0, "Restored names exceed the mapping limit.")
        return original + type.drop(name.length)
    }
    var count = 0
    suspend fun restore(members: List<DexMember>, owner: ClassMapping?): List<DexMember> = members.map { member ->
        if (count++ % 512 == 0) yield()
        val label = member.signature.substringBefore(": ")
        val returnType = restoreType(member.signature.substringAfter(": "))
        val name = label.substringBefore('(')
        val args = if ('(' in label) {
            val types = label.substringAfter('(').removeSuffix(")").split(", ").joinToString { restoreType(it) }
            "($types)"
        } else ""
        val originalName = owner?.members?.get("$name$args: $returnType")
        if (originalName != null) matched++
        val restored = "${originalName ?: name}$args: $returnType"
        if (member.signature == restored && member.originalSignature == null) member else {
            budget -= restored.length
            checkApk(budget >= 0, "Restored names exceed the mapping limit.")
            member.copy(originalSignature = restored.takeUnless { it == member.signature })
        }
    }
    val restored = dexClasses.mapIndexed { i, cls ->
        if (i % 256 == 0) yield()
        val owner = mappings[cls.name]
        cls.copy(
            originalName = owner?.original,
            methods = restore(cls.methods, owner),
            fields = restore(cls.fields, owner),
        )
    }
    return copy(
        dexClasses = restored,
        security = security?.withNames(restored),
        dexPackages = restored.packageStats(),
        mapping = MappingSummary(fileName, mappings.size, matched, skipped),
    )
}

const val MAX_MAPPING_BYTES = 32 * 1024 * 1024

private fun String.safeIdentifier() = isNotEmpty() && all { it.isLetterOrDigit() || it in "_$" }

private fun String.safeType(): Boolean {
    val base = substringBefore('[')
    val suffix = drop(base.length)
    return base.split('.').all { it.safeIdentifier() } && suffix == "[]".repeat(suffix.length / 2)
}

fun DexClass.keepRule(member: DexMember? = null): String? {
    if (accessFlags == null || !displayName.safeType() || '[' in displayName) return null
    val prefix = "-keep class $displayName"
    if (member == null) return "$prefix { *; }"
    if (member.accessFlags == null || member !in methods && member !in fields) return null
    val signature = member.originalSignature ?: member.signature
    val name = signature.substringBefore(": ")
    val type = signature.substringAfter(": ")
    val id = name.substringBefore('(')
    if (!type.safeType() || !id.safeIdentifier() && id != "<init>") return null
    if ('(' in name) {
        if (!name.endsWith(')')) return null
        val arguments = name.substringAfter('(').dropLast(1)
        if (arguments.isNotEmpty() && !arguments.split(", ").all { it.safeType() }) return null
    }
    val declaration = if (id == "<init>") name else "$type $name"
    return "$prefix {\n    $declaration;\n}"
}
