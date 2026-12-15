package io.github.deanalvero.apkatlas

import io.github.deanalvero.apkatlas.SecurityEvidence.*
import kotlinx.coroutines.yield

internal class SecurityIndex(registry: SecurityRegistry, broad: Boolean) {
    val rules = registry.rules.filter { it.enabled && (broad || !it.broad) && it.selector !is Selector.Native }
    private val code = mutableMapOf<SecurityEvidence, MutableMap<String, SecurityRule>>()
    val flags = mutableMapOf<String, MutableList<SecurityRule>>()
    val xml = mutableMapOf<String, MutableList<SecurityRule>>()
    private val literals = mutableMapOf<String, SecurityRule>()
    private val prefixes = mutableMapOf<String, SecurityRule>()

    init {
        for (rule in rules) {
            when (val spec = rule.selector) {
                is Selector.Code -> require(code.getOrPut(spec.kind) { mutableMapOf() }.put(spec.owner, rule) == null)
                is Selector.Flag -> flags.getOrPut(spec.owner) { mutableListOf() }.add(rule)
                is Selector.Xml -> for (name in spec.names) xml.getOrPut(name) { mutableListOf() }.add(rule)
                is Selector.Literal -> for (value in spec.values) {
                    val map = if (spec.prefix) prefixes else literals
                    require(map.put(value, rule) == null)
                }
                is Selector.Native -> error("Native inspection is unavailable.")
            }
        }
    }

    fun hasOwner(kind: SecurityEvidence, name: String): Boolean = code[kind]?.containsKey(name) == true

    fun code(kind: SecurityEvidence, owner: String, signature: String? = null): SecurityRule? {
        val rule = code[kind]?.get(owner) ?: return null
        val spec = rule.selector as Selector.Code
        if (spec.signatures.isNotEmpty() && signature !in spec.signatures) return null
        if (spec.members.isEmpty()) return rule
        val name = signature?.substringBefore('(')?.substringBefore(':') ?: return null
        return rule.takeIf { (if (spec.mangled) name.substringBefore('-') else name) in spec.members }
    }

    fun literal(text: String): Pair<SecurityRule, String>? {
        if (text.length <= MAX_REVIEW_LITERAL) literals[text]?.let { return it to text }
        for ((prefix, rule) in prefixes) if (text.startsWith(prefix)) return rule to "$prefix…"
        return null
    }
}

internal class ReviewLimit : Exception()

internal class SecurityCollector(val index: SecurityIndex, private val limit: Int) {
    private class Group {
        val offsets = mutableListOf<Int>()
        var count = 0
    }

    private val groups = linkedMapOf<SecurityFinding, Group>()
    private var count = 0
    private var chars = 4 * 1024 * 1024
    private var units = 256L * 1024 * 1024
    var methods = 0
    var resourceCount = 0

    fun reserveCode(size: Int) {
        units -= size
        if (units < 0) throw ReviewLimit()
    }

    fun add(
        rule: SecurityRule, evidence: SecurityEvidence, api: String, path: String,
        owner: String? = null, caller: DexTarget? = null, offset: Int? = null,
        target: DexTarget? = null, detail: String? = null,
    ) {
        if (++count > limit) throw ReviewLimit()
        val row = SecurityFinding(rule.id, evidence, api, path, rule.description, rule.references,
            owner, caller, target, detail)
        val group = groups.getOrPut(row) {
            chars -= path.length + api.length + owner.orEmpty().length + caller?.signature.orEmpty().length +
                detail.orEmpty().length + target?.signature.orEmpty().length + target?.owner.orEmpty().length
            if (chars < 0) throw ReviewLimit()
            Group()
        }
        group.count++
        if (offset != null) group.offsets += offset
    }

    fun findings() = groups.map { (row, group) -> row.copy(offsets = group.offsets, occurrences = group.count) }
}

suspend fun ApkReport.analyzeSecurity(bytes: ByteArray, options: SecurityOptions = SecurityOptions()): SecurityReport =
    analyzeSecurity(bytes.size.toLong(), options) { offset, length ->
        bytes.copyOfRange(offset.toInt(), offset.toInt() + length)
    }

suspend fun ApkReport.analyzeSecurity(
    size: Long,
    options: SecurityOptions = SecurityOptions(),
    source: ApkSource,
): SecurityReport {
    val changed = "The APK has changed. Import it again before reviewing references."
    checkApk(size == apkSizeBytes && schemaVersion >= 5, changed)
    val zip = ZipDirectory(size, source)
    val files = zip.visit(true) { _, _, _, _, _ -> }
    val expected = entries.filterNot { it.isDirectory }.associateBy { it.path }
    val seen = mutableSetOf<String>()
    checkApk(files.size == expected.size, changed)
    for (file in files) {
        val entry = expected[file.path]
        checkApk(seen.add(file.path) && entry != null && file.original == entry.uncompressedBytes &&
            file.crc == entry.crc32 && file.method == entry.compressionMethod, changed)
    }
    val registry = SecurityRegistry.bundled
    val review = SecurityCollector(SecurityIndex(registry, options.includeBroadReferences), options.maxOccurrences)
    val classes = dexClasses.groupBy { it.dex }
    val hierarchy = dexClasses.filter { it.accessFlags != null }.associateBy { it.name }
    val dex = files.filter { it.path.matches(dexName) }
    val xmlPaths = resources.asSequence().filter { it.type == "xml" || it.type == "layout" }.map { it.value }.toSet()
    val xml = files.filter { file ->
        val path = file.path
        path == MANIFEST || path in xmlPaths || path.endsWith(".xml") &&
            (path.startsWith("res/xml") || path.startsWith("res/layout"))
    }
    val resourcesById = resources.associateBy { it.id }
    val table = files.firstOrNull { it.path == RESOURCE_TABLE }
    val tableCount = if (table == null) 0 else 1
    val queue = xml.sortedBy { if (it.path == MANIFEST) 0 else 1 } + dex
    val total = queue.size + tableCount
    var xmlRemaining = 32L * 1024 * 1024
    var dexRemaining = 512L * 1024 * 1024
    var dexCount = 0
    var xmlCount = 0
    var truncated = false
    val notes = mutableListOf<AnalysisWarning>()
    fun warn(path: String, text: String) {
        if (notes.size < 100) notes += AnalysisWarning(path, text)
    }
    try {
        if (table != null) {
            options.onProgress(SecurityProgress(table.path, 0, total))
            if (resources.isEmpty()) warn(table.path, "Resource table unavailable or empty.")
            for ((i, value) in resources.withIndex()) {
                if (i % 256 == 0) yield()
                review.resourceCount++
                if (value.type == "string") review.index.literal(value.value)?.let { (rule, label) ->
                    review.add(rule, STRING_LITERAL, label, table.path, detail = "${value.id} · ${value.name} · ${value.configuration}")
                }
            }
        }
        for ((i, file) in queue.withIndex()) {
            yield()
            val path = file.path
            options.onProgress(SecurityProgress(path, i + tableCount, total))
            try {
                if (i < xml.size) {
                    checkApk(i < 4096 && file.original <= minOf(xmlRemaining, 4L * 1024 * 1024), "XML review limit reached.")
                    xmlRemaining -= file.original
                    review.inspectXml(path, zip.contents(file), resourcesById)
                    xmlCount++
                } else {
                    checkApk(i - xml.size < 256 && file.original <= dexRemaining, "DEX review limit reached.")
                    dexRemaining -= file.original
                    val owners = classes[path]
                    checkApk(owners != null || dexFiles.any { it.name == path && it.classes == 0 },
                        "DEX symbols unavailable. Enable symbol indexing or review the import warnings.")
                    review.inspectDex(path, zip.contents(file), owners.orEmpty(), hierarchy)
                    dexCount++
                }
            } catch (error: InvalidApkException) {
                warn(path, error.message ?: "Incomplete review.")
            }
        }
    } catch (_: ReviewLimit) {
        truncated = true
        warn("Security", "The review reached its result, text or instruction limit. Results are partial.")
    }
    val missed = queue.size - dexCount - xmlCount
    val coverage = SecurityCoverage(dex.size, dexCount, review.methods, xml.size, xmlCount,
        review.resourceCount, nativeLibraries.size, missed, !truncated && notes.isEmpty() && missed == 0, pendingEvidence)
    val report = SecurityReport(registry.header.contentVersion, registry.header.schemaVersion, review.index.rules.size,
        review.findings(), coverage, notes, truncated)
    return if (mapping == null) report else report.withNames(dexClasses)
}
