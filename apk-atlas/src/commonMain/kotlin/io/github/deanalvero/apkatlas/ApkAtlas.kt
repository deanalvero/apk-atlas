package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

private val reportJson = Json { encodeDefaults = true }

fun interface ApkSource {
    suspend fun read(offset: Long, length: Int): ByteArray
}

class InvalidApkException(message: String) : IllegalArgumentException(message)

@Serializable
data class ArchiveEntry(
    val path: String,
    val isDirectory: Boolean,
    val compressedBytes: Long,
    val uncompressedBytes: Long,
    val fileCount: Int,
    val compressionMethod: Int?,
    val downloadSizeEstimateBytes: Long? = null,
    val crc32: Long? = null,
) {
    val name: String get() = path.substringAfterLast('/')
    val parent: String get() = path.substringBeforeLast('/', "")
}

@Serializable
data class ApkReport(
    val schemaVersion: Int,
    val fileName: String,
    val apkSizeBytes: Long,
    val compressedBytes: Long,
    val uncompressedBytes: Long,
    val fileCount: Int,
    val entries: List<ArchiveEntry>,
    val manifest: ManifestInfo? = null,
    val dexFiles: List<DexSummary> = emptyList(),
    val dexTotals: DexTotals = DexTotals(0, 0, 0, 0, 0),
    val nativeLibraries: List<NativeLibrary> = emptyList(),
    val sizeBreakdown: List<SizeGroup> = emptyList(),
    val downloadSizeEstimateBytes: Long? = null,
    val warnings: List<AnalysisWarning> = emptyList(),
    val resources: List<ResourceValue> = emptyList(),
    val comparison: ApkComparison? = null,
    val dexClasses: List<DexClass> = emptyList(),
    val dexPackages: List<DexPackage> = emptyList(),
    val bytecode: DexBytecode? = null,
    val usages: DexUsages? = null,
    val signing: SigningInfo? = null,
    val mapping: MappingSummary? = null,
    val security: SecurityReport? = null,
) {
    fun toJson(): String = if (schemaVersion == 1) Json.encodeToString(this) else reportJson.encodeToString(this)
}

object ApkAtlas {
    suspend fun inspectArchive(fileName: String, bytes: ByteArray): ApkReport =
        inspectArchive(fileName, bytes.size.toLong()) { offset, length ->
            bytes.copyOfRange(offset.toInt(), offset.toInt() + length)
        }

    suspend fun inspectArchive(fileName: String, size: Long, source: ApkSource): ApkReport {
        val tree = ArchiveTree()
        ZipDirectory(size, source).visit(includeFiles = false, accept = tree::add)
        return tree.report(fileName, size, schemaVersion = 1)
    }

    suspend fun analyze(fileName: String, size: Long, source: ApkSource): ApkReport =
        analyze(fileName, size, AnalysisOptions(), source)

    suspend fun analyze(fileName: String, bytes: ByteArray): ApkReport =
        analyze(fileName, bytes, AnalysisOptions())

    suspend fun analyze(fileName: String, bytes: ByteArray, options: AnalysisOptions): ApkReport =
        analyze(fileName, bytes.size.toLong(), options) { offset, length ->
            bytes.copyOfRange(offset.toInt(), offset.toInt() + length)
        }

    suspend fun analyze(fileName: String, size: Long, options: AnalysisOptions, source: ApkSource): ApkReport {
        val notify = options.onProgress
        notify(AnalysisProgress(AnalysisStage.DIRECTORY))
        val tree = ArchiveTree()
        val zip = ZipDirectory(size, source)
        val payloads = zip.visit(options.estimateEntryDownloadSizes, tree::add)
        val warnings = mutableListOf<AnalysisWarning>()

        suspend fun <T> section(path: String, parse: suspend () -> T): T? = try {
            parse()
        } catch (error: InvalidApkException) {
            warnings += AnalysisWarning(path, error.message ?: "Invalid data.")
            null
        }

        notify(AnalysisProgress(AnalysisStage.MANIFEST))
        val manifest = section(MANIFEST) {
            BinaryManifest(zip.contents(payloads.first { it.path == MANIFEST })).read()
        }
        val resourceFile = payloads.firstOrNull { it.path == RESOURCE_TABLE }
        val resources = if (options.decodeResources && resourceFile != null) {
            notify(AnalysisProgress(AnalysisStage.RESOURCES))
            section(RESOURCE_TABLE) { ResourceTable(zip.contents(resourceFile)).read() }.orEmpty()
        } else emptyList()
        val dex = payloads.filter { it.path.matches(dexName) }
            .sortedWith(compareBy<Payload> { it.path.length }.thenBy { it.path })
        val summaries = mutableListOf<DexSummary>()
        val classes = mutableListOf<DexClass>()
        val symbolBudget = SymbolBudget()
        var budget = 512L * 1024 * 1024
        for ((index, file) in dex.withIndex()) {
            if (index >= 256 || file.original > budget) {
                warnings += AnalysisWarning("DEX", "Stopped at the limit of 256 files or 512 MiB of DEX data.")
                break
            }
            notify(AnalysisProgress(AnalysisStage.DEX, index.toLong(), dex.size.toLong()))
            budget -= file.original
            section(file.path) {
                val reader = DexReader(zip.contents(file))
                val summary = reader.read(file.path)
                summaries += summary
                if (options.indexDexSymbols) {
                    section("${file.path} symbols") { reader.symbols(summary, symbolBudget) }?.let(classes::addAll)
                }
            }
        }
        val totals = DexTotals(
            dex.size, summaries.size,
            summaries.sumOf { it.classes.toLong() },
            summaries.sumOf { it.definedMethods.toLong() },
            summaries.sumOf { it.referencedMethods.toLong() },
        )
        val estimate = if (options.estimateDownloadSize) section("Download") {
            zip.downloadSize(notify)
        } else null
        if (options.estimateEntryDownloadSizes) {
            val estimates = EntryEstimates(zip, notify)
            estimates.calculate(payloads, tree::recordEstimate)?.let(warnings::add)
        }
        val archive = tree.report(fileName, size, schemaVersion = 6)
        val signing = section("APK Signing Block") {
            inspectSigning(archive.entries, payloads.first().limit, source)
        }
        return archive.copy(
            resources = resources,
            manifest = manifest?.copy(
                label = resources.resolveDefault(manifest.label),
                versionName = resources.resolveDefault(manifest.versionName),
            ),
            dexFiles = summaries,
            dexTotals = totals,
            dexClasses = classes,
            dexPackages = classes.packageStats(),
            signing = signing,
            nativeLibraries = zip.inspectLibraries(archive.entries.libraries(), payloads),
            sizeBreakdown = archive.entries.breakdown(),
            downloadSizeEstimateBytes = estimate,
            warnings = warnings,
        )
    }
}

internal fun checkApk(condition: Boolean, message: String = "The APK directory is damaged or incomplete.") {
    if (!condition) throw InvalidApkException(message)
}

private class ArchiveTree {
    private class Node(val path: String, val method: Int?) {
        var compressed = 0L
        var original = 0L
        var files = 0
        var crc32: Long? = null
        var explicit = false
        var estimatedFiles = 0
        var estimatedBytes = 0L

        fun include(packed: Long, unpacked: Long) {
            checkApk(packed <= Long.MAX_VALUE - compressed && unpacked <= Long.MAX_VALUE - original)
            compressed += packed
            original += unpacked
            files++
        }
    }

    private val root = Node("", null)
    private val nodes = linkedMapOf<String, Node>()
    private var pathBudget = 8 * 1024 * 1024

    private fun node(path: String, method: Int?): Node = nodes.getOrPut(path) {
        pathBudget -= path.length
        checkApk(nodes.size < 120_000 && pathBudget >= 0, "This APK has too many folders or long paths.")
        Node(path, method)
    }

    fun add(path: String, packed: Long, unpacked: Long, method: Int, crc: Long) {
        val directory = path.endsWith('/')
        val key = path.removeSuffix("/")
        checkApk(key.isNotEmpty() && '\u0000' !in key && '\\' !in key &&
            key.count { it == '/' } < 64 && key.split('/').none { it.isEmpty() || it == ".." || it == "." },
            "The APK contains an invalid entry path.")
        val entry = node(key, if (directory) null else method)
        checkApk(!entry.explicit && (entry.method == null) == directory, "The APK has conflicting paths.")
        entry.explicit = true
        if (!directory) {
            entry.crc32 = crc
            entry.include(packed, unpacked)
            root.include(packed, unpacked)
        }
        var slash = key.indexOf('/')
        while (slash >= 0) {
            val folder = node(key.substring(0, slash), null)
            checkApk(folder.method == null, "A file and a folder share the same path.")
            if (!directory) folder.include(packed, unpacked)
            slash = key.indexOf('/', slash + 1)
        }
    }

    fun recordEstimate(path: String, bytes: Long) {
        var key = path
        while (key.isNotEmpty()) {
            val node = nodes.getValue(key)
            node.estimatedFiles++
            node.estimatedBytes += bytes
            key = key.substringBeforeLast('/', "")
        }
    }

    suspend fun report(name: String, size: Long, schemaVersion: Int): ApkReport {
        val entries = nodes.values.mapIndexed { index, node ->
            if (index % 512 == 0) yield()
            val estimate = node.estimatedBytes.takeIf { node.files > 0 && node.files == node.estimatedFiles }
            val crc = if (schemaVersion >= 3) node.crc32 else null
            ArchiveEntry(node.path, node.method == null, node.compressed, node.original, node.files, node.method, estimate, crc)
        }
        return ApkReport(schemaVersion, name, size, root.compressed, root.original, root.files, entries)
    }
}
