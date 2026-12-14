package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield
import kotlinx.serialization.Serializable
import kotlin.math.absoluteValue

@Serializable
enum class Change { ADDED, REMOVED, MODIFIED, REPACKED }

@Serializable
data class FileChange(
    val path: String,
    val change: Change,
    val beforeBytes: Long?,
    val afterBytes: Long?,
    val packedDelta: Long,
    val originalDelta: Long,
)

@Serializable
data class MetricChange(val name: String, val before: Long, val after: Long) {
    val delta: Long get() = after - before
}

@Serializable
data class ApkComparison(
    val baseline: String,
    val candidate: String,
    val candidatePackage: String?,
    val candidateVersion: String?,
    val metrics: List<MetricChange>,
    val files: List<FileChange>,
    val permissionsAdded: List<String>,
    val permissionsRemoved: List<String>,
    val permissionsAvailable: Boolean,
    val warnings: List<AnalysisWarning>,
)

suspend fun ApkAtlas.compare(before: ApkReport, after: ApkReport): ApkComparison {
    val left = before.entries.filterNot { it.isDirectory }.associateBy { it.path }
    val right = after.entries.filterNot { it.isDirectory }.associateBy { it.path }
    val changes = mutableListOf<FileChange>()
    for ((i, path) in (left.keys + right.keys).withIndex()) {
        if (i % 512 == 0) yield()
        val old = left[path]
        val new = right[path]
        val change = when {
            old == null -> Change.ADDED
            new == null -> Change.REMOVED
            old.uncompressedBytes != new.uncompressedBytes || old.crc32 != new.crc32 -> Change.MODIFIED
            old.compressedBytes != new.compressedBytes || old.compressionMethod != new.compressionMethod -> Change.REPACKED
            else -> continue
        }
        changes += FileChange(path, change, old?.compressedBytes, new?.compressedBytes,
            (new?.compressedBytes ?: 0) - (old?.compressedBytes ?: 0),
            (new?.uncompressedBytes ?: 0) - (old?.uncompressedBytes ?: 0))
    }
    val metrics = buildList {
        fun metric(name: String, read: (ApkReport) -> Long) = add(MetricChange(name, read(before), read(after)))
        metric("APK bytes") { it.apkSizeBytes }
        metric("Packed bytes") { it.compressedBytes }
        metric("Original bytes") { it.uncompressedBytes }
        if (before.downloadSizeEstimateBytes != null && after.downloadSizeEstimateBytes != null) {
            add(MetricChange("Download estimate", before.downloadSizeEstimateBytes, after.downloadSizeEstimateBytes))
        }
        metric("Files") { it.fileCount.toLong() }
        metric("DEX files") { it.dexTotals.filesFound.toLong() }
        metric("Classes") { it.dexTotals.classes }
        metric("Defined methods") { it.dexTotals.definedMethods }
        metric("Method references") { it.dexTotals.referencedMethods }
        metric("Native libraries") { it.nativeLibraries.size.toLong() }
        for (category in (before.sizeBreakdown + after.sizeBreakdown).map { it.name }.distinct().sorted()) {
            metric("$category packed bytes") { report ->
                report.sizeBreakdown.find { it.name == category }?.compressedBytes ?: 0L
            }
        }
    }
    val known = before.manifest != null && after.manifest != null
    val old = before.manifest?.requestedPermissions.orEmpty().toSet()
    val new = after.manifest?.requestedPermissions.orEmpty().toSet()
    return ApkComparison(
        before.fileName, after.fileName, after.manifest?.packageName, after.manifest?.versionName,
        metrics, changes.sortedWith(compareByDescending<FileChange> { it.packedDelta.absoluteValue }.thenBy { it.path }),
        if (known) (new - old).sorted() else emptyList(),
        if (known) (old - new).sorted() else emptyList(), known, after.warnings,
    )
}
