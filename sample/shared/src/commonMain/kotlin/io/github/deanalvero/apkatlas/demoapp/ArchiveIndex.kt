package io.github.deanalvero.apkatlas.demoapp

import io.github.deanalvero.apkatlas.ApkReport
import io.github.deanalvero.apkatlas.ArchiveEntry
import kotlin.math.roundToInt

internal enum class Order(val label: String) {
    Name("Name"), Compressed("Compressed size"), Original("Original size")
}

internal class ArchiveIndex(val report: ApkReport) {
    val dexNames = report.dexFiles.map { it.name }
    val resourceIds = report.resources.map { it.id }.toSet()
    val types = report.resources.map { it.type }.distinct().sorted()
    val configurations = report.resources.map { it.configuration }.distinct().sorted()
    val hasEstimates = report.entries.any { it.downloadSizeEstimateBytes != null }
    val xmlLines = report.manifest?.xml?.trimEnd()?.lines().orEmpty()
    val librariesByAbi = report.nativeLibraries.groupBy { it.abi }
    private val children = report.entries.groupBy { it.parent }
    private val byName = compareByDescending<ArchiveEntry> { it.isDirectory }
        .thenBy { it.name.lowercase() }
        .thenBy { it.path }

    fun rows(expanded: Set<String>, query: String, order: Order): List<ArchiveEntry> {
        val comparator = when (order) {
            Order.Name -> byName
            Order.Compressed -> compareByDescending<ArchiveEntry> { it.compressedBytes }.then(byName)
            Order.Original -> compareByDescending<ArchiveEntry> { it.uncompressedBytes }.then(byName)
        }
        if (query.isNotBlank()) {
            val text = query.trim()
            return report.entries.filter { it.path.contains(text, ignoreCase = true) }.sortedWith(comparator)
        }
        val result = mutableListOf<ArchiveEntry>()
        fun appendFolder(parent: String) {
            for (entry in children[parent].orEmpty().sortedWith(comparator)) {
                result.add(entry)
                if (entry.isDirectory && entry.path in expanded) appendFolder(entry.path)
            }
        }
        appendFolder("")
        return result
    }
}

internal fun Long.sizeLabel(): String {
    if (this < 1024) return "$this B"
    var scaled = toDouble()
    val units = listOf("KiB", "MiB", "GiB", "TiB", "PiB", "EiB")
    for (unit in units) {
        scaled /= 1024
        if (scaled < 1024) {
            val tenths = (scaled * 10).roundToInt()
            return "${tenths / 10}.${tenths % 10} $unit"
        }
    }
    return "$this B"
}
