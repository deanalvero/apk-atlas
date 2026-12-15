package io.github.deanalvero.apkatlas

import kotlinx.serialization.Serializable

enum class AnalysisStage { DIRECTORY, MANIFEST, RESOURCES, DEX, DOWNLOAD, ENTRIES }

data class AnalysisProgress(val stage: AnalysisStage, val completed: Long = 0, val total: Long = 0)

class AnalysisOptions(
    val estimateDownloadSize: Boolean = true,
    val estimateEntryDownloadSizes: Boolean = false,
    val decodeResources: Boolean = true,
    val indexDexSymbols: Boolean = true,
    val onProgress: (AnalysisProgress) -> Unit = {},
)

@Serializable
data class ManifestInfo(
    val packageName: String,
    val versionCode: Long?,
    val versionName: String?,
    val minSdk: String?,
    val targetSdk: String?,
    val compileSdk: String?,
    val label: String?,
    val debuggable: Boolean?,
    val allowBackup: Boolean?,
    val usesCleartextTraffic: Boolean?,
    val requestedPermissions: List<String>,
    val declaredPermissions: List<String>,
    val features: List<String>,
    val components: List<ComponentInfo>,
    val xml: String,
    val rawLabel: String? = label,
)

@Serializable
data class ComponentInfo(val kind: String, val name: String, val exported: Boolean?, val launcher: Boolean)

@Serializable
data class DexSummary(
    val name: String,
    val version: String,
    val sizeBytes: Long,
    val strings: Int,
    val types: Int,
    val prototypes: Int,
    val fields: Int,
    val classes: Int,
    val definedMethods: Int,
    val referencedMethods: Int,
)

@Serializable
data class DexTotals(
    val filesFound: Int,
    val filesAnalyzed: Int,
    val classes: Long,
    val definedMethods: Long,
    val referencedMethods: Long,
)

@Serializable
data class NativeLibrary(
    val abi: String,
    val name: String,
    val compressedBytes: Long,
    val uncompressedBytes: Long,
    val elf: ElfInfo? = null,
    val analysisError: String? = null,
)

@Serializable
data class SizeGroup(
    val name: String,
    val compressedBytes: Long,
    val uncompressedBytes: Long,
    val fileCount: Int,
)

@Serializable
data class AnalysisWarning(val path: String, val message: String)

internal val dexName = Regex("""classes(?:[2-9]|[1-9][0-9]+)?\.dex""")
internal const val MANIFEST = "AndroidManifest.xml"

internal fun List<ArchiveEntry>.breakdown(): List<SizeGroup> =
    filterNot { it.isDirectory }.groupBy { file ->
        val path = file.path
        when {
            path.matches(dexName) -> "DEX"
            path.startsWith("res/") || path == "resources.arsc" -> "Resources"
            path.startsWith("lib/") && path.endsWith(".so") -> "Native"
            path.startsWith("assets/") -> "Assets"
            path == MANIFEST -> "Manifest"
            else -> "Other"
        }
    }.map { (name, files) ->
        SizeGroup(name, files.sumOf { it.compressedBytes }, files.sumOf { it.uncompressedBytes }, files.size)
    }.sortedByDescending { it.compressedBytes }

internal fun String.isNativeLibrary(): Boolean =
    startsWith("lib/") && endsWith(".so") && count { it == '/' } == 2

internal fun List<ArchiveEntry>.libraries(): List<NativeLibrary> =
    mapNotNull { entry ->
        if (entry.isDirectory || !entry.path.isNativeLibrary()) return@mapNotNull null
        val parts = entry.path.split('/')
        NativeLibrary(parts[1], entry.name, entry.compressedBytes, entry.uncompressedBytes)
    }.sortedWith(compareBy<NativeLibrary> { it.abi }.thenByDescending { it.compressedBytes })
