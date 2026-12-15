package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.deanalvero.apkatlas.ApkReport

private const val DEX_REFERENCE_LIMIT = 65_536L

@Composable
internal fun DexSummaryList(report: ApkReport, onInspect: (DexAction) -> Unit) {
    val total = report.dexTotals
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Panel("DEX summary") {
                if (total.filesFound == 0) {
                    Note("No classes.dex or numbered DEX files at the APK root.")
                } else {
                    Detail("Files analyzed", "${total.filesAnalyzed} of ${total.filesFound}")
                    Detail("Classes", total.classes)
                    Detail("Defined methods", total.definedMethods)
                    Detail("Method references", total.referencedMethods)
                    Note("Totals sum the analyzed files. Each file can reference up to 65,536 methods, including methods defined elsewhere.")
                    if (total.filesAnalyzed < total.filesFound) Note("See Overview for skipped files.")
                }
            }
        }
        if (report.dexClasses.isNotEmpty()) {
            item {
                Panel("R8 / ProGuard") {
                    val mapping = report.mapping
                    if (mapping == null) {
                        Note("Load mapping.txt from this build to search original names and generate keep rules.")
                    } else {
                        Detail("Mapping", mapping.fileName)
                        Detail("Matched classes", mapping.matchedClasses)
                        Detail("Matched members", mapping.matchedMembers)
                        if (mapping.skippedLines > 0) Detail("Skipped lines", mapping.skippedLines)
                        Note("Original names appear alongside DEX names and are included in exported reports.")
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilledTonalButton(onClick = { onInspect(DexAction.LoadMapping) }) {
                            Text(if (mapping == null) "Load mapping" else "Replace mapping")
                        }
                        if (mapping != null) TextButton(onClick = { onInspect(DexAction.ClearMapping) }) {
                            Text("Clear mapping")
                        }
                    }
                }
            }
        }
        items(report.dexFiles, key = { it.name }) { dex ->
            Panel("${dex.name}   ·   ${dex.sizeBytes.sizeLabel()}") {
                val share = percentage(dex.referencedMethods.toLong(), DEX_REFERENCE_LIMIT)
                Detail("Method references", "${dex.referencedMethods} / 65,536  ($share)")
                LinearProgressIndicator(
                    progress = { dex.referencedMethods.toFloat() / DEX_REFERENCE_LIMIT },
                    modifier = Modifier.fillMaxWidth(),
                )
                Detail("DEX version", dex.version)
                Detail("Classes", dex.classes)
                Detail("Defined methods", dex.definedMethods)
                Detail("Fields", dex.fields)
                Detail("Prototypes", dex.prototypes)
                Detail("Types", dex.types)
                Detail("Strings", dex.strings)
            }
        }
    }
}

@Composable
internal fun NativePage(index: ArchiveIndex, padding: PaddingValues) {
    val groups = index.librariesByAbi
    val total = index.report.nativeLibraries.sumOf { it.compressedBytes }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = padding,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Panel("Native libraries") {
                if (groups.isEmpty()) {
                    Note("No shared libraries under lib/<ABI>/ in this APK.")
                } else {
                    Detail("Libraries", index.report.nativeLibraries.size)
                    Detail("Architectures", groups.size)
                    Detail("Packed size", total.sizeLabel())
                    Note("Percentages show each architecture’s share of packed native libraries.")
                }
            }
        }
        for ((abi, libraries) in groups) {
            item(key = "abi/$abi") {
                val packed = libraries.sumOf { it.compressedBytes }
                val original = libraries.sumOf { it.uncompressedBytes }
                Panel("$abi   ·   ${libraries.size} ${if (libraries.size == 1) "library" else "libraries"}") {
                    Detail("Packed", "${packed.sizeLabel()}  (${percentage(packed, total)})")
                    Detail("Original", original.sizeLabel())
                    LinearProgressIndicator(
                        progress = { packed.toFloat() / total.coerceAtLeast(1) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
            items(libraries, key = { "lib/$abi/${it.name}" }) { lib ->
                Surface(shape = MaterialTheme.shapes.medium) {
                    Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(lib.name, style = MaterialTheme.typography.titleSmall)
                        Note("${lib.compressedBytes.sizeLabel()} packed   ·   ${lib.uncompressedBytes.sizeLabel()} original")
                        lib.analysisError?.let { Note(it) }
                        lib.elf?.let { elf ->
                            HorizontalDivider()
                            Detail("ELF machine", "${elf.machine} · ${elf.bits}-bit")
                            Detail("LOAD segments", elf.loadSegments)
                            Detail("Min alignment", elf.minimumAlignment.sizeLabel())
                            Detail("16 KiB ELF alignment", if (elf.alignedFor16KiB) "Yes" else "No")
                            Detail("16 KiB ZIP alignment", when (elf.zipAlignedFor16KiB) {
                                null -> "Compressed"
                                true -> "Yes"
                                false -> "No"
                            })
                        }
                    }
                }
            }
        }
    }
}
