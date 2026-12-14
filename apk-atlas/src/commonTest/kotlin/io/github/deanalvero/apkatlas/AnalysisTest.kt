package io.github.deanalvero.apkatlas

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlin.test.*

class AnalysisTest {
    @Test
    fun countsOnlyRootDexAndNeverDoubleCountsFolders() = runTest {
        val bytes = zip(MANIFEST, "classes.dex", "classes2.dex", "classes10.dex", "res/raw/classes.dex",
            "classes1.dex", "lib/arm64-v8a/libapp.so", "assets/hello", "resources.arsc")
        val report = ApkAtlas.analyze("example.apk", bytes)
        assertEquals(4, report.schemaVersion)
        assertEquals(DexTotals(3, 0, 0, 0, 0), report.dexTotals)
        assertEquals(listOf(MANIFEST, RESOURCE_TABLE, "classes.dex", "classes2.dex", "classes10.dex"), report.warnings.map { it.path })
        assertEquals("arm64-v8a", report.nativeLibraries.single().abi)
        assertEquals(report.compressedBytes, report.sizeBreakdown.sumOf { it.compressedBytes })
        assertEquals(2, report.sizeBreakdown.single { it.name == "Resources" }.fileCount)
        assertEquals(report, Json.decodeFromString<ApkReport>(report.toJson()))
    }

    @Test
    fun validatesCrcAndEscapesUntrustedText() = runTest {
        val bytes = zip(MANIFEST, "assets/<script>&.txt")
        bytes[30 + MANIFEST.length] = 42
        val report = ApkAtlas.analyze("<script>.apk", bytes, AnalysisOptions(estimateDownloadSize = false))
        assertNull(report.downloadSizeEstimateBytes)
        assertTrue("CRC" in report.warnings.single().message)
        val html = report.toHtml()
        assertFalse("<script>" in html)
        assertTrue("assets/&lt;script&gt;&amp;.txt" in html)
    }

    @Test
    fun progressAndCancellation() = runTest {
        val bytes = zip(MANIFEST, "classes.dex", padding = 300_000)
        val events = mutableListOf<AnalysisProgress>()
        val report = ApkAtlas.analyze("demo.apk", bytes, AnalysisOptions { events += it })
        assertEquals(AnalysisStage.entries - AnalysisStage.ENTRIES - AnalysisStage.RESOURCES, events.map { it.stage }.distinct())
        assertEquals(AnalysisProgress(AnalysisStage.DOWNLOAD, report.apkSizeBytes, report.apkSizeBytes), events.last())
        assertFailsWith<CancellationException> {
            ApkAtlas.analyze("demo.apk", bytes, AnalysisOptions {
                if (it.stage == AnalysisStage.DEX) throw CancellationException("Cancelled")
            })
        }
    }

    @Test
    fun deflateIsBoundedAndSupportsChunkedInput() = runTest {
        val packed = "4b4c1c05a360140c770000".hexToByteArray()
        val original = ByteArray(1000) { 97 }
        val actual = ByteArray(1000)
        rawCodec(actual).use {
            it.push(packed.copyOfRange(0, 5), false)
            it.push(packed.copyOfRange(5, packed.size), true)
        }
        assertContentEquals(original, actual)
        rawCodec(null).use {
            it.push(original, true)
            assertEquals(packed.size.toLong(), it.written)
        }
        assertFailsWith<InvalidApkException> {
            rawCodec(ByteArray(16)).use { it.push(packed, true) }
        }
        assertFailsWith<InvalidApkException> {
            rawCodec(actual).use { it.push(packed.copyOf(4), true) }
        }
    }

    @Test
    fun handlesMultipleOutputChunksAndClosesUnfinishedStreams() = runTest {
        val size = 65535
        val output = ByteArray(size * 5)
        rawCodec(output).use { decoder ->
            repeat(5) { i ->
                val last = i == 4
                val header = byteArrayOf(if (last) 1 else 0, -1, -1, 0, 0)
                decoder.push(header + ByteArray(size) { (it + i).toByte() }, last)
            }
            assertEquals(output.size.toLong(), decoder.written)
        }
        assertTrue(output.indices.all { output[it] == (it % size + it / size).toByte() })
        rawCodec(null).use { encoder ->
            encoder.push(output, false)
            encoder.push(output, true)
            assertTrue(encoder.written in 1L until output.size.toLong())
        }
        rawCodec(null).use { encoder -> encoder.push(output, false) }
    }

    @Test
    fun malformedHeadersFailAsFormatErrors() = runTest {
        val badXml = "030008001000000001001c00ffffffff".hexToByteArray()
        assertFailsWith<InvalidApkException> { BinaryManifest(badXml).read() }
        val dex = ByteArray(112)
        "dex\n035".encodeToByteArray().copyInto(dex)
        dex[32] = 112
        dex[36] = 112
        "78563412".hexToByteArray().copyInto(dex, 40)
        dex[88] = 1
        dex[92] = 112
        assertFailsWith<InvalidApkException> { DexReader(dex).read("classes.dex") }
    }

    @Test
    fun perEntryEstimatesSupportUtf8AndPartialFolders() = runTest {
        val apk = zip(MANIFEST, "assets/é", "other/x", "other/y")
        val text = "other/y".encodeToByteArray()
        val offset = apk.indices.first { index -> text.indices.all { apk[index + it] == text[it] } }
        apk[offset + text.size] = 42
        val report = ApkAtlas.analyze("demo.apk", apk, AnalysisOptions(estimateEntryDownloadSizes = true))
        val entries = report.entries.associateBy { it.path }
        assertEquals(3L, entries.getValue("assets/é").downloadSizeEstimateBytes)
        assertEquals(3L, entries.getValue("assets").downloadSizeEstimateBytes)
        assertNull(entries.getValue("other").downloadSizeEstimateBytes)
        assertTrue(report.warnings.any { it.path == "Per-file estimates" })
    }
}
