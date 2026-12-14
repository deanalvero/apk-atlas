package io.github.deanalvero.apkatlas

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ArchiveInspectionTest {
    @Test
    fun reconstructsFoldersAndExportsAllEntries() = runTest {
        val archive = zip("AndroidManifest.xml", "lib/arm64-v8a/a.so", "lib/b", "lib/", "res/", "")
        val report = ApkAtlas.inspectArchive("demo \"1\".apk", archive)
        assertEquals(3, report.fileCount)
        assertEquals(3L, report.uncompressedBytes)
        assertEquals(3L, report.compressedBytes)
        assertEquals(archive.size.toLong(), report.apkSizeBytes)
        val entries = report.entries.associateBy { it.path }
        assertEquals(2, entries.getValue("lib").fileCount)
        assertEquals(2L, entries.getValue("lib").compressedBytes)
        assertEquals(1L, entries.getValue("lib/arm64-v8a").uncompressedBytes)
        assertEquals(0, entries.getValue("res").fileCount)
        val json = Json.parseToJsonElement(report.toJson()).jsonObject
        assertEquals("demo \"1\".apk", json.getValue("fileName").jsonPrimitive.content)
        assertEquals(1, report.schemaVersion)
        assertEquals(
            setOf("schemaVersion", "fileName", "apkSizeBytes", "compressedBytes", "uncompressedBytes", "fileCount", "entries"),
            json.keys,
        )
        val rows = json.getValue("entries").jsonArray
        assertEquals(6, rows.size)
        val keys = setOf("path", "isDirectory", "compressedBytes", "uncompressedBytes", "fileCount", "compressionMethod")
        assertTrue(rows.all { it.jsonObject.keys == keys })
    }

    @Test
    fun fullAnalysisIncludesTheCurrentSchema() = runTest {
        val report = ApkAtlas.analyze("full.apk", zip("AndroidManifest.xml"), AnalysisOptions(estimateDownloadSize = false))
        assertEquals(3, report.schemaVersion)
        val json = Json.parseToJsonElement(report.toJson()).jsonObject
        assertTrue("dexTotals" in json)
        assertTrue("manifest" in json)
    }

    @Test
    fun rejectsInvalidInputs() = runTest {
        val manifest = "AndroidManifest.xml"
        val valid = zip(manifest)
        for (bytes in listOf(
            byteArrayOf(), ByteArray(40), valid.copyOf(valid.size - 1), zip("unrelated.txt"),
            zip(manifest, "../outside"), zip(manifest, "/absolute"), zip(manifest, "a", "a/b"),
            zip(manifest, manifest), zip(manifest, "a//file"),
            valid.copyOf().apply { this[0] = 0 },
            valid.copyOf().apply { this[lastIndex - 5] = 127 },
        )) {
            assertFailsWith<InvalidApkException> { ApkAtlas.inspectArchive("broken.apk", bytes) }
        }
    }

    @Test
    fun readsZip64AndHandlesComments() = runTest {
        for (extended in listOf(false, true)) {
            val bytes = zip("AndroidManifest.xml", "one/two/é.xml", zip64 = extended)
            val report = ApkAtlas.inspectArchive("test.apk", bytes)
            assertEquals(2, report.fileCount)
            assertTrue(report.entries.any { it.name == "é.xml" })
        }
    }

    @Test
    fun boundedReadsAndShortReadFailure() = runTest {
        val bytes = zip("AndroidManifest.xml", "assets/image", padding = 2_000_000)
        var total = 0
        ApkAtlas.inspectArchive("large.apk", bytes.size.toLong()) { offset, count ->
            total += count
            bytes.copyOfRange(offset.toInt(), offset.toInt() + count)
        }
        assertTrue(total < 70_000)
        assertFailsWith<InvalidApkException> {
            ApkAtlas.inspectArchive("short.apk", bytes.size.toLong()) { _, _ -> byteArrayOf() }
        }
    }
}

internal fun zip(vararg names: String, zip64: Boolean = false, padding: Int = 0): ByteArray {
    val data = mutableListOf<Byte>()
    val central = mutableListOf<Byte>()
    fun MutableList<Byte>.number(n: Int, width: Int = 2) {
        repeat(width) { add((n.toLong() ushr (it * 8)).toByte()) }
    }
    for (name in names) {
        val path = name.encodeToByteArray()
        val length = if (name.endsWith('/')) 0 else 1
        val offset = data.size
        for (out in listOf(data, central)) with(out) {
            if (out === central) {
                number(0x02014b50, 4)
                number(20)
            } else {
                number(0x04034b50, 4)
            }
            number(20)
            number(0x800)
            number(0, 6)
            number(if (length == 0) 0 else 0xd202ef8d.toInt(), 4)
            number(length, 4)
            number(length, 4)
            number(path.size)
            number(0)
            if (out === central) {
                number(0, 10)
                number(offset, 4)
            }
            addAll(path.toList())
            if (out === data && length > 0) add(0)
        }
    }
    val start = data.size + padding
    val trailer = mutableListOf<Byte>()
    with(trailer) {
        addAll(central)
        if (zip64) {
            number(0x06064b50, 4)
            number(44, 8)
            number(45)
            number(45)
            number(0, 8)
            repeat(2) { number(names.size, 8) }
            number(central.size, 8)
            number(start, 8)
            number(0x07064b50, 4)
            number(0, 4)
            number(start + central.size, 8)
            number(1, 4)
        }
        number(0x06054b50, 4)
        number(0, 4)
        repeat(2) { number(if (zip64) -1 else names.size) }
        number(if (zip64) -1 else central.size, 4)
        number(if (zip64) -1 else start, 4)
        number(3)
        addAll("APK".encodeToByteArray().toList())
    }
    return data.toByteArray() + ByteArray(padding) + trailer.toByteArray()
}
