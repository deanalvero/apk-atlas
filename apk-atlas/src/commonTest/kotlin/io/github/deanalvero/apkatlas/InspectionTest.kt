package io.github.deanalvero.apkatlas

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlin.test.*

class InspectionTest {
    private fun value(id: String, text: String, config: String = "default", ref: String? = null) =
        ResourceValue(id, "sample", "string", "label", config, text, ref)

    @Test
    fun followsOnlyDefaultAliasesAndStopsAtCycles() {
        val reference = "@0x7f010001"
        val first = value("0x7f010001", "@0x7f010002", ref = "0x7f010002")
        val french = value("0x7f010002", "Sommet", "fr")
        assertEquals(reference, listOf(first, french).resolveDefault(reference))
        assertEquals("Summit", listOf(first, french, value("0x7f010002", "Summit")).resolveDefault(reference))
        assertEquals(reference, listOf(first, value("0x7f010002", reference, ref = first.id)).resolveDefault(reference))
    }

    @Test
    fun corruptResourceTableDoesNotDiscardTheArchive() = runTest {
        val bytes = zip(MANIFEST, RESOURCE_TABLE)
        val report = ApkAtlas.analyze("broken.apk", bytes)
        assertTrue(report.resources.isEmpty())
        assertEquals(2, report.fileCount)
        assertTrue(report.warnings.any { it.path == RESOURCE_TABLE })
        val skipped = ApkAtlas.analyze("broken.apk", bytes, AnalysisOptions(decodeResources = false))
        assertFalse(skipped.warnings.any { it.path == RESOURCE_TABLE })
        assertFailsWith<InvalidApkException> {
            ResourceTable("02000c0014000000010000000002080008000000".hexToByteArray()).read()
        }
    }

    @Test
    fun sumsMethodIdsAcrossDexWithoutCountingReferencesAsDefinitions() {
        val method = DexMember("start(): void", 1, 24, "virtual")
        val cls = DexClass("classes.dex", "app.Main", 1, null, emptyList(), emptyList(), listOf(method))
        val second = cls.copy(dex = "classes2.dex", accessFlags = null,
            methods = listOf(DexMember("start(): void", null)))
        assertEquals(DexPackage("app", 1, 1, 2, 0, 24), listOf(cls, second).packageStats().single())
    }

    @Test
    fun comparesPayloadsByPathContentAndCompressionAndEscapesReports() = runTest {
        fun entry(path: String, size: Long, crc: Long = 1) =
            ArchiveEntry(path, false, size, 100, 1, 8, crc32 = crc)
        val before = ApkReport(3, "first.apk", 100, 45, 300, 3, listOf(
            entry("changed", 20), entry("gone", 20), entry("packed", 5),
        ))
        val after = ApkReport(3, "<script>.apk", 110, 55, 300, 3, listOf(
            entry("changed", 20, 2), entry("<new>", 32), entry("packed", 3),
        ))
        val result = ApkAtlas.compare(before, after)
        assertEquals(listOf(Change.ADDED, Change.REMOVED, Change.REPACKED, Change.MODIFIED),
            result.files.map { it.change })
        assertEquals(10L, result.files.sumOf { it.packedDelta })
        assertFalse(result.permissionsAvailable)
        assertTrue(ApkAtlas.compare(before, before).files.isEmpty())
        val report = before.copy(comparison = result, resources = listOf(value("0x7f010001", "<test>")))
        val html = report.toHtml()
        assertContains(html, "&lt;script&gt;.apk")
        assertContains(html, "&lt;test&gt;")
        assertContains(html, "&lt;new&gt;")
        assertFalse("<script>" in html)
        assertEquals(report, Json.decodeFromString<ApkReport>(report.toJson()))
    }
}
