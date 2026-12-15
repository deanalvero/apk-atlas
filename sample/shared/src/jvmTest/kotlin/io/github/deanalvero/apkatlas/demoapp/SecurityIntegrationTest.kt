package io.github.deanalvero.apkatlas.demoapp

import io.github.deanalvero.apkatlas.*
import io.github.deanalvero.apkatlas.SecurityEvidence.*
import java.io.File
import kotlinx.coroutines.test.runTest
import kotlin.test.*

class SecurityIntegrationTest {
    private val bytes = File("src/jvmTest/resources/security/review.apk").readBytes()

    @Test
    fun readsD8CallsDeclarationsAndFlagsOncePerDex() = runTest {
        val report = ApkAtlas.analyze("review.apk", bytes)
        val result = report.analyzeSecurity(bytes, SecurityOptions(includeBroadReferences = true))
        assertTrue(result.coverage.complete, result.warnings.toString())
        val rows = result.findings
        assertTrue(rows.map { it.evidence }.containsAll(listOf(METHOD_INVOCATION, CONSTRUCTOR, CLASS_REFERENCE,
            FIELD_REFERENCE, INTERFACE_IMPLEMENTATION, CLASS_INHERITANCE, METHOD_OVERRIDE, ANNOTATION, NATIVE_DECLARATION,
            STRING_LITERAL, CONSTANT, MANIFEST_ATTRIBUTE, XML_ATTRIBUTE, XML_ELEMENT, RESOURCE_REFERENCE)))
        assertEquals("label(): java.lang.String", rows.single { it.evidence == ANNOTATION }.caller?.signature)
        assertEquals("nativeAction(): void", rows.single { it.evidence == NATIVE_DECLARATION }.caller?.signature)
        val puts = rows.single { it.api.endsWith(".putString") }
        assertEquals(2, puts.occurrences)
        assertEquals(listOf(8, 15), puts.offsets)
        assertEquals(listOf(23), rows.single { it.api == "FLAG_SECURE" }.offsets)
        assertEquals(listOf(2), rows.single { it.api == "java.security.MessageDigest.getInstance" }.offsets)
        val source = ApkSource { at, size -> bytes.copyOfRange(at.toInt(), at.toInt() + size) }
        val code = report.disassemble(assertNotNull(puts.caller), bytes.size.toLong(), source)
        assertEquals(puts.offsets, code.instructions.filter { ".putString(" in it.operands }.map { it.offset })
        val usages = report.findUsages(assertNotNull(puts.target), bytes.size.toLong(), source)
        assertEquals(puts.offsets, usages.sites.map { it.offset })
        assertTrue(rows.any { it.api == "content://…" })
        val payload = report.copy(security = result)
        assertFalse("demo-private-path" in payload.toJson())
        assertFalse("demo-private-path" in payload.toHtml())
    }

    @Test
    fun followsXmlResourceIdsAndReportsExplicitSettings() = runTest {
        val report = ApkAtlas.analyze("review.apk", bytes)
        val result = report.analyzeSecurity(bytes)
        assertTrue(result.coverage.complete, result.warnings.toString())
        assertEquals(6, result.coverage.xmlFilesAnalyzed)
        assertEquals(1, result.coverage.dexFilesAnalyzed)
        val rows = result.findings
        assertTrue(rows.any { it.api == "android:allowBackup" && it.detail.orEmpty().endsWith("true") })
        assertTrue(rows.any { it.evidence == RESOURCE_REFERENCE && "@xml/policy" in it.detail.orEmpty() })
        assertTrue(rows.any { it.evidence == RESOURCE_REFERENCE && "@xml/paths" in it.detail.orEmpty() })
        assertTrue(rows.any { it.path == "res/xml/paths.xml" && it.api == "<files-path>" })
        assertTrue(rows.any { it.api == "cleartextTrafficPermitted" && it.detail.orEmpty().endsWith("false") })
        assertTrue(rows.any { it.api == "android:inputType" })
        assertFalse(rows.any { it.api == "java.io.Serializable" })
        val skipped = ApkAtlas.analyze("review.apk", bytes, AnalysisOptions(indexDexSymbols = false))
            .analyzeSecurity(bytes)
        assertEquals(1, skipped.coverage.skippedFiles)
        assertTrue(skipped.findings.isNotEmpty())
    }

    @Test
    fun originalNamesAreSearchableWithoutChangingNavigation() = runTest {
        val report = ApkAtlas.analyze("review.apk", bytes)
        val raw = report.analyzeSecurity(bytes)
        val mapping = "app.Audit -> example.ReviewSample:\n    java.lang.String title() -> label"
        val mapped = report.copy(security = raw).withMapping("mapping.txt", mapping.encodeToByteArray())
        val result = assertNotNull(mapped.security)
        val indices = ReviewFilter(query = "app.Audit.title").apply(result.findings)
        val row = result.findings[indices.single()]
        assertEquals("example.ReviewSample", row.caller?.owner)
        assertEquals("title(): java.lang.String", row.originalSignature)
        assertEquals(result, mapped.analyzeSecurity(bytes))
        assertContains(mapped.toHtml(), "app.Audit")
        assertTrue(ReviewFilter(file = "classes.dex", direct = true).apply(result.findings).all {
            result.findings[it].evidence in setOf(METHOD_INVOCATION, CONSTRUCTOR)
        })
        assertTrue(ReviewFilter(pkg = "other").apply(result.findings).isEmpty())
    }

    @Test
    fun scansBothSampleDexFilesAndHonorsLimits() = runTest {
        val apk = LocalApk(File("src/commonMain/composeResources/files/summit.apk"))
        val report = apk.analyzeApk()
        apk.withApk { size, source ->
            val result = report.analyzeSecurity(size, source = source)
            assertEquals(2, result.coverage.dexFilesAnalyzed)
            assertTrue(result.coverage.complete, result.warnings.toString())
            assertTrue(result.findings.any { it.path == "AndroidManifest.xml" })
            assertTrue(report.analyzeSecurity(size, SecurityOptions(maxOccurrences = 1), source).truncated)
        }
    }
}
