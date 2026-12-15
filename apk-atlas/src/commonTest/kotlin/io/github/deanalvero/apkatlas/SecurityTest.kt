package io.github.deanalvero.apkatlas

import io.github.deanalvero.apkatlas.SecurityEvidence.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlin.test.*

class SecurityTest {
    @Test
    fun registryIsVersionedAndValidatedOnEveryTarget() {
        val registry = SecurityRegistry.bundled
        assertEquals(1, registry.header.schemaVersion)
        assertEquals("1.0.0", registry.header.contentVersion)
        val first = registry.rules.first()
        assertEquals(first, Json.decodeFromString<SecurityRule>(Json.encodeToString(first)))
        assertFailsWith<IllegalArgumentException> { SecurityRegistry(registry.header, listOf(first, first)) }
        assertFailsWith<IllegalArgumentException> { SecurityRegistry(RegistryHeader(2, "2.0"), listOf(first)) }
        val pending = first.copy(selector = Selector.Native(NATIVE_SYMBOL, "sample"))
        val future = SecurityRegistry(registry.header, listOf(pending))
        assertTrue(SecurityIndex(future, false).rules.isEmpty())
        assertTrue(NATIVE_SYMBOL in pendingEvidence)
    }

    @Test
    fun matchesSpecificMembersAndKeepsUriValuesPrivate() {
        val index = SecurityIndex(SecurityRegistry.bundled, false)
        assertNotNull(index.code(METHOD_INVOCATION, "android.content.SharedPreferences\$Editor",
            "putString(java.lang.String, java.lang.String): android.content.SharedPreferences\$Editor"))
        assertNotNull(index.code(METHOD_INVOCATION, "androidx.compose.foundation.text.BasicSecureTextFieldKt",
            "BasicSecureTextField-abc(int): void"))
        assertNotNull(index.code(FIELD_REFERENCE, "androidx.compose.ui.window.SecureFlagPolicy", "SecureOn: int"))
        assertNotNull(index.code(METHOD_OVERRIDE, "javax.net.ssl.HostnameVerifier",
            "verify(java.lang.String, javax.net.ssl.SSLSession): boolean"))
        assertNull(index.code(METHOD_OVERRIDE, "javax.net.ssl.HostnameVerifier", "verify(int): boolean"))
        assertNull(index.code(METHOD_INVOCATION, "other.KeyStore", "getInstance(): void"))
        assertNull(index.code(METHOD_INVOCATION, "java.security.MessageDigest", "getInstanceExtra(): void"))
        assertEquals("content://…", index.literal("content://example.invalid/private")?.second)
        assertNull(index.literal("unrelated content://example.invalid/private"))
        assertNull(index.literal("https://example.invalid"))
        assertEquals("https://…", SecurityIndex(SecurityRegistry.bundled, true).literal("https://example.invalid")?.second)
    }

    @Test
    fun longLiteralsAreReadAsBoundedPrefixes() {
        val data = ByteArray(116) + byteArrayOf(0x81.toByte(), 0x80.toByte(), 1) +
            "content://".padEnd(16385, 'x').encodeToByteArray() + byteArrayOf(0)
        data[60] = 112
        data[108] = 116
        data[112] = 116
        val summary = DexSummary("classes.dex", "035", data.size.toLong(), 1, 0, 0, 0, 0, 0, 0)
        val symbols = DexSymbols(data, summary, SymbolBudget())
        val prefix = symbols.literal(0, MAX_REVIEW_LITERAL + 1)
        assertEquals(MAX_REVIEW_LITERAL + 1, prefix.length)
        assertEquals("content://…", SecurityIndex(SecurityRegistry.bundled, false).literal(prefix)?.second)
        assertTrue(symbols.resolve(Pool.STRING, 0).endsWith(" …"))
        assertFailsWith<InvalidApkException> { symbols.literal(1, MAX_REVIEW_LITERAL + 1) }
    }

    @Test
    fun malformedSectionsKeepPartialResultsAndReportLimits() = runTest {
        val apk = zip(MANIFEST, RESOURCE_TABLE, "res/xml/policy.xml", "classes.dex", "lib/x86/libexample.so")
        val base = ApkAtlas.analyze("bad.apk", apk)
        val values = listOf("AndroidKeyStore", "SHA-256").mapIndexed { i, value ->
            ResourceValue("0x7f00000$i", "example", "string", "label$i", "default", value)
        }
        val report = base.copy(resources = values)
        val events = mutableListOf<SecurityProgress>()
        val result = report.analyzeSecurity(apk, SecurityOptions { events += it })
        assertEquals(listOf(0, 1, 2, 3), events.map { it.completed })
        assertTrue(events.all { it.total == 4 })
        assertEquals(3, result.coverage.skippedFiles)
        assertEquals(1, result.coverage.nativeLibrariesFound)
        assertFalse(result.coverage.complete)
        assertEquals(2, result.findings.size)
        val partial = report.analyzeSecurity(apk, SecurityOptions(maxOccurrences = 1))
        assertTrue(partial.truncated)
        assertFalse(partial.coverage.complete)
        assertEquals(1, partial.findings.size)
        assertFailsWith<CancellationException> {
            report.analyzeSecurity(apk, SecurityOptions { throw CancellationException() })
        }
        assertFailsWith<InvalidApkException> { base.analyzeSecurity(apk + byteArrayOf(0)) }
        val changed = base.copy(entries = base.entries.map { if (it.path == MANIFEST) it.copy(crc32 = -1) else it })
        assertFailsWith<InvalidApkException> { changed.analyzeSecurity(apk) }
        assertNull(base.security)
    }

    @Test
    fun occurrencesAreGroupedByCallerAndEscapedInExports() = runTest {
        val index = SecurityIndex(SecurityRegistry.bundled, false)
        val review = SecurityCollector(index, 10)
        val owner = "java.security.MessageDigest"
        val rule = assertNotNull(index.code(METHOD_INVOCATION, owner, "digest(): byte[]"))
        val target = DexTarget("classes.dex", "<script>", "read(): void")
        for (offset in listOf(0, 7)) {
            review.add(rule, METHOD_INVOCATION, owner, target.dex, target.owner, target, offset)
        }
        val row = review.findings().single()
        assertEquals(listOf(0, 7), row.offsets)
        assertEquals(2, row.occurrences)
        val bytes = zip(MANIFEST)
        val base = ApkAtlas.analyze("demo.apk", bytes)
        val report = base.copy(security = base.analyzeSecurity(bytes).copy(findings = listOf(row)))
        assertEquals(report, Json.decodeFromString<ApkReport>(report.toJson()))
        assertContains(report.toHtml(), "&lt;script&gt;")
        assertFalse("<script>" in report.toHtml())
        assertContains(report.toHtml(), "0x0007")
    }
}
