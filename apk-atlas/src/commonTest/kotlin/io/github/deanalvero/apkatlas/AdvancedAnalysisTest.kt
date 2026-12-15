package io.github.deanalvero.apkatlas

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlin.test.*

class AdvancedAnalysisTest {
    private fun ByteArray.source() = ApkSource { at, length -> copyOfRange(at.toInt(), at.toInt() + length) }

    private fun le(value: Int, bytes: Int = 4) = ByteArray(bytes) { (value.toLong() ushr (8 * it)).toByte() }

    private fun sized(data: ByteArray) = le(data.size) + data

    private fun scheme(id: Int): ByteArray {
        val sdk = if (id == 0x7109871a) byteArrayOf() else le(28) + le(Int.MAX_VALUE)
        val item = sized(byteArrayOf(1))
        val signed = item + sized(sized("abc".encodeToByteArray())) + sdk + sized(byteArrayOf())
        val signer = sized(signed) + sdk + item + item
        val bytes = le(id) + sized(sized(signer))
        return le(bytes.size, 8) + bytes
    }

    private fun signedApk(): ByteArray {
        val pairs = scheme(0x7109871a) + scheme(0xf05368c0.toInt()) + scheme(0x1b93ad61)
        val length = le(pairs.size + 24, 8)
        val block = length + pairs + length + "APK Sig Block 42".encodeToByteArray()
        val archive = zip(MANIFEST, "META-INF/APP.RSA", "META-INF/APP.SF", "META-INF/LONE.EC", padding = block.size)
        val directory = archive.u32(archive.size - 9).toInt()
        block.copyInto(archive, directory - block.size)
        return archive
    }

    @Test
    fun readsPairedJarMarkersAndSchemeSpecificSignerLayouts() = runTest {
        val report = ApkAtlas.analyze("signed.apk", signedApk())
        val info = assertNotNull(report.signing)
        assertEquals(listOf("META-INF/APP.RSA"), info.jarSignatureFiles)
        assertEquals(listOf("v2", "v3", "v3.1"), info.signers.map { it.scheme })
        assertNull(info.signers.first().minimumSdk)
        assertEquals(28L, info.signers.last().minimumSdk)
        val digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        assertTrue(info.signers.all { it.certificateSha256 == digest })
        assertContains(report.toHtml(), digest)
        assertEquals(report, Json.decodeFromString<ApkReport>(report.toJson()))
    }

    @Test
    fun invalidSigningLengthsDoNotDiscardTheArchive() = runTest {
        val apk = signedApk()
        val directory = apk.u32(apk.size - 9).toInt()
        val start = directory - apk.u32(directory - 24).toInt() - 8
        for (at in listOf(start, start + 8, start + 20, start + 24, directory - 24)) {
            val bad = apk.copyOf().apply { fill(-1, at, at + 4) }
            val report = ApkAtlas.analyze("bad.apk", bad)
            assertEquals(4, report.fileCount)
            assertNull(report.signing)
            assertTrue(report.warnings.any { it.path == "APK Signing Block" })
        }
    }

    @Test
    fun checksLoadAlignmentAndStoredOffsetIndependently() = runTest {
        val data = ByteArray(120)
        "7f454c46020101".hexToByteArray().copyInto(data)
        le(183, 2).copyInto(data, 18)
        le(64, 8).copyInto(data, 32)
        le(56, 2).copyInto(data, 54)
        le(1, 2).copyInto(data, 56)
        le(1).copyInto(data, 64)
        le(16384, 8).copyInto(data, 112)
        suspend fun read() = readElf(data.size.toLong(), 4096, data.source())
        val elf = read()
        assertEquals("AArch64", elf.machine)
        assertTrue(elf.alignedFor16KiB)
        assertEquals(false, elf.zipAlignedFor16KiB)
        le(4096, 8).copyInto(data, 80)
        assertFalse(read().alignedFor16KiB)
        le(Int.MAX_VALUE, 8).copyInto(data, 32)
        assertFailsWith<InvalidApkException> { read() }
        val partial = ApkAtlas.analyze("partial.apk", zip(MANIFEST, "lib/x86/fake.so"))
        assertNotNull(partial.nativeLibraries.single().analysisError)
    }

    @Test
    fun restoresOverloadedMembersByTypeAndRejectsUnrelatedMappings() = runTest {
        val cls = DexClass("classes.dex", "a", 1, null, emptyList(),
            listOf(DexMember("b: a[]", 1)),
            listOf(DexMember("b(int): void", 1), DexMember("b(c[]): a", 1), DexMember("<init>(): void", 1)))
        val report = ApkReport(5, "demo.apk", 1, 1, 1, 1, emptyList(), dexClasses = listOf(cls))
        val mapping = """
            example.Route -> a:
                example.Route[] children -> b
                1:4:void draw(int):70:73 -> b
                example.Route merge(example.Waypoint[]) -> b
            example.Waypoint -> c:
        """.trimIndent()
        val mapped = report.withMapping("<map>.txt", mapping.encodeToByteArray())
        val result = mapped.dexClasses.single()
        assertEquals("example.Route", result.displayName)
        assertEquals(3, mapped.mapping?.matchedMembers)
        assertEquals("example", mapped.dexPackages.single().name)
        assertEquals("children: example.Route[]", result.fields.single().originalSignature)
        assertEquals("draw(int): void", result.methods[0].originalSignature)
        assertEquals("merge(example.Waypoint[]): example.Route", result.methods[1].originalSignature)
        assertEquals("b(c[]): a", result.methods[1].signature)
        assertEquals("-keep class example.Route {\n    void draw(int);\n}", result.keepRule(result.methods[0]))
        assertEquals("-keep class example.Route {\n    <init>();\n}", result.keepRule(result.methods[2]))
        assertNull(cls.copy(name = "*").keepRule())
        assertNull(cls.copy(accessFlags = null).keepRule())
        assertContains(mapped.toHtml(), "&lt;map&gt;.txt")
        assertEquals(mapped, Json.decodeFromString<ApkReport>(mapped.toJson()))
        assertFailsWith<InvalidApkException> { report.withMapping("bad", "Other -> x:".encodeToByteArray()) }
        assertFailsWith<InvalidApkException> { report.withMapping("bad", byteArrayOf(0)) }
        assertNull(report.mapping)
    }

    @Test
    fun previewRejectsCorruptOrChangedEntriesAndLimitsAllocation() = runTest {
        val path = "assets/a"
        val bytes = zip(MANIFEST, path)
        val size = bytes.size.toLong()
        val report = ApkAtlas.analyze("blob.apk", bytes)
        val preview = report.preview(path, size, bytes.source())
        assertEquals(PreviewKind.HEX, preview.kind)
        assertContains(preview.hex, "000000  00")
        assertFailsWith<InvalidApkException> { report.preview(path, size - 1, bytes.source()) }
        assertFailsWith<InvalidApkException> { report.preview("assets", size, bytes.source()) }
        val large = report.copy(entries = report.entries.map { it.copy(uncompressedBytes = MAX_PREVIEW_BYTES + 1L) })
        assertFailsWith<InvalidApkException> { large.preview(path, size) { _, _ -> error("Unexpected read") } }
        bytes[61 + MANIFEST.length + path.length] = 1
        assertFailsWith<InvalidApkException> { report.preview(path, size, bytes.source()) }
    }
}
