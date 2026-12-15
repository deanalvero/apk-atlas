package io.github.deanalvero.apkatlas.demoapp

import io.github.deanalvero.apkatlas.*
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import java.util.zip.ZipFile
import javax.xml.parsers.DocumentBuilderFactory
import kotlinx.coroutines.test.runTest
import kotlin.test.*

class AdvancedIntegrationTest {
    private val file = File("src/commonMain/composeResources/files/summit.apk")
    private val apk = LocalApk(file)

    @Test
    fun previewDecodesAaptXmlAndReadsStoredAndDeflatedFiles() = runTest {
        val report = apk.analyzeApk()
        apk.withApk { size, source ->
            val layout = report.preview("res/layout/home.xml", size, source)
            assertEquals(PreviewKind.ANDROID_XML, layout.kind)
            val xml = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
                .newDocumentBuilder().parse(assertNotNull(layout.text).byteInputStream())
            assertEquals("TextView", xml.documentElement.tagName)
            val about = report.preview("assets/about.txt", size, source)
            assertEquals(PreviewKind.TEXT, about.kind)
            assertEquals(ZipFile(file).use { it.getInputStream(it.getEntry(about.path)).reader().readText() }, about.text)
            val dex = report.preview("classes2.dex", size, source)
            assertEquals(PreviewKind.HEX, dex.kind)
            assertContains(dex.hex, "64 65 78 0a")
        }
        assertEquals(listOf(32, 64), report.nativeLibraries.map { it.elf?.bits })
        assertTrue(report.nativeLibraries.all { assertNotNull(it.elf).loadSegments > 0 })
        assertTrue(assertNotNull(report.signing).signers.isEmpty())
        assertContains(report.toHtml(), "x86-64")
    }

    @Test
    fun previewsPngAndCapsLongText() = runTest {
        val png = ("89504e470d0a1a0a0000000d4948445200000001000000010804000000b51c0c02" +
            "0000000b4944415478da6364f80f00010501012718e3660000000049454e44ae426082").hexToByteArray()
        val stream = ByteArrayOutputStream()
        ZipOutputStream(stream).use { zip ->
            for ((name, bytes) in listOf("AndroidManifest.xml" to byteArrayOf(), "icon.png" to png,
                "long.txt" to "a".repeat(70_000).encodeToByteArray())) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        val bytes = stream.toByteArray()
        val report = ApkAtlas.analyze("preview.apk", bytes)
        val source = ApkSource { start, length -> bytes.copyOfRange(start.toInt(), start.toInt() + length) }
        val icon = report.preview("icon.png", report.apkSizeBytes, source)
        assertEquals(PreviewKind.PNG, icon.kind)
        assertContentEquals(png, icon.png)
        val text = report.preview("long.txt", report.apkSizeBytes, source)
        assertTrue(text.truncated)
        assertEquals(65_536, text.text?.length)
    }

    @Test
    fun mappingPreservesBytecodeAndUsageTargets() = runTest {
        val owner = "io.github.deanalvero.apkatlas.fixture.Trail"
        val raw = apk.analyzeApk()
        val mapping = "demo.Hike -> $owner:\n    int climb(int,int) -> ascent"
        val report = raw.withMapping("mapping.txt", mapping.encodeToByteArray())
        val filter = DexFilter("climb", null, false, null)
        val position = filter.apply(report.dexClasses).classes.single()
        val cls = report.dexClasses[position]
        assertEquals("demo.Hike", cls.displayName)
        assertEquals(position, filter.copy(text = "ascent").apply(report.dexClasses).classes.single())
        val method = cls.methods.single { it.originalSignature == "climb(int, int): int" }
        assertContains(assertNotNull(cls.keepRule(method)), "int climb(int, int);")
        val target = DexTarget(cls.dex, cls.name, method.signature)
        apk.withApk { size, source ->
            assertEquals(raw.disassemble(target, size, source), report.disassemble(target, size, source))
            assertEquals(7, report.findUsages(target, size, source).sites.single().offset)
        }
        assertContains(report.toHtml(), "demo.Hike")
        assertContains(report.toJson(), "climb(int, int): int")
    }
}
