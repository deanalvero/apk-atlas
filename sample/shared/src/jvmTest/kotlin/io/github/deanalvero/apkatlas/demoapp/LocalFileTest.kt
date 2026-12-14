package io.github.deanalvero.apkatlas.demoapp

import io.github.deanalvero.apkatlas.AnalysisOptions
import io.github.deanalvero.apkatlas.ApkAtlas
import io.github.deanalvero.apkatlas.DexTotals
import io.github.deanalvero.apkatlas.toHtml
import kotlinx.coroutines.test.runTest
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.Deflater
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.xml.parsers.DocumentBuilderFactory
import kotlin.test.*

class LocalFileTest {
    private val file = File("src/commonMain/composeResources/files/summit.apk")

    @Test
    fun realApkMatchesJavaZipDirectory() = runTest {
        val report = LocalApk(file).analyzeApk()
        assertEquals(10, report.fileCount)
        assertEquals(file.length(), report.apkSizeBytes)
        val entries = report.entries.associateBy { it.path }
        ZipFile(file).use { zip ->
            zip.entries().asSequence().forEach { expected ->
                val actual = entries.getValue(expected.name)
                assertEquals(expected.size, actual.uncompressedBytes)
                assertEquals(expected.compressedSize, actual.compressedBytes)
                assertEquals(expected.method, actual.compressionMethod)
            }
        }
        assertTrue("assets/catalog/trails.json" in report.toJson())
        val output = ByteArrayOutputStream()
        val gzip = object : GZIPOutputStream(output) {
            init { def.setLevel(Deflater.BEST_COMPRESSION) }
        }
        gzip.use { file.inputStream().use { input -> input.copyTo(it) } }
        assertEquals(output.size().toLong(), report.downloadSizeEstimateBytes)
    }

    @Test
    fun decodesAaptManifestAndBothD8Outputs() = runTest {
        val report = LocalApk(file).analyzeApk()
        assertTrue(report.warnings.isEmpty(), report.warnings.toString())
        val info = assertNotNull(report.manifest)
        assertEquals("io.github.deanalvero.apkatlas.fixture", info.packageName)
        assertEquals("Summit", info.label)
        assertEquals("1.2.0", info.versionName)
        assertEquals(12L, info.versionCode)
        assertEquals("37", info.targetSdk)
        assertEquals("24", info.minSdk)
        assertEquals(false, info.allowBackup)
        assertEquals(false, info.usesCleartextTraffic)
        assertEquals(false, info.debuggable)
        assertEquals(listOf("android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION"),
            info.requestedPermissions)
        assertEquals(listOf("android.hardware.location.gps"), info.features)
        assertTrue(info.components.single().launcher)
        val document = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
            .newDocumentBuilder().parse(info.xml.byteInputStream())
        assertEquals("manifest", document.documentElement.tagName)
        assertEquals(info.packageName, document.documentElement.getAttribute("package"))
        assertEquals(DexTotals(2, 2, 2, 4, 10), report.dexTotals)
        assertEquals(listOf("classes.dex", "classes2.dex"), report.dexFiles.map { it.name })
        assertEquals(listOf(6, 4), report.dexFiles.map { it.referencedMethods })
        assertEquals(listOf("x86", "x86_64"), report.nativeLibraries.map { it.abi })
        val html = report.toHtml()
        for (text in listOf("classes2.dex", "&lt;manifest", "libtrail.so", info.packageName)) {
            assertContains(html, text)
        }
    }

    @Test
    fun brokenDexKeepsManifestAndOtherDex() = runTest {
        val buffer = ByteArrayOutputStream()
        ZipOutputStream(buffer).use { out ->
            ZipFile(file).use { zip ->
                for (name in listOf("AndroidManifest.xml", "resources.arsc", "classes.dex", "classes2.dex")) {
                    val bytes = zip.getInputStream(zip.getEntry(name)).use { it.readBytes() }
                    if (name == "classes.dex") bytes.fill(127, 96, 100)
                    out.putNextEntry(ZipEntry(name))
                    out.write(bytes)
                    out.closeEntry()
                }
            }
        }
        val report = ApkAtlas.analyze("broken.apk", buffer.toByteArray())
        assertEquals("Summit", report.manifest?.label)
        assertEquals("classes.dex", report.warnings.single().path)
        assertEquals("classes2.dex", report.dexFiles.single().name)
        assertEquals(DexTotals(2, 1, 1, 2, 4), report.dexTotals)
    }

    @Test
    fun optionalEstimatesMatchMaximumCompressionZip() = runTest {
        val report = LocalApk(file).analyzeApk(AnalysisOptions(estimateEntryDownloadSizes = true))
        assertTrue(report.warnings.isEmpty(), report.warnings.toString())
        val entries = report.entries.associateBy { it.path }
        ZipOutputStream(ByteArrayOutputStream()).use { out ->
            out.setLevel(Deflater.BEST_COMPRESSION)
            ZipFile(file).use { apk ->
                for (entry in apk.entries().asSequence()) {
                    val target = ZipEntry(entry.name)
                    out.putNextEntry(target)
                    apk.getInputStream(entry).use { it.copyTo(out) }
                    out.closeEntry()
                    assertEquals(target.compressedSize, entries.getValue(entry.name).downloadSizeEstimateBytes)
                }
            }
        }
        val libraries = entries.values.filter { !it.isDirectory && it.path.startsWith("lib/") }
        assertEquals(libraries.sumOf { it.downloadSizeEstimateBytes!! }, entries.getValue("lib").downloadSizeEstimateBytes)
    }
}
