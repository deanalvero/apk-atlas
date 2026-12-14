package io.github.deanalvero.apkatlas.demoapp

import kotlinx.coroutines.test.runTest
import java.io.File
import java.util.zip.ZipFile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class LocalFileTest {
    @Test
    fun realApkMatchesJavaZipDirectory() = runTest {
        val file = File("src/commonMain/composeResources/files/summit.apk")
        val report = LocalApk(file).inspectArchive()
        assertEquals(6, report.fileCount)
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
    }
}
