package io.github.deanalvero.apkatlas.demoapp

import io.github.deanalvero.apkatlas.*
import kotlinx.coroutines.test.runTest
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import kotlin.test.*

class InspectionIntegrationTest {
    private val file = File("src/commonMain/composeResources/files/summit.apk")

    @Test
    fun readsResourcesAndAliasesFromAapt2() = runTest {
        val report = ApkAtlas.analyze(file.name, file.readBytes())
        assertTrue(report.warnings.isEmpty(), report.warnings.toString())
        val info = assertNotNull(report.manifest)
        assertEquals("Summit", info.label)
        val entries = report.resources
        assertEquals(11, entries.size)
        val label = entries.single { it.name == "app_name" }
        assertEquals("@${label.id}", info.rawLabel)
        assertContains(info.xml, "@${label.id}")
        assertEquals(label.id, entries.single { it.name == "title" }.reference)
        assertEquals("Randonnées à proximité", entries.single { it.configuration == "fr" }.value)
        assertEquals("#ff6544d8", entries.single { it.type == "color" }.value)
        assertContains(entries.single { it.type == "array" }.value, "Moderate")
        val second = info.copy(requestedPermissions = listOf("android.permission.CAMERA"))
        val diff = ApkAtlas.compare(report, report.copy(manifest = second))
        assertEquals(second.requestedPermissions, diff.permissionsAdded)
        assertEquals(info.requestedPermissions.sorted(), diff.permissionsRemoved)
    }

    @Test
    fun inspectsBothDexFilesAndFiltersReferences() = runTest {
        val report = ApkAtlas.analyze(file.name, file.readBytes())
        val classes = report.dexClasses
        val activity = classes.single { it.name.endsWith(".MainActivity") }
        assertEquals("android.app.Activity", activity.superClass)
        val create = activity.methods.single { it.signature == "onCreate(android.os.Bundle): void" }
        assertEquals("virtual", create.dispatch)
        assertTrue(create.instructionBytes > 0)
        assertEquals(2, report.dexPackages.sumOf { it.classes })
        assertEquals(10, report.dexPackages.sumOf { it.referencedMethods })
        assertEquals(4, report.dexPackages.sumOf { it.definedMethods })
        val filter = DexFilter("ASCENT", "classes2.dex", false, null)
        assertTrue(classes[filter.apply(classes).classes.single()].name.endsWith(".Trail"))
        assertTrue(filter.copy(dex = "classes.dex").apply(classes).classes.isEmpty())
        assertTrue(filter.copy(text = "java.lang.Math").apply(classes).classes.isEmpty())
        assertTrue(filter.copy(text = "java.lang.Math", references = true).apply(classes).classes.isNotEmpty())
        val summary = ApkAtlas.analyze(file.name, file.readBytes(), AnalysisOptions(indexDexSymbols = false))
        assertTrue(summary.dexClasses.isEmpty())
        assertEquals(report.dexTotals, summary.dexTotals)
        val html = report.toHtml()
        assertContains(html, "onCreate(android.os.Bundle)")
        assertContains(html, "Randonnées")
    }

    @Test
    fun malformedStringIdKeepsDexSummaryAndSecondFile() = runTest {
        val output = ByteArrayOutputStream()
        ZipOutputStream(output).use { out ->
            ZipFile(file).use { input ->
                for (path in listOf("AndroidManifest.xml", "classes.dex", "classes2.dex")) {
                    val bytes = input.getInputStream(input.getEntry(path)).use { it.readBytes() }
                    if (path == "classes.dex") {
                        val types = java.nio.ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt(68)
                        bytes.fill(127, types, types + 4)
                        val methods = java.nio.ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt(92)
                        bytes.fill(127, methods + 4, methods + 8)
                    }
                    out.putNextEntry(ZipEntry(path))
                    out.write(bytes)
                    out.closeEntry()
                }
            }
        }
        val report = ApkAtlas.analyze("partial.apk", output.toByteArray())
        assertEquals("classes.dex symbols", report.warnings.single().path)
        assertEquals(2, report.dexTotals.filesAnalyzed)
        assertEquals(setOf("classes2.dex"), report.dexClasses.map { it.dex }.toSet())
    }
}
