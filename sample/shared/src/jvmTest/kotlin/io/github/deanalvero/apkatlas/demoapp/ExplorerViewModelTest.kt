package io.github.deanalvero.apkatlas.demoapp

import io.github.deanalvero.apkatlas.toHtml
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class ExplorerViewModelTest {
    private val summit = LocalApk(File("src/commonMain/composeResources/files/summit.apk"))

    private class Dialogs : FileDialogs {
        var selection: ApkFile? = null
        var accept = true
        var fail = false
        var saved: Pair<String, ByteArray>? = null

        override suspend fun openFile(kind: ImportKind) = selection

        override suspend fun saveReport(name: String, format: ReportFormat, bytes: ByteArray): Boolean {
            if (fail) error("Write failed")
            if (accept) saved = name to bytes
            return accept
        }
    }

    @Test
    fun cancelledPickersPreserveTheBaselineAndComparison() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            val dialogs = Dialogs()
            val model = ExplorerViewModel(dialogs)
            suspend fun idle() = model.state.first { it.operation == null }
            dialogs.selection = summit
            model.open(sample = false, perFile = false)
            runCurrent()
            val original = checkNotNull(idle().archive)
            model.compare(sample = false)
            runCurrent()
            val comparison = checkNotNull(idle().comparison)
            dialogs.selection = null
            model.compare(sample = false)
            runCurrent()
            assertSame(comparison, idle().comparison)
            model.open(sample = false, perFile = true)
            runCurrent()
            assertSame(original, idle().archive)
            assertSame(comparison, idle().comparison)
            dialogs.selection = LocalApk(File("build.gradle.kts"))
            model.open(sample = false, perFile = false)
            runCurrent()
            assertTrue(!idle().message.isNullOrBlank())
            assertSame(original, idle().archive)
            dialogs.accept = false
            model.export(ReportFormat.JSON)
            runCurrent()
            assertNull(idle().message)
            assertNull(dialogs.saved)
            dialogs.fail = true
            model.export(ReportFormat.HTML)
            runCurrent()
            assertTrue(idle().message.orEmpty().contains("save"))
            assertSame(original, idle().archive)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun reportNamesAndBytesSurviveExportAndReplacement() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val folder = Files.createTempDirectory("atlas-test").toFile()
        try {
            val dialogs = Dialogs().apply { selection = summit }
            val model = ExplorerViewModel(dialogs)
            model.open(sample = false, perFile = false)
            runCurrent()
            val report = checkNotNull(model.state.first { it.operation == null }.archive).report
            for (format in ReportFormat.entries) {
                model.export(format)
                runCurrent()
                model.state.first { it.operation == null }
                val (name, bytes) = checkNotNull(dialogs.saved)
                assertEquals("summit-atlas.${format.extension}", name)
                val expected = if (format == ReportFormat.JSON) report.toJson() else report.toHtml()
                assertContentEquals(expected.encodeToByteArray(), bytes)
                val target = File(folder, "report").withExtension(format)
                assertEquals(target, target.withExtension(format))
                assertEquals("REPORT.${format.name}", File("REPORT.${format.name}").withExtension(format).name)
                target.writeBytes(ByteArray(bytes.size + 1))
                writeReport(target, bytes)
                assertContentEquals(bytes, target.readBytes())
                assertTrue(target.readText().contains(report.fileName))
            }
            assertEquals(2, folder.listFiles()?.size)
        } finally {
            Dispatchers.resetMain()
            folder.deleteRecursively()
        }
    }

    @Test
    fun shortReadClosesTheHandleAndAllowsReopening() = runTest {
        assertFailsWith<java.io.EOFException> {
            summit.withApk { size, source -> source.read(size - 1, 2) }
        }
        assertEquals("summit.apk", summit.analyzeApk().fileName)
    }

    @Test
    fun mappingsAndPreviewsFollowTheSelectedApk() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val mapping = Files.createTempFile("mapping", ".txt").toFile()
        try {
            val dialogs = Dialogs().apply { selection = summit }
            val model = ExplorerViewModel(dialogs)
            suspend fun idle(): ExplorerState {
                runCurrent()
                return model.state.first { it.operation == null }
            }
            model.open(sample = false, perFile = false)
            val baseline = checkNotNull(idle().archive)
            model.preview("assets/about.txt")
            assertTrue(idle().preview?.text.orEmpty().contains("Summit"))
            model.preview(null)
            assertNull(idle().preview)
            mapping.writeText("demo.Hike -> io.github.deanalvero.apkatlas.fixture.Trail:")
            dialogs.selection = LocalApk(mapping)
            model.inspect(DexAction.LoadMapping)
            val mapped = checkNotNull(idle().mappedReport)
            assertSame(baseline, model.state.value.archive)
            dialogs.selection = null
            model.inspect(DexAction.LoadMapping)
            assertSame(mapped, idle().mappedReport)
            model.export(ReportFormat.HTML)
            idle()
            assertTrue(checkNotNull(dialogs.saved).second.decodeToString().contains("demo.Hike"))
            model.inspect(DexAction.ClearMapping)
            assertNull(idle().mappedReport)
            dialogs.selection = LocalApk(mapping)
            model.inspect(DexAction.LoadMapping)
            idle()
            dialogs.selection = summit
            model.open(sample = false, perFile = false)
            assertNull(idle().mappedReport)
        } finally {
            mapping.delete()
            Dispatchers.resetMain()
        }
    }

    @Test
    fun reviewCachesNamesExportsAndKeepsDexNavigationIndependent() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        val file = LocalApk(File("src/jvmTest/resources/security/review.apk"))
        val mapping = Files.createTempFile("review-mapping", ".txt").toFile()
        try {
            val dialogs = Dialogs().apply { selection = file }
            val model = ExplorerViewModel(dialogs)
            suspend fun idle(): ExplorerState {
                runCurrent()
                return model.state.first { it.operation == null }
            }
            model.open(sample = false, perFile = false)
            assertNull(idle().security)
            model.review(false)
            val result = checkNotNull(idle().security)
            val row = result.findings.single { it.api.endsWith(".putString") }
            model.inspectReview(DexAction.Open(checkNotNull(row.caller), row.offsets[1]))
            val inspected = idle()
            assertEquals(15, inspected.reviewInspection.offset)
            assertNull(inspected.inspection.code)
            model.inspectReview(DexAction.Back)
            assertNull(idle().reviewInspection.code)
            mapping.writeText("app.Review -> example.ReviewSample:")
            dialogs.selection = LocalApk(mapping)
            model.inspect(DexAction.LoadMapping)
            assertSame(result, idle().security)
            for (format in ReportFormat.entries) {
                model.export(format)
                idle()
                val text = checkNotNull(dialogs.saved).second.decodeToString()
                assertTrue(text.contains("app.Review") && text.contains(".putString"))
            }
            model.inspect(DexAction.ClearMapping)
            assertNull(idle().mappedReport)
            dialogs.selection = summit
            model.compare(sample = false)
            assertSame(result, idle().security)
            model.open(sample = false, perFile = false)
            assertNull(idle().security)
            assertTrue(!model.state.value.attemptedReview)
        } finally {
            mapping.delete()
            Dispatchers.resetMain()
        }
    }
}
