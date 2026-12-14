package io.github.deanalvero.apkatlas.demoapp

import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain

@OptIn(ExperimentalCoroutinesApi::class)
class ExplorerViewModelTest {
    private class Dialogs : FileDialogs {
        var selection: ApkFile? = LocalApk(File("src/commonMain/composeResources/files/summit.apk"))
        var save: (String, ByteArray) -> Boolean = { _, _ -> false }

        override suspend fun openApk() = selection
        override suspend fun saveJson(name: String, bytes: ByteArray) = save(name, bytes)
    }

    @Test
    fun cancellationAndErrorsPreserveTheArchive() = runTest {
        Dispatchers.setMain(UnconfinedTestDispatcher(testScheduler))
        try {
            val dialogs = Dialogs()
            val model = ExplorerViewModel(dialogs)
            suspend fun idle() = model.state.first { it.operation == null }
            model.open()
            val original = checkNotNull(idle().archive)
            dialogs.selection = null
            model.open()
            assertSame(original, idle().archive)
            assertNull(idle().message)
            model.export()
            assertNull(idle().message)
            dialogs.selection = LocalApk(File("build.gradle.kts"))
            model.open()
            assertTrue(!idle().message.isNullOrBlank())
            assertSame(original, idle().archive)
            dialogs.save = { _, _ -> error("Disk full") }
            model.export()
            assertTrue(idle().message.orEmpty().contains("save"))
            assertSame(original, idle().archive)
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun exportWritesTheCompleteArchiveAndReplacesOldContents() = runTest {
        val folder = Files.createTempDirectory("atlas-test").toFile()
        Dispatchers.setMain(UnconfinedTestDispatcher(testScheduler))
        try {
            var saved: Pair<String, ByteArray>? = null
            val dialogs = Dialogs().apply {
                save = { name, bytes ->
                    saved = name to bytes
                    true
                }
            }
            val model = ExplorerViewModel(dialogs)
            model.open()
            val report = checkNotNull(model.state.first { it.operation == null }.archive).report
            model.export()
            model.state.first { it.operation == null }
            val (name, bytes) = checkNotNull(saved)
            assertEquals("summit-atlas.json", name)
            assertContentEquals(report.toJson().encodeToByteArray(), bytes)
            val target = File(folder, "report").withJsonExtension()
            assertEquals("report.json", target.name)
            assertEquals("REPORT.JSON", File("REPORT.JSON").withJsonExtension().name)
            target.writeBytes(ByteArray(bytes.size + 30))
            writeReport(target, bytes)
            assertContentEquals(bytes, target.readBytes())
            assertEquals(1, folder.listFiles()?.size)
        } finally {
            Dispatchers.resetMain()
            folder.deleteRecursively()
        }
    }
}
