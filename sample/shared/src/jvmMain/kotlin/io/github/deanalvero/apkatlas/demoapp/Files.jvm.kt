package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.runtime.Composable
import io.github.deanalvero.apkatlas.ApkSource
import java.awt.KeyboardFocusManager
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import javax.swing.JFileChooser
import javax.swing.JOptionPane
import javax.swing.filechooser.FileNameExtensionFilter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal class LocalApk(private val file: File) : ApkFile {
    override val name: String get() = file.name

    override suspend fun <T> withApk(block: ReadApk<T>): T = withContext(Dispatchers.IO) {
        RandomAccessFile(file, "r").use { input ->
            block(input.length(), ApkSource { offset, length ->
                input.seek(offset)
                ByteArray(length).also { input.readFully(it) }
            })
        }
    }
}

@Composable
internal actual fun rememberFileDialogs(): FileDialogs = DesktopDialogs

private object DesktopDialogs : FileDialogs {
    private val owner get() = KeyboardFocusManager.getCurrentKeyboardFocusManager().activeWindow

    override suspend fun openFile(kind: ImportKind): ApkFile? = withContext(Dispatchers.Main) {
        val chooser = JFileChooser().apply {
            dialogTitle = if (kind == ImportKind.APK) "Import APK" else "Load R8 or ProGuard mapping"
            fileFilter = when (kind) {
                ImportKind.APK -> FileNameExtensionFilter("Android packages (*.apk)", "apk")
                ImportKind.MAPPING -> FileNameExtensionFilter("Mapping files (*.txt, *.map)", "txt", "map")
            }
        }
        if (chooser.showOpenDialog(owner) == JFileChooser.APPROVE_OPTION) LocalApk(chooser.selectedFile) else null
    }

    override suspend fun saveReport(name: String, format: ReportFormat, bytes: ByteArray): Boolean {
        val destination = withContext(Dispatchers.Main) {
            val chooser = JFileChooser().apply {
                dialogTitle = "Export report"
                selectedFile = File(name)
                fileFilter = FileNameExtensionFilter("$format report", format.extension)
            }
            if (chooser.showSaveDialog(owner) != JFileChooser.APPROVE_OPTION) return@withContext null
            val target = chooser.selectedFile.withExtension(format)
            if (target.exists()) {
                val answer = JOptionPane.showConfirmDialog(
                    owner, "Replace ${target.name}?", "Export report",
                    JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE,
                )
                if (answer != JOptionPane.YES_OPTION) return@withContext null
            }
            target
        } ?: return false
        writeReport(destination, bytes)
        return true
    }
}

internal fun File.withExtension(format: ReportFormat): File =
    if (extension.equals(format.extension, ignoreCase = true)) this else File(parentFile, "$name.${format.extension}")

internal suspend fun writeReport(destination: File, bytes: ByteArray) = withContext(Dispatchers.IO) {
    val target = destination.toPath().toAbsolutePath()
    val temp = Files.createTempFile(target.parent, ".atlas-", ".tmp")
    try {
        Files.write(temp, bytes)
        Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING)
    } finally {
        Files.deleteIfExists(temp)
    }
    Unit
}
