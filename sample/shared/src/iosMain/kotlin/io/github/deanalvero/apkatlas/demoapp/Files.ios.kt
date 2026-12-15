@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class, kotlin.experimental.ExperimentalNativeApi::class)

package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.uikit.LocalUIViewController
import io.github.deanalvero.apkatlas.ApkSource
import kotlin.native.ref.WeakReference
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSURL
import platform.Foundation.NSUUID
import platform.UIKit.UIDocumentPickerDelegateProtocol
import platform.UIKit.UIDocumentPickerViewController
import platform.UIKit.UIModalPresentationFullScreen
import platform.UIKit.UIViewController
import platform.UniformTypeIdentifiers.UTTypeData
import platform.UniformTypeIdentifiers.UTTypePlainText
import platform.darwin.NSObject
import platform.posix.SEEK_END
import platform.posix.SEEK_SET
import platform.posix.fclose
import platform.posix.fopen
import platform.posix.fread
import platform.posix.fseek
import platform.posix.ftell
import platform.posix.fwrite

@Composable
internal actual fun rememberFileDialogs(): FileDialogs {
    val host = LocalUIViewController.current
    return remember(host) { IosDialogs(host) }
}

private class PickerDelegate : NSObject(), UIDocumentPickerDelegateProtocol {
    val result = CompletableDeferred<NSURL?>()

    override fun documentPicker(controller: UIDocumentPickerViewController, didPickDocumentsAtURLs: List<*>) {
        result.complete(didPickDocumentsAtURLs.firstOrNull() as? NSURL)
    }

    override fun documentPickerWasCancelled(controller: UIDocumentPickerViewController) {
        result.complete(null)
    }
}

private class IosDialogs(host: UIViewController) : FileDialogs {
    private val presenter = WeakReference(host)

    private suspend fun present(picker: UIDocumentPickerViewController): NSURL? {
        val host = checkNotNull(presenter.get())
        check(host.presentedViewController == null)
        val delegate = PickerDelegate()
        picker.delegate = delegate
        picker.modalPresentationStyle = UIModalPresentationFullScreen
        host.presentViewController(picker, animated = true, completion = null)
        return try {
            delegate.result.await()
        } finally {
            if (!delegate.result.isCompleted) picker.dismissViewControllerAnimated(false, null)
            picker.delegate = null
        }
    }

    override suspend fun openFile(kind: ImportKind): ApkFile? {
        val type = if (kind == ImportKind.APK) UTTypeData else UTTypePlainText
        val picker = UIDocumentPickerViewController(forOpeningContentTypes = listOf(type), asCopy = false)
        return present(picker)?.let(::IosApk)
    }

    override suspend fun saveReport(name: String, format: ReportFormat, bytes: ByteArray): Boolean {
        val folder = NSTemporaryDirectory() + "/atlas-" + NSUUID().UUIDString
        val path = "$folder/$name"
        try {
            withContext(Dispatchers.IO) {
                check(NSFileManager.defaultManager.createDirectoryAtPath(folder, false, null, null))
                val output = checkNotNull(fopen(path, "wb"))
                try {
                    if (bytes.isNotEmpty()) bytes.usePinned {
                        val length = bytes.size.toULong()
                        check(fwrite(it.addressOf(0), 1uL, length, output) == length)
                    }
                } finally {
                    check(fclose(output) == 0)
                }
            }
            val url = NSURL.fileURLWithPath(path)
            return present(UIDocumentPickerViewController(forExportingURLs = listOf(url), asCopy = true)) != null
        } finally {
            withContext(NonCancellable + Dispatchers.IO) {
                NSFileManager.defaultManager.removeItemAtPath(folder, null)
            }
        }
    }
}

private class IosApk(private val url: NSURL) : ApkFile {
    override val name: String get() = url.lastPathComponent ?: "archive.apk"

    override suspend fun <T> withApk(block: ReadApk<T>): T = withContext(Dispatchers.IO) {
        val scoped = url.startAccessingSecurityScopedResource()
        try {
            val input = checkNotNull(fopen(checkNotNull(url.path), "rb"))
            try {
                check(fseek(input, 0, SEEK_END) == 0)
                val size = ftell(input)
                check(size >= 0)
                block(size, ApkSource { offset, length ->
                    check(fseek(input, offset, SEEK_SET) == 0)
                    ByteArray(length).apply {
                        if (length > 0) usePinned {
                            check(fread(it.addressOf(0), 1uL, length.toULong(), input) == length.toULong())
                        }
                    }
                })
            } finally {
                fclose(input)
            }
        } finally {
            if (scoped) url.stopAccessingSecurityScopedResource()
        }
    }
}
