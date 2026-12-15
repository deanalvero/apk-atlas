@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)

package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.runtime.Composable
import io.github.deanalvero.apkatlas.ApkSource
import kotlin.coroutines.resume
import kotlin.js.Promise
import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.await
import kotlinx.coroutines.suspendCancellableCoroutine
import org.khronos.webgl.ArrayBuffer
import org.khronos.webgl.Uint8Array
import org.khronos.webgl.get
import org.khronos.webgl.set
import org.w3c.dom.HTMLAnchorElement
import org.w3c.dom.HTMLInputElement
import org.w3c.dom.url.URL
import org.w3c.files.Blob
import org.w3c.files.File

private fun lengthOf(file: File): Double = js("file.size")

private fun readRange(file: File, start: Double, end: Double): Promise<ArrayBuffer?> =
    js("file.slice(start, end).arrayBuffer().catch(() => null)")

private fun reportBlob(bytes: Uint8Array, mime: String): Blob =
    js("new Blob([bytes], { type: mime })")

private class BrowserApk(private val file: File) : ApkFile {
    override val name: String get() = file.name

    override suspend fun <T> withApk(block: ReadApk<T>): T =
        block(lengthOf(file).toLong(), ApkSource { offset, length ->
            val buffer = checkNotNull(readRange(file, offset.toDouble(), (offset + length).toDouble()).await())
            val chunk = Uint8Array(buffer)
            ByteArray(chunk.length) { chunk[it] }
        })
}

@Composable
internal actual fun rememberFileDialogs(): FileDialogs = BrowserDialogs

private object BrowserDialogs : FileDialogs {
    override suspend fun openFile(kind: ImportKind): ApkFile? = suspendCancellableCoroutine { continuation ->
        val input = document.createElement("input") as HTMLInputElement
        input.type = "file"
        input.accept = when (kind) {
            ImportKind.APK -> ".apk,application/vnd.android.package-archive"
            ImportKind.MAPPING -> ".txt,.map,text/plain"
        }
        input.hidden = true
        fun finish(selection: File?) {
            input.remove()
            if (continuation.isActive) continuation.resume(selection?.let(::BrowserApk))
        }
        input.addEventListener("change", { finish(input.files?.item(0)) })
        input.addEventListener("cancel", { finish(null) })
        document.body?.appendChild(input)
        continuation.invokeOnCancellation { input.remove() }
        input.click()
    }

    override suspend fun saveReport(name: String, format: ReportFormat, bytes: ByteArray): Boolean {
        val data = Uint8Array(bytes.size)
        for (i in bytes.indices) data[i] = bytes[i]
        val url = URL.createObjectURL(reportBlob(data, format.mimeType))
        val anchor = document.createElement("a") as HTMLAnchorElement
        try {
            anchor.href = url
            anchor.download = name
            anchor.hidden = true
            document.body?.appendChild(anchor)
            anchor.click()
        } finally {
            anchor.remove()
            window.setTimeout({
                URL.revokeObjectURL(url)
                null
            }, 30_000)
        }
        return true
    }
}
