package io.github.deanalvero.apkatlas.demoapp

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.deanalvero.apkatlas.ApkSource
import io.github.deanalvero.apkatlas.InvalidApkException
import java.io.DataInputStream
import java.io.File
import java.io.FileInputStream
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

@Composable
internal actual fun rememberFileDialogs(): FileDialogs {
    val context = LocalContext.current.applicationContext
    val dialogs = viewModel { AndroidDialogs(context) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        dialogs.complete(if (it.resultCode == Activity.RESULT_OK) it.data?.data else null)
    }
    LaunchedEffect(dialogs) {
        for (intent in dialogs.requests) {
            try {
                launcher.launch(intent)
            } catch (error: RuntimeException) {
                dialogs.fail(error)
            }
        }
    }
    return dialogs
}

private class AndroidDialogs(private val context: Context) : ViewModel(), FileDialogs {
    val requests = Channel<Intent>(capacity = 1)
    private var pending: CompletableDeferred<Uri?>? = null

    fun complete(uri: Uri?) { pending?.complete(uri) }
    fun fail(error: Exception) { pending?.completeExceptionally(error) }

    private suspend fun select(intent: Intent): Uri? {
        check(pending == null)
        val result = CompletableDeferred<Uri?>()
        pending = result
        return try {
            requests.send(intent.addCategory(Intent.CATEGORY_OPENABLE))
            result.await()
        } finally {
            pending = null
        }
    }

    override suspend fun openFile(kind: ImportKind): ApkFile? {
        val uri = select(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            type = if (kind == ImportKind.APK) "*/*" else "text/*"
        }) ?: return null
        return withContext(Dispatchers.IO) {
            val name = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { if (it.moveToFirst()) it.getString(0) else null }
            AndroidApk(context, uri, name ?: if (kind == ImportKind.APK) "archive.apk" else "mapping.txt")
        }
    }

    override suspend fun saveReport(name: String, format: ReportFormat, bytes: ByteArray): Boolean {
        val uri = select(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            type = format.mimeType
            putExtra(Intent.EXTRA_TITLE, name)
        }) ?: return false
        withContext(Dispatchers.IO) {
            checkNotNull(context.contentResolver.openOutputStream(uri, "wt")).use { it.write(bytes) }
        }
        return true
    }
}

private class AndroidApk(
    private val context: Context,
    private val uri: Uri,
    override val name: String,
) : ApkFile {
    override suspend fun <T> withApk(block: ReadApk<T>): T = withContext(Dispatchers.IO) {
        val fd = checkNotNull(context.contentResolver.openFileDescriptor(uri, "r"))
        ParcelFileDescriptor.AutoCloseInputStream(fd).use { stream ->
            val size = fd.statSize
            if (size >= 0) return@use stream.inspect(size, block)

            val cache = File.createTempFile("atlas-", ".apk", context.cacheDir)
            try {
                cache.outputStream().use { output ->
                    val buffer = ByteArray(64 * 1024)
                    var copied = 0L
                    while (true) {
                        ensureActive()
                        val count = stream.read(buffer)
                        if (count == -1) break
                        copied += count
                        if (copied > 512L * 1024 * 1024) {
                            throw InvalidApkException("Stream exceeds 512 MiB. Open a local copy instead.")
                        }
                        output.write(buffer, 0, count)
                    }
                }
                cache.inputStream().use { it.inspect(cache.length(), block) }
            } finally {
                cache.delete()
            }
        }
    }
}

private suspend fun <T> FileInputStream.inspect(size: Long, block: ReadApk<T>): T {
    val input = DataInputStream(this)
    return block(size, ApkSource { offset, length ->
        channel.position(offset)
        ByteArray(length).also { input.readFully(it) }
    })
}
