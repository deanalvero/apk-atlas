package io.github.deanalvero.apkatlas.demoapp

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import apkatlas.sample.shared.generated.resources.Res
import io.github.deanalvero.apkatlas.AnalysisOptions
import io.github.deanalvero.apkatlas.AnalysisProgress
import io.github.deanalvero.apkatlas.ApkAtlas
import io.github.deanalvero.apkatlas.InvalidApkException
import io.github.deanalvero.apkatlas.toHtml
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class Operation { Picking, Reading, Exporting }

internal data class ExplorerState(
    val archive: ArchiveIndex? = null,
    val operation: Operation? = null,
    val progress: AnalysisProgress? = null,
    val message: String? = null,
)

internal class ExplorerViewModel(private val dialogs: FileDialogs) : ViewModel() {
    private val mutableState = MutableStateFlow(ExplorerState())
    val state = mutableState.asStateFlow()
    private var operation: Job? = null

    fun open(sample: Boolean, perFile: Boolean) = runOperation(Operation.Picking) {
        val file = if (sample) null else dialogs.openApk() ?: return@runOperation
        mutableState.update { it.copy(operation = Operation.Reading) }
        val archive = withContext(Dispatchers.Default) {
            val options = AnalysisOptions(estimateEntryDownloadSizes = perFile) { progress ->
                mutableState.update { it.copy(progress = progress) }
            }
            val report = file?.analyzeApk(options)
                ?: ApkAtlas.analyze("summit.apk", Res.readBytes("files/summit.apk"), options)
            ArchiveIndex(report)
        }
        mutableState.update { it.copy(archive = archive) }
    }

    fun export(format: ReportFormat) = runOperation(Operation.Exporting) {
        val report = state.value.archive?.report ?: return@runOperation
        val base = report.fileName.substringBeforeLast('.').replace(Regex("[^a-zA-Z0-9_-]"), "_")
            .take(100).ifBlank { "apk" }
        val bytes = withContext(Dispatchers.Default) {
            when (format) {
                ReportFormat.JSON -> report.toJson()
                ReportFormat.HTML -> report.toHtml()
            }.encodeToByteArray()
        }
        mutableState.update { it.copy(operation = Operation.Picking) }
        if (dialogs.saveReport("$base-atlas.${format.extension}", format, bytes)) {
            mutableState.update { it.copy(message = "$format report exported") }
        }
    }

    fun cancel() = operation?.cancel()
    fun dismissMessage() = mutableState.update { it.copy(message = null) }
    fun close() {
        if (state.value.operation == null) mutableState.value = ExplorerState()
    }

    private fun runOperation(initial: Operation, action: suspend () -> Unit) {
        if (operation?.isActive == true) return
        operation = viewModelScope.launch {
            mutableState.update { it.copy(operation = initial, message = null) }
            try {
                action()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: InvalidApkException) {
                mutableState.update { it.copy(message = error.message) }
            } catch (_: Exception) {
                val message = if (initial == Operation.Exporting) "Couldn’t save the report. Try another location."
                else "Couldn’t read this APK. Check file access and try again."
                mutableState.update { it.copy(message = message) }
            } finally {
                operation = null
                mutableState.update { it.copy(operation = null, progress = null) }
            }
        }
    }
}
