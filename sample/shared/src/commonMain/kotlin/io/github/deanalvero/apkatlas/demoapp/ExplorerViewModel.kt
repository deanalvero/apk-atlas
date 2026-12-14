package io.github.deanalvero.apkatlas.demoapp

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import apkatlas.sample.shared.generated.resources.Res
import io.github.deanalvero.apkatlas.AnalysisOptions
import io.github.deanalvero.apkatlas.AnalysisProgress
import io.github.deanalvero.apkatlas.ApkAtlas
import io.github.deanalvero.apkatlas.ApkComparison
import io.github.deanalvero.apkatlas.ApkSource
import io.github.deanalvero.apkatlas.DexBytecode
import io.github.deanalvero.apkatlas.DexTarget
import io.github.deanalvero.apkatlas.DexUsages
import io.github.deanalvero.apkatlas.InvalidApkException
import io.github.deanalvero.apkatlas.compare
import io.github.deanalvero.apkatlas.disassemble
import io.github.deanalvero.apkatlas.findUsages
import io.github.deanalvero.apkatlas.toHtml
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class Operation { Picking, Reading, Inspecting, Exporting }

internal sealed interface DexAction {
    data class Open(val target: DexTarget, val offset: Int? = null) : DexAction
    data class Find(val target: DexTarget) : DexAction
    data object Back : DexAction
}

internal data class InspectionState(
    val code: DexBytecode? = null,
    val offset: Int? = null,
    val usages: DexUsages? = null,
) {
    fun back() = if (code != null) copy(code = null, offset = null) else InspectionState()
}

internal data class ExplorerState(
    val inspection: InspectionState = InspectionState(),
    val archive: ArchiveIndex? = null,
    val comparison: ApkComparison? = null,
    val operation: Operation? = null,
    val progress: AnalysisProgress? = null,
    val message: String? = null,
)

internal class ExplorerViewModel(private val dialogs: FileDialogs) : ViewModel() {
    private val mutableState = MutableStateFlow(ExplorerState())
    val state = mutableState.asStateFlow()
    private var operation: Job? = null
    private var baselineFile: ApkFile? = null

    fun open(sample: Boolean, perFile: Boolean) = analyze(sample, perFile, comparing = false)

    fun compare(sample: Boolean) = analyze(sample, perFile = false, comparing = true)

    fun clearComparison() = mutableState.update { it.copy(comparison = null) }

    private fun analyze(sample: Boolean, perFile: Boolean, comparing: Boolean) = runOperation(Operation.Picking) {
        val baseline = if (comparing) state.value.archive?.report ?: return@runOperation else null
        val file = if (sample) null else dialogs.openApk() ?: return@runOperation
        mutableState.update { it.copy(operation = Operation.Reading) }
        val options = AnalysisOptions(
            estimateEntryDownloadSizes = perFile,
            indexDexSymbols = !comparing,
        ) { progress -> mutableState.update { it.copy(progress = progress) } }
        val report = withContext(Dispatchers.Default) {
            file?.analyzeApk(options) ?: ApkAtlas.analyze("summit.apk", Res.readBytes("files/summit.apk"), options)
        }
        if (baseline != null) {
            val diff = withContext(Dispatchers.Default) { ApkAtlas.compare(baseline, report) }
            mutableState.update { it.copy(comparison = diff) }
        } else {
            val index = withContext(Dispatchers.Default) { ArchiveIndex(report) }
            baselineFile = file
            mutableState.update { it.copy(archive = index, comparison = null, inspection = InspectionState()) }
        }
    }

    fun inspect(action: DexAction) {
        if (action == DexAction.Back) {
            mutableState.update { it.copy(inspection = it.inspection.back()) }
            return
        }
        runOperation(Operation.Inspecting) {
            val snapshot = state.value
            val report = snapshot.archive?.report ?: return@runOperation
            val file = baselineFile
            val read: ReadApk<InspectionState> = { size, source ->
                when (action) {
                    is DexAction.Open -> snapshot.inspection.copy(
                        code = report.disassemble(action.target, size, source),
                        offset = action.offset,
                    )
                    is DexAction.Find -> InspectionState(usages = report.findUsages(action.target, size, source))
                    DexAction.Back -> snapshot.inspection.back()
                }
            }
            val result = withContext(Dispatchers.Default) {
                file?.withApk(read) ?: run {
                    val bytes = Res.readBytes("files/summit.apk")
                    read(bytes.size.toLong(), ApkSource { offset, length ->
                        bytes.copyOfRange(offset.toInt(), offset.toInt() + length)
                    })
                }
            }
            mutableState.update { it.copy(inspection = result) }
        }
    }

    fun export(format: ReportFormat) = runOperation(Operation.Exporting) {
        val snapshot = state.value
        val report = snapshot.archive?.report?.copy(
            comparison = snapshot.comparison,
            bytecode = snapshot.inspection.code,
            usages = snapshot.inspection.usages,
        ) ?: return@runOperation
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
        if (state.value.operation == null) {
            baselineFile = null
            mutableState.value = ExplorerState()
        }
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
