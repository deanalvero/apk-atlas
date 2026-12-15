package io.github.deanalvero.apkatlas.demoapp

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import apkatlas.sample.shared.generated.resources.Res
import io.github.deanalvero.apkatlas.AnalysisOptions
import io.github.deanalvero.apkatlas.AnalysisProgress
import io.github.deanalvero.apkatlas.ApkAtlas
import io.github.deanalvero.apkatlas.ApkComparison
import io.github.deanalvero.apkatlas.ApkReport
import io.github.deanalvero.apkatlas.ApkSource
import io.github.deanalvero.apkatlas.DexBytecode
import io.github.deanalvero.apkatlas.DexTarget
import io.github.deanalvero.apkatlas.DexUsages
import io.github.deanalvero.apkatlas.FilePreview
import io.github.deanalvero.apkatlas.InvalidApkException
import io.github.deanalvero.apkatlas.MAX_MAPPING_BYTES
import io.github.deanalvero.apkatlas.SecurityOptions
import io.github.deanalvero.apkatlas.SecurityProgress
import io.github.deanalvero.apkatlas.SecurityReport
import io.github.deanalvero.apkatlas.analyzeSecurity
import io.github.deanalvero.apkatlas.compare
import io.github.deanalvero.apkatlas.disassemble
import io.github.deanalvero.apkatlas.findUsages
import io.github.deanalvero.apkatlas.preview
import io.github.deanalvero.apkatlas.toHtml
import io.github.deanalvero.apkatlas.withMapping
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class Operation { Picking, Reading, Inspecting, Mapping, Previewing, Reviewing, Exporting }

internal sealed interface DexAction {
    data class Open(val target: DexTarget, val offset: Int? = null) : DexAction
    data class Find(val target: DexTarget) : DexAction
    data object LoadMapping : DexAction
    data object ClearMapping : DexAction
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
    val reviewInspection: InspectionState = InspectionState(),
    val security: SecurityReport? = null,
    val reviewProgress: SecurityProgress? = null,
    val attemptedReview: Boolean = false,
    val broadReferences: Boolean = false,
    val archive: ArchiveIndex? = null,
    val mappedReport: ApkReport? = null,
    val preview: FilePreview? = null,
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
        val file = if (sample) null else dialogs.openFile(ImportKind.APK) ?: return@runOperation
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
            mutableState.update { ExplorerState(archive = index, operation = it.operation) }
        }
    }

    private suspend fun <T : Any> readBaseline(block: ReadApk<T>): T = withContext(Dispatchers.Default) {
        baselineFile?.withApk(block) ?: run {
            val bytes = Res.readBytes("files/summit.apk")
            block(bytes.size.toLong(), ApkSource { offset, length ->
                bytes.copyOfRange(offset.toInt(), offset.toInt() + length)
            })
        }
    }

    fun preview(path: String?) {
        if (path == null) {
            mutableState.update { it.copy(preview = null) }
            return
        }
        runOperation(Operation.Previewing) {
            val report = state.value.archive?.report ?: return@runOperation
            val result = readBaseline { size, source -> report.preview(path, size, source) }
            mutableState.update { it.copy(preview = result) }
        }
    }

    fun review(broad: Boolean) = runOperation(Operation.Reviewing) {
        val snapshot = state.value
        val report = snapshot.archive?.report ?: return@runOperation
        mutableState.update { it.copy(attemptedReview = true) }
        val options = SecurityOptions(includeBroadReferences = broad) { progress ->
            mutableState.update { it.copy(reviewProgress = progress) }
        }
        val result = readBaseline { size, source -> report.analyzeSecurity(size, options, source) }
        val mapped = snapshot.mappedReport?.let { current ->
            withContext(Dispatchers.Default) { current.copy(security = result.withNames(current.dexClasses)) }
        }
        mutableState.update { it.copy(security = result, mappedReport = mapped, broadReferences = broad) }
    }

    private fun loadMapping() = runOperation(Operation.Picking) {
        val report = state.value.archive?.report ?: return@runOperation
        val file = dialogs.openFile(ImportKind.MAPPING) ?: return@runOperation
        mutableState.update { it.copy(operation = Operation.Mapping) }
        val mapped = withContext(Dispatchers.Default) {
            val bytes = file.withApk { size, source ->
                if (size !in 1L..MAX_MAPPING_BYTES.toLong()) {
                    throw InvalidApkException("Choose a mapping file of up to 32 MiB.")
                }
                source.read(0, size.toInt())
            }
            report.copy(security = state.value.security).withMapping(file.name, bytes)
        }
        mutableState.update { it.copy(mappedReport = mapped) }
    }

    fun inspect(action: DexAction) = inspectMember(action, reviewing = false)

    fun inspectReview(action: DexAction) = inspectMember(action, reviewing = true)

    private fun inspectMember(action: DexAction, reviewing: Boolean) {
        fun update(change: (InspectionState) -> InspectionState) {
            mutableState.update {
                if (reviewing) it.copy(reviewInspection = change(it.reviewInspection))
                else it.copy(inspection = change(it.inspection))
            }
        }
        val report = state.value.archive?.report ?: return
        when (action) {
            DexAction.Back -> update { it.back() }
            DexAction.LoadMapping -> loadMapping()
            DexAction.ClearMapping -> mutableState.update { it.copy(mappedReport = null) }
            is DexAction.Open -> runOperation(Operation.Inspecting) {
                val code = readBaseline { size, source -> report.disassemble(action.target, size, source) }
                update { it.copy(code = code, offset = action.offset) }
            }
            is DexAction.Find -> runOperation(Operation.Inspecting) {
                val usages = readBaseline { size, source -> report.findUsages(action.target, size, source) }
                update { InspectionState(usages = usages) }
            }
        }
    }

    fun export(format: ReportFormat) = runOperation(Operation.Exporting) {
        val snapshot = state.value
        val report = (snapshot.mappedReport ?: snapshot.archive?.report)?.copy(
            comparison = snapshot.comparison,
            security = snapshot.mappedReport?.security ?: snapshot.security,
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
                val message = when {
                    initial == Operation.Exporting -> "Couldn’t save the report. Try another location."
                    state.value.operation == Operation.Mapping -> "Couldn’t load this mapping file."
                    else -> "Couldn’t read this file. Check file access and try again."
                }
                mutableState.update { it.copy(message = message) }
            } finally {
                operation = null
                mutableState.update { it.copy(operation = null, progress = null, reviewProgress = null) }
            }
        }
    }
}
