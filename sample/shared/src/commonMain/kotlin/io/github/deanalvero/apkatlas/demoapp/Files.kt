package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.runtime.Composable
import io.github.deanalvero.apkatlas.AnalysisOptions
import io.github.deanalvero.apkatlas.ApkAtlas
import io.github.deanalvero.apkatlas.ApkReport
import io.github.deanalvero.apkatlas.ApkSource

internal enum class ReportFormat(val extension: String, val mimeType: String) {
    JSON("json", "application/json"),
    HTML("html", "text/html"),
}

internal typealias ReadApk<T> = suspend (Long, ApkSource) -> T

internal interface ApkFile {
    val name: String
    suspend fun <T> withApk(block: ReadApk<T>): T
}

internal suspend fun ApkFile.analyzeApk(options: AnalysisOptions = AnalysisOptions()): ApkReport =
    withApk { size, source -> ApkAtlas.analyze(name, size, options, source) }

internal enum class ImportKind { APK, MAPPING }

internal interface FileDialogs {
    suspend fun openFile(kind: ImportKind): ApkFile?

    suspend fun saveReport(name: String, format: ReportFormat, bytes: ByteArray): Boolean
}

@Composable
internal expect fun rememberFileDialogs(): FileDialogs
