package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.runtime.Composable
import io.github.deanalvero.apkatlas.ApkAtlas
import io.github.deanalvero.apkatlas.ApkReport
import io.github.deanalvero.apkatlas.ApkSource

internal typealias ReadApk<T> = suspend (Long, ApkSource) -> T

internal interface ApkFile {
    val name: String
    suspend fun <T> withApk(block: ReadApk<T>): T
}

internal suspend fun ApkFile.inspectArchive(): ApkReport =
    withApk { size, source -> ApkAtlas.inspectArchive(name, size, source) }

internal interface FileDialogs {
    suspend fun openApk(): ApkFile?
    suspend fun saveJson(name: String, bytes: ByteArray): Boolean
}

@Composable
internal expect fun rememberFileDialogs(): FileDialogs
