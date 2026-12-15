@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)

package io.github.deanalvero.apkatlas

import kotlinx.coroutines.await
import org.khronos.webgl.ArrayBuffer
import org.khronos.webgl.Uint8Array
import org.khronos.webgl.get
import org.khronos.webgl.set
import kotlin.js.Promise

private fun sha256(data: Uint8Array): Promise<ArrayBuffer?> =
    js("globalThis.crypto && globalThis.crypto.subtle ? crypto.subtle.digest('SHA-256', data).catch(() => null) : Promise.resolve(null)")

internal actual suspend fun certificateDigest(bytes: ByteArray): ByteArray? {
    val input = Uint8Array(bytes.size)
    for (i in bytes.indices) input[i] = bytes[i]
    val result = Uint8Array(sha256(input).await() ?: return null)
    return ByteArray(result.length) { result[it] }
}
