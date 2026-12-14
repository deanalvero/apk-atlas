@file:OptIn(kotlin.js.ExperimentalWasmJsInterop::class)

package io.github.deanalvero.apkatlas

import kotlinx.coroutines.await
import org.khronos.webgl.Uint8Array
import org.khronos.webgl.get
import org.khronos.webgl.set
import kotlin.js.Promise

private external interface BrowserStream : JsAny {
    val writable: BrowserSink
}

private external interface BrowserSink : JsAny {
    fun getWriter(): BrowserWriter
}

private external interface BrowserWriter : JsAny {
    fun write(chunk: Uint8Array): Promise<JsAny?>
    fun close(): Promise<JsAny?>
}

private fun openStream(inflate: Boolean): BrowserStream? = js("""
    (function () {
        try {
            return inflate ? new DecompressionStream('deflate-raw')
                           : new CompressionStream('deflate-raw');
        } catch (e) { return null; }
    })()
""")

private fun drain(stream: BrowserStream, consume: (Uint8Array) -> Unit): Promise<JsBoolean> =
    js("stream.readable.pipeTo(new WritableStream({ write: consume })).then(() => true, () => false)")

private fun succeeded(operation: Promise<JsAny?>): Promise<JsBoolean> =
    js("operation.then(() => true, () => false)")

private fun abort(writer: BrowserWriter): Unit =
    js("writer.abort().catch(() => {})")

internal actual fun rawCodec(destination: ByteArray?): RawCodec = object : RawCodec(destination) {
    private val stream = openStream(inflate = destination != null)
        ?: throw InvalidApkException("This browser lacks raw DEFLATE support.")
    private val writer = stream.writable.getWriter()
    private var closed = false
    private val drained = drain(stream) { chunk ->
        if (!closed) {
            accept(chunk.length) { bytes, start ->
                for (index in 0 until chunk.length) bytes[start + index] = chunk[index]
            }
        }
    }

    override suspend fun push(input: ByteArray, last: Boolean) {
        check(!closed)
        val chunk = Uint8Array(input.size)
        for (index in input.indices) chunk[index] = input[index]
        checkApk(succeeded(writer.write(chunk)).await().toBoolean(), "Invalid DEFLATE data.")
        if (last) {
            checkApk(succeeded(writer.close()).await().toBoolean(), "Truncated DEFLATE data.")
            checkApk(drained.await().toBoolean(), "Could not process DEFLATE output.")
            closed = true
        }
    }

    override fun close() {
        if (!closed) {
            closed = true
            abort(writer)
        }
    }
}
