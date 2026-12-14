@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.github.deanalvero.apkatlas

import kotlinx.cinterop.*
import platform.posix.memset
import platform.zlib.*

internal actual fun rawCodec(destination: ByteArray?): RawCodec = object : RawCodec(destination) {
    private val stream = nativeHeap.alloc<z_stream>()
    private val output = ByteArray(64 * 1024)
    private val reading = destination != null

    init {
        val size = sizeOf<z_stream>()
        memset(stream.ptr, 0, size.toULong())
        val status = if (reading) {
            inflateInit2_(stream.ptr, -15, zlibVersion(), size.toInt())
        } else {
            deflateInit2_(stream.ptr, 9, 8, -15, 8, 0, zlibVersion(), size.toInt())
        }
        if (status != Z_OK) {
            nativeHeap.free(stream.ptr)
            throw InvalidApkException("Could not initialize zlib.")
        }
    }

    override suspend fun push(input: ByteArray, last: Boolean) {
        input.usePinned { source ->
            output.usePinned { buffer ->
                stream.next_in = source.addressOf(0).reinterpret()
                stream.avail_in = input.size.toUInt()
                do {
                    stream.next_out = buffer.addressOf(0).reinterpret()
                    stream.avail_out = output.size.toUInt()
                    val before = stream.avail_in
                    val status = if (reading) inflate(stream.ptr, Z_NO_FLUSH)
                    else deflate(stream.ptr, if (last) Z_FINISH else Z_NO_FLUSH)
                    val n = output.size - stream.avail_out.toInt()
                    accept(n) { bytes, start -> output.copyInto(bytes, start, 0, n) }
                    if (status == Z_STREAM_END) {
                        checkApk(last && stream.avail_in == 0u, "Unexpected DEFLATE stream end.")
                        return
                    }
                    checkApk(status == Z_OK && (n > 0 || stream.avail_in < before), "Invalid DEFLATE data.")
                } while (last || stream.avail_in != 0u)
            }
        }
    }

    override fun close() {
        if (reading) inflateEnd(stream.ptr) else deflateEnd(stream.ptr)
        nativeHeap.free(stream.ptr)
    }
}
