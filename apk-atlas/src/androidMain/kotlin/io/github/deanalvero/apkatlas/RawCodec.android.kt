package io.github.deanalvero.apkatlas


import java.util.zip.DataFormatException
import java.util.zip.Deflater
import java.util.zip.Inflater

internal actual fun rawCodec(destination: ByteArray?): RawCodec = object : RawCodec(destination) {
    private val inflater = if (destination != null) Inflater(true) else null
    private val deflater = if (destination == null) Deflater(Deflater.BEST_COMPRESSION, true) else null
    private val output = ByteArray(64 * 1024)

    override suspend fun push(input: ByteArray, last: Boolean) {
        if (inflater != null) {
            inflater.setInput(input)
            while (!inflater.finished() && (!inflater.needsInput() || last)) {
                val length = try {
                    inflater.inflate(output)
                } catch (_: DataFormatException) {
                    throw InvalidApkException("Invalid DEFLATE data.")
                }
                if (length == 0) break
                accept(length) { bytes, start -> output.copyInto(bytes, start, 0, length) }
            }
            checkApk(inflater.finished() == last && inflater.remaining == 0, "Invalid DEFLATE length.")
        } else {
            val compressor = checkNotNull(deflater)
            compressor.setInput(input)
            if (last) compressor.finish()
            while (!compressor.finished() && (last || !compressor.needsInput())) {
                val length = compressor.deflate(output)
                checkApk(length > 0 || compressor.needsInput() || compressor.finished())
                accept(length) { _, _ -> }
            }
        }
    }

    override fun close() {
        inflater?.end()
        deflater?.end()
    }
}
