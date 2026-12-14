package io.github.deanalvero.apkatlas

internal abstract class RawCodec(protected val destination: ByteArray?) : AutoCloseable {
    var written: Long = 0
        private set

    protected fun accept(length: Int, copy: (ByteArray, Int) -> Unit) {
        destination?.let {
            checkApk(written + length <= it.size, "Inflated data exceeds its declared size.")
            copy(it, written.toInt())
        }
        written += length
    }

    abstract suspend fun push(input: ByteArray, last: Boolean)
}

internal expect fun rawCodec(destination: ByteArray?): RawCodec
