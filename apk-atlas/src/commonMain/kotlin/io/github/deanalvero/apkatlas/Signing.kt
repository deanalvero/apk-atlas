package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield
import kotlinx.serialization.Serializable

@Serializable
data class SigningInfo(
    val jarSignatureFiles: List<String>,
    val blockBytes: Int,
    val signers: List<ApkSigner>,
)

@Serializable
data class ApkSigner(
    val scheme: String,
    val certificateSha256: String?,
    val minimumSdk: Long?,
    val maximumSdk: Long?,
)

internal expect suspend fun certificateDigest(bytes: ByteArray): ByteArray?

private fun validBlock(ok: Boolean) = checkApk(ok, "Malformed APK Signing Block.")

private class BlockReader(val data: ByteArray, var position: Int = 0, val end: Int = data.size) {
    val remaining get() = end - position

    fun uint(): Long {
        validBlock(remaining >= 4)
        val value = data.u32(position)
        position += 4
        return value
    }

    fun size64(): Int {
        val size = uint()
        validBlock(uint() == 0L && size <= Int.MAX_VALUE)
        return size.toInt()
    }

    fun slice(length: Int = uint().toInt()): BlockReader {
        validBlock(length in 0..remaining)
        val start = position
        position += length
        return BlockReader(data, start, position)
    }
}

internal suspend fun inspectSigning(entries: List<ArchiveEntry>, directory: Long, source: ApkSource): SigningInfo {
    val meta = entries.asSequence().filter { !it.isDirectory && it.parent.equals("META-INF", true) }
        .associateBy { it.name.uppercase() }
    val jar = meta.filterKeys { name ->
        name.substringAfterLast('.') in setOf("RSA", "DSA", "EC") && name.substringBeforeLast('.') + ".SF" in meta
    }.values.map { it.path }.sorted()
    val jarOnly = SigningInfo(jar, 0, emptyList())
    if (directory < 32) return jarOnly
    val footer = source.read(directory - 24, 24)
    validBlock(footer.size == 24)
    if (footer.decodeToString(8) != "APK Sig Block 42") return jarOnly
    val size = BlockReader(footer).size64()
    checkApk(size in 24..8 * 1024 * 1024 && size + 8L <= directory, "Invalid or oversized APK Signing Block.")
    val bytes = source.read(directory - size - 8, size - 16)
    val pairs = BlockReader(bytes)
    validBlock(bytes.size == size - 16 && pairs.size64() == size)
    val signers = mutableListOf<ApkSigner>()
    val schemes = mutableSetOf<String>()
    var count = 0
    while (pairs.remaining > 0) {
        validBlock(++count <= 1024)
        val pair = pairs.slice(pairs.size64())
        val scheme = when (pair.uint()) {
            0x7109871aL -> "v2"
            0xf05368c0L -> "v3"
            0x1b93ad61L -> "v3.1"
            else -> continue
        }
        val list = pair.slice()
        validBlock(schemes.add(scheme) && pair.remaining == 0 && list.remaining > 0)
        while (list.remaining > 0) {
            yield()
            validBlock(signers.size < 64)
            val signer = list.slice()
            val signed = signer.slice()
            val min = if (scheme == "v2") null else signer.uint()
            val max = if (scheme == "v2") null else signer.uint()
            validBlock(signer.slice().remaining > 0 && signer.slice().remaining > 0 && signer.remaining == 0)
            validBlock(signed.slice().remaining > 0)
            val certificates = signed.slice()
            val leaf = certificates.slice()
            validBlock(leaf.remaining in 1..1024 * 1024)
            if (min != null) validBlock(signed.uint() == min && signed.uint() == max)
            signed.slice()
            val digest = certificateDigest(bytes.copyOfRange(leaf.position, leaf.end))
            signers += ApkSigner(scheme, digest?.toHexString(), min, max)
        }
    }
    return SigningInfo(jar, size + 8, signers)
}
