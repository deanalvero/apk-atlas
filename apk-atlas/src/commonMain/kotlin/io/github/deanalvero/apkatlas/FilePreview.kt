package io.github.deanalvero.apkatlas

private const val TEXT_LIMIT = 65_536
private const val HEX_LIMIT = 4096
const val MAX_PREVIEW_BYTES = 4 * 1024 * 1024

enum class PreviewKind { TEXT, ANDROID_XML, PNG, HEX }

class FilePreview internal constructor(
    val path: String,
    val kind: PreviewKind,
    val text: String?,
    val truncated: Boolean,
    val hex: String,
    val png: ByteArray? = null,
)

suspend fun ApkReport.preview(path: String, size: Long, source: ApkSource): FilePreview {
    val changed = "This file has changed. Import the APK again."
    checkApk(size == apkSizeBytes, changed)
    val entry = entries.singleOrNull { !it.isDirectory && it.path == path }
        ?: throw InvalidApkException("Select an archive file.")
    checkApk(entry.uncompressedBytes <= MAX_PREVIEW_BYTES, "Previews are limited to 4 MiB files.")
    val zip = ZipDirectory(size, source)
    val payload = zip.visit(true) { _, _, _, _, _ -> }.singleOrNull { it.path == path }
        ?: throw InvalidApkException(changed)
    checkApk(payload.original == entry.uncompressedBytes && payload.crc == entry.crc32, changed)
    val data = zip.contents(payload)
    val hex = buildString {
        for (i in 0 until minOf(HEX_LIMIT, data.size) step 16) {
            val end = minOf(i + 16, data.size)
            append(i.toString(16).padStart(6, '0')).append("  ")
            for (j in i until end) append(data[j].toHexString()).append(' ')
            append("   ".repeat(i + 16 - end)).append(' ')
            for (j in i until end) append(if (data[j] in 32..126) data[j].toInt().toChar() else '.')
            append('\n')
        }
    }
    if (data.isSmallPng()) return FilePreview(path, PreviewKind.PNG, null, false, hex, data)
    val xml = data.size >= 8 && data.u16(0) == 3 && path.endsWith(".xml", ignoreCase = true)
    val content = if (xml) BinaryManifest(data).readXml() else data.decodeToString()
    if (!xml && content.any { it == '\uFFFD' || (it < ' ' && it !in "\n\r\t") }) {
        return FilePreview(path, PreviewKind.HEX, null, data.size > HEX_LIMIT, hex)
    }
    val length = minOf(TEXT_LIMIT, content.length)
    val end = if (length > 0 && content[length - 1].isHighSurrogate()) length - 1 else length
    val kind = if (xml) PreviewKind.ANDROID_XML else PreviewKind.TEXT
    return FilePreview(path, kind, content.take(end), end < content.length, hex)
}

private fun ByteArray.isSmallPng(): Boolean {
    if (size < 33 || toHexString(0, 16) != "89504e470d0a1a0a0000000d49484452") return false
    fun dimension(i: Int) = (this[i + 2].toInt() and 255) * 256 + (this[i + 3].toInt() and 255)
    return u16(16) == 0 && u16(20) == 0 && dimension(16) in 1..2048 && dimension(20) in 1..2048
}
