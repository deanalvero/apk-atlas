package io.github.deanalvero.apkatlas

import kotlinx.coroutines.yield

internal class EntryEstimates(
    private val zip: ZipDirectory,
    private val progress: (AnalysisProgress) -> Unit,
) {
    suspend fun calculate(files: List<Payload>, accept: (String, Long) -> Unit): AnalysisWarning? {
        var budget = 512L * 1024 * 1024
        var skipped = 0
        for ((index, file) in files.withIndex()) {
            if (index >= 4096) {
                skipped += files.size - index
                break
            }
            if (maxOf(file.original, file.packed) > budget) {
                skipped++
                continue
            }
            budget -= maxOf(file.original, file.packed)
            progress(AnalysisProgress(AnalysisStage.ENTRIES, index.toLong(), files.size.toLong()))
            yield()
            try {
                accept(file.path, recompress(zip.contents(file)))
            } catch (_: InvalidApkException) {
                skipped++
            }
        }
        if (skipped == 0) return null
        return AnalysisWarning("Per-file estimates",
            "Skipped $skipped of ${files.size} files due to analysis limits or unreadable data.")
    }

    private suspend fun recompress(input: ByteArray): Long {
        if (input.isEmpty()) return 2L
        return rawCodec(null).use { encoder ->
            var start = 0
            while (start < input.size) {
                yield()
                val end = minOf(start + 256 * 1024, input.size)
                val chunk = if (start == 0 && end == input.size) input else input.copyOfRange(start, end)
                encoder.push(chunk, end == input.size)
                start = end
            }
            encoder.written
        }
    }
}
