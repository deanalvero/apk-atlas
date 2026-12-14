package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.deanalvero.apkatlas.ApkComparison
import io.github.deanalvero.apkatlas.Change
import io.github.deanalvero.apkatlas.FileChange
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private fun Long.signed(): String = if (this > 0) "+$this" else toString()

@Composable
internal fun ComparePage(
    diff: ApkComparison?,
    padding: PaddingValues,
    onCompare: (Boolean) -> Unit,
    clear: () -> Unit,
) {
    var query by rememberSaveable { mutableStateOf("") }
    var change by rememberSaveable { mutableStateOf<String?>(null) }
    val files by produceState(emptyList<FileChange>(), diff, query, change) {
        val filter = change
        val text = query.trim()
        value = withContext(Dispatchers.Default) {
            diff?.files.orEmpty().filter {
                (filter == null || filter == it.change.label()) && it.path.contains(text, true)
            }
        }
    }
    LazyColumn(Modifier.fillMaxSize().imePadding(), contentPadding = padding,
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Panel("Compare APKs") {
                if (diff == null) {
                    Note("Use the open APK as the baseline. Choose another APK to see changes in size, code, permissions and files.")
                } else {
                    Detail("Before", diff.baseline)
                    Detail("After", diff.candidate)
                    Detail("New package", diff.candidatePackage)
                    Detail("New version", diff.candidateVersion)
                    Note("Exports include this comparison. Positive numbers show increases.")
                }
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { onCompare(false) }) { Text("Choose APK") }
                    if (diff != null) TextButton(onClick = clear) { Text("Clear comparison") }
                    else TextButton(onClick = { onCompare(true) }) { Text("Use sample") }
                }
            }
        }
        if (diff == null) return@LazyColumn
        items(diff.warnings) { warning -> Note("${warning.path}  ·  ${warning.message}") }
        item {
            Panel("Changes") {
                diff.metrics.forEach {
                    Detail(it.name, "${it.before} to ${it.after}  (${it.delta.signed()})")
                }
            }
        }
        item {
            Panel("Requested permissions") {
                if (!diff.permissionsAvailable) Note("Both manifests are required to compare permissions.")
                else if (diff.permissionsAdded.isEmpty() && diff.permissionsRemoved.isEmpty()) Note("No changes")
            }
        }
        items(diff.permissionsAdded) { Note("Added  ·  $it") }
        items(diff.permissionsRemoved) { Note("Removed  ·  $it") }
        item {
            Text("Changed files (${diff.files.size})", style = MaterialTheme.typography.titleMedium)
            Note("Sorted by the largest change in packed bytes. CRC checks help identify edits of the same size.")
            SearchField(query, "Filter paths") { query = it }
            Choice("All changes", Change.entries.map { it.label() }, change) { change = it }
        }
        if (files.isEmpty()) item { Note("No matching changes") }
        items(files, key = { it.path }) { file ->
            Surface(shape = MaterialTheme.shapes.medium) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(file.path, style = MaterialTheme.typography.titleSmall)
                    Note("${file.change.label()}  ·  ${file.beforeBytes ?: "—"} to ${file.afterBytes ?: "—"} bytes")
                    Note("Packed ${file.packedDelta.signed()} B  ·  Original ${file.originalDelta.signed()} B")
                }
            }
        }
    }
}

private fun Change.label() = name.lowercase().replaceFirstChar { it.uppercaseChar() }
