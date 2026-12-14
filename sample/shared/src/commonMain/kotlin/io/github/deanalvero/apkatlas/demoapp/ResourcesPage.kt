package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.deanalvero.apkatlas.ResourceValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield

@Composable
internal fun ResourcesPage(index: ArchiveIndex, padding: PaddingValues) {
    val resources = index.report.resources
    var type by rememberSaveable { mutableStateOf<String?>(null) }
    var configuration by rememberSaveable { mutableStateOf<String?>(null) }
    var selectedId by rememberSaveable { mutableStateOf<String?>(null) }
    var query by rememberSaveable { mutableStateOf("") }
    Column(Modifier.fillMaxSize().padding(padding).imePadding(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (resources.isEmpty()) {
            Panel("Compiled resources") {
                Note(index.report.warnings.firstOrNull { it.path == "resources.arsc" }?.message
                    ?: "No compiled resource values were found in this APK.")
            }
            return@Column
        }
        val id = selectedId
        if (id != null) {
            val variants = remember(index, id) { resources.filter { it.id == id } }
            TextButton(onClick = { selectedId = null }) {
                Mark(Glyph.Back, side = 16.dp)
                Text("  All resources")
            }
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(variants) { entry ->
                    Panel("${entry.type}/${entry.name}") {
                        Detail("Package", entry.packageName)
                        Detail("ID", entry.id)
                        Detail("Configuration", entry.configuration)
                        HorizontalDivider()
                        SelectionContainer { Text(entry.value) }
                        val target = entry.reference
                        if (target != null && target != id && target in index.resourceIds) {
                            TextButton(onClick = { selectedId = target }) { Text("Follow $target") }
                        }
                    }
                }
            }
            return@Column
        }
        SearchField(query, "Search by name, ID or value") { query = it }
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Choice("All types", index.types, type) { type = it }
            Choice("All configurations", index.configurations, configuration) { configuration = it }
        }
        val matches by produceState<List<ResourceValue>?>(null, index, type, configuration, query) {
            val term = query.trim()
            val kind = type
            val config = configuration
            value = null
            if (term.isNotEmpty()) delay(160)
            value = withContext(Dispatchers.Default) {
                resources.filterIndexed { i, entry ->
                    if (i % 512 == 0) yield()
                    (kind == null || kind == entry.type) && (config == null || config == entry.configuration) &&
                        (term.isEmpty() || entry.id.contains(term, true) || entry.name.contains(term, true) ||
                            entry.value.contains(term, true) || "${entry.type}/${entry.name}".contains(term, true))
                }
            }
        }
        val result = matches
        if (result == null) LinearProgressIndicator(Modifier.fillMaxWidth())
        else key(type, configuration, query) {
            Note("${result.size} of ${resources.size} values  ·  resources.arsc")
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(result) { entry ->
                    InspectionRow("${entry.type}/${entry.name}   ·   ${entry.configuration}",
                        "${entry.id}  ·  ${entry.value.take(160)}") { selectedId = entry.id }
                }
            }
        }
    }
}
