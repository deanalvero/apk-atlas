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
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.deanalvero.apkatlas.*
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield

internal enum class ReviewOrder(val label: String) {
    Api("API"), Caller("Caller"), File("File"), Count("Occurrences"),
}

private val SecurityFinding.callerLabel: String
    get() = listOfNotNull(originalOwner ?: owner, originalSignature ?: caller?.signature).joinToString(".")

private val SecurityFinding.packageName: String?
    get() = (originalOwner ?: owner)?.substringBeforeLast('.', "")

internal data class ReviewFilter(
    val query: String = "",
    val file: String? = null,
    val pkg: String? = null,
    val direct: Boolean = false,
    val order: ReviewOrder = ReviewOrder.Api,
) {
    suspend fun apply(rows: List<SecurityFinding>): List<Int> {
        val text = query.trim()
        val filtered = rows.indices.filter { i ->
            if (i % 256 == 0) yield()
            val row = rows[i]
            if (file != null && file != row.path || pkg != null && pkg != row.packageName) return@filter false
            if (direct && row.evidence != SecurityEvidence.METHOD_INVOCATION &&
                row.evidence != SecurityEvidence.CONSTRUCTOR) return@filter false
            text.isEmpty() || row.api.contains(text, true) || row.path.contains(text, true) ||
                row.callerLabel.contains(text, true) || row.owner.orEmpty().contains(text, true) ||
                row.caller?.signature.orEmpty().contains(text, true) || row.detail.orEmpty().contains(text, true) ||
                row.target?.signature.orEmpty().contains(text, true) || row.references.any { it.contains(text, true) }
        }
        val sorter = when (order) {
            ReviewOrder.Api -> compareBy<Int> { rows[it].api }
            ReviewOrder.File -> compareBy { rows[it].path }
            ReviewOrder.Caller -> compareBy { rows[it].originalOwner ?: rows[it].owner }
            ReviewOrder.Count -> compareByDescending { rows[it].occurrences }
        }
        return filtered.sortedWith(sorter.thenBy { rows[it].api }.thenBy { rows[it].caller?.signature })
    }
}

@Composable
internal fun rememberReviewMatches(
    rows: List<SecurityFinding>,
    filter: ReviewFilter,
    dispatcher: CoroutineDispatcher = Dispatchers.Default,
): State<List<Int>?> {
    val matches = remember(rows, filter) { mutableStateOf<List<Int>?>(null) }
    LaunchedEffect(rows, filter, dispatcher) {
        if (filter.query.isNotBlank()) delay(150)
        matches.value = withContext(dispatcher) { filter.apply(rows) }
    }
    return matches
}

@Composable
internal fun SecurityPage(
    state: ExplorerState,
    report: ApkReport,
    padding: PaddingValues,
    onReview: (Boolean) -> Unit,
    onInspect: (DexAction) -> Unit,
    onPreview: (String) -> Unit,
) {
    val review = report.security ?: state.security
    LaunchedEffect(state.attemptedReview, state.operation) {
        if (!state.attemptedReview && state.operation == null) onReview(false)
    }
    if (review == null) {
        Column(Modifier.fillMaxSize().padding(padding)) {
            Panel("Security review") {
                Note("Inspect API usage, manifest settings and XML resources locally.")
                Button(onClick = { onReview(false) }, enabled = state.operation == null) { Text("Run review") }
            }
        }
        return
    }
    val holder = rememberSaveableStateHolder()
    var selected by rememberSaveable { mutableIntStateOf(-1) }
    val cls = report.dexClasses.getOrNull(selected)
    val inspection = state.reviewInspection
    val back = if (cls == null) "Security" else "Class"
    when {
        inspection.code != null -> BytecodePage(inspection, padding, onInspect, back)
        inspection.usages != null -> holder.SaveableStateProvider("usages") {
            UsagesPage(inspection.usages, padding, onInspect, back)
        }
        cls != null -> holder.SaveableStateProvider("class/$selected") {
            ClassDetails(cls, padding, "", onInspect, "Security") { selected = -1 }
        }
        else -> holder.SaveableStateProvider("review") {
            ReviewList(report, review, padding, state.broadReferences, onReview, onInspect, onPreview) { row ->
                selected = report.dexClasses.indexOfFirst { it.dex == row.path && it.name == row.owner }
            }
        }
    }
}

@Composable
private fun ReviewList(
    report: ApkReport,
    review: SecurityReport,
    padding: PaddingValues,
    broad: Boolean,
    onReview: (Boolean) -> Unit,
    onInspect: (DexAction) -> Unit,
    onPreview: (String) -> Unit,
    onClass: (SecurityFinding) -> Unit,
) {
    val rows = review.findings
    var query by rememberSaveable { mutableStateOf("") }
    var file by rememberSaveable(broad) { mutableStateOf<String?>(null) }
    var pkg by rememberSaveable(broad, report.mapping) { mutableStateOf<String?>(null) }
    var direct by rememberSaveable { mutableStateOf(false) }
    var order by rememberSaveable { mutableStateOf(ReviewOrder.Api) }
    var expanded by rememberSaveable(broad) { mutableIntStateOf(-1) }
    val filter = ReviewFilter(query, file, pkg, direct, order)
    val paths = remember(review) { rows.map { it.path }.distinct().sorted() }
    val packages = remember(review) { rows.mapNotNull { it.packageName }.distinct().sorted() }
    val files = remember(report.entries) { report.entries.associateBy { it.path } }
    Column(Modifier.fillMaxSize().padding(padding).imePadding(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        SearchField(query, "Search APIs, classes, methods and files") { query = it }
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            ReviewChoice("All files", paths, file) { file = it }
            ReviewChoice("All packages", packages, pkg) { pkg = it }
            Choice("Sort by", ReviewOrder.entries.map { it.label }, order.label) { label ->
                order = ReviewOrder.entries.find { it.label == label } ?: ReviewOrder.Api
            }
            FilterChip(direct, { direct = !direct }, label = { Text("Calls only") })
            FilterChip(broad, { onReview(!broad) }, label = { Text("Broad references") })
        }
        val matches = rememberReviewMatches(rows, filter).value
        if (matches == null) {
            LinearProgressIndicator(Modifier.fillMaxWidth())
            return@Column
        }
        key(filter, broad) {
            LazyColumn(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                item { ReviewSummary(review, matches.size) { onReview(broad) } }
                if (matches.isEmpty()) {
                    item {
                        Note(if (rows.isEmpty()) "No matching references found in the analyzed files."
                            else "No references match these filters.")
                    }
                }
                items(matches, key = { it }) { i ->
                    val row = rows[i]
                    val preview = files[row.path]?.uncompressedBytes?.let { it <= MAX_PREVIEW_BYTES } == true
                    if (expanded != i) {
                        val detail = listOfNotNull(row.callerLabel.takeIf { it.isNotEmpty() }, row.path,
                            row.evidence.label(), "${row.occurrences}×").joinToString("  ·  ")
                        InspectionRow(row.api, detail) { expanded = i }
                    } else {
                        ReferenceDetails(row, preview, onInspect, onPreview, onClass) { expanded = -1 }
                    }
                }
            }
        }
    }
}

private fun SecurityEvidence.label() = name.lowercase().replace('_', ' ').replaceFirstChar { it.uppercase() }

@Composable
private fun ReviewChoice(label: String, values: List<String>, current: String?, select: (String?) -> Unit) {
    var open by remember { mutableStateOf(false) }
    FilterChip(current != null, { open = true }, enabled = values.isNotEmpty(),
        label = { Text(current?.ifEmpty { "(default)" } ?: label) }, trailingIcon = { Mark(Glyph.Down, side = 14.dp) })
    if (open) {
        var search by remember { mutableStateOf("") }
        val matches = remember(search, values) { values.filter { it.contains(search, true) } }
        AlertDialog(
            onDismissRequest = { open = false },
            title = { Text(label) },
            text = {
                Column {
                    SearchField(search, "Filter") { search = it }
                    LazyColumn(Modifier.heightIn(max = 320.dp)) {
                        items(matches, key = { it }) { value ->
                            TextButton(onClick = { select(value); open = false }) { Text(value.ifEmpty { "(default)" }) }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { select(null); open = false }) { Text(label) } },
            dismissButton = { TextButton(onClick = { open = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun ReviewSummary(review: SecurityReport, count: Int, rescan: () -> Unit) {
    val c = review.coverage
    var show by rememberSaveable { mutableStateOf(false) }
    val total = remember(review) { review.findings.sumOf { it.occurrences } }
    Panel("$count of ${review.findings.size} results · $total occurrences") {
        Note("Static references for manual review. They do not establish execution or a security issue.")
        if (!c.complete) {
            Text(if (review.truncated) "Review truncated" else "Partial review",
                fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.error)
        }
        Note("DEX ${c.dexFilesAnalyzed}/${c.dexFilesFound}   ·   XML ${c.xmlFilesAnalyzed}/${c.xmlFilesFound}   ·   ${c.methodsAnalyzed} methods")
        if (show) {
            Detail("Registry", "${review.registryVersion} · ${review.enabledRules} rules")
            Detail("Resource values", c.resourceValuesAnalyzed)
            Detail("Skipped or incomplete files", c.skippedFiles)
            Note("Native declarations only. ${c.nativeLibrariesFound} native libraries outside scope. Dynamic calls may be absent.")
            Note("Exports include all findings, even those hidden by filters. Bytecode opened here stays in the app.")
            review.warnings.forEach { Note("${it.path} · ${it.message}") }
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = { show = !show }) { Text(if (show) "Less" else "Coverage") }
            TextButton(onClick = rescan) { Text("Run again") }
        }
    }
}

@Suppress("DEPRECATION")
@Composable
private fun ReferenceDetails(
    row: SecurityFinding,
    preview: Boolean,
    onInspect: (DexAction) -> Unit,
    onPreview: (String) -> Unit,
    onClass: (SecurityFinding) -> Unit,
    collapse: () -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    val caller = row.caller
    val member = row.target ?: caller
    val raw = listOfNotNull(row.owner, caller?.signature).joinToString(".")
    val address = row.offsets.joinToString { "0x" + it.toString(16) }
    Panel(row.api) {
        Note("${row.path} · ${row.evidence.label()} · ${row.occurrences}×")
        SelectionContainer {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (raw.isNotEmpty()) Text(row.callerLabel)
                if (raw != row.callerLabel) Note("DEX · $raw")
                row.target?.let { Note(it.signature) }
                row.detail?.let { Note(it) }
                Note(row.description)
                Note(row.references.joinToString())
            }
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (row.owner != null) TextButton(onClick = { onClass(row) }) { Text("View class") }
            if (member != null) {
                TextButton(onClick = { onInspect(DexAction.Find(member)) }) { Text("Find usages") }
            }
            if (preview) TextButton(onClick = { onPreview(row.path) }) { Text("View file") }
            TextButton(onClick = {
                clipboard.setText(AnnotatedString(listOf(row.api, row.path, row.callerLabel, raw, address,
                    row.detail.orEmpty(), row.ruleId).distinct().filter { it.isNotEmpty() }.joinToString("\n")))
            }) { Text("Copy reference") }
            TextButton(onClick = collapse) { Text("Collapse") }
        }
        if (caller != null && row.offsets.isNotEmpty()) {
            var page by rememberSaveable(row.ruleId) { mutableIntStateOf(0) }
            val start = (page * 8).coerceAtMost((row.offsets.lastIndex / 8) * 8)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (pc in row.offsets.subList(start, minOf(start + 8, row.offsets.size))) {
                    FilledTonalButton(onClick = { onInspect(DexAction.Open(caller, pc)) }) {
                        Text("Bytecode · 0x${pc.toString(16)}")
                    }
                }
                if (start > 0) TextButton(onClick = { page-- }) { Text("Previous") }
                if (start + 8 < row.offsets.size) TextButton(onClick = { page++ }) { Text("More offsets") }
            }
        }
    }
}
