package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.deanalvero.apkatlas.ApkReport
import io.github.deanalvero.apkatlas.ArchiveEntry
import io.github.deanalvero.apkatlas.MAX_PREVIEW_BYTES
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun Explorer(index: ArchiveIndex, onPreview: (String) -> Unit) {
    var query by rememberSaveable { mutableStateOf("") }
    var expanded by rememberSaveable(
        stateSaver = listSaver<Set<String>, String>(save = { it.toList() }, restore = { it.toSet() }),
    ) { mutableStateOf(emptySet()) }
    var order by rememberSaveable { mutableStateOf(Order.Name) }
    var selection by remember { mutableStateOf<ArchiveEntry?>(null) }
    val listState = rememberLazyListState()
    val rows by produceState(emptyList<ArchiveEntry>(), index, expanded, query, order) {
        val open = expanded
        val filter = query
        val sort = order
        value = withContext(Dispatchers.Default) { index.rows(open, filter, sort) }
    }
    val searching = query.isNotBlank()
    BoxWithConstraints(Modifier.widthIn(max = 1120.dp).fillMaxSize()) {
        val compact = maxWidth < 650.dp
        val estimates = maxWidth >= 830.dp && index.hasEstimates
        val margin = if (compact) 12.dp else 32.dp
        LazyColumn(
            state = listState,
            contentPadding = PaddingValues(horizontal = margin, vertical = if (compact) 16.dp else 28.dp),
            modifier = Modifier.fillMaxSize().imePadding(),
        ) {
            item("summary") { Summary(index.report, compact) }
            item("toolbar") {
                Toolbar(query, order, expanded.isNotEmpty() && !searching, compact,
                    onQuery = { query = it },
                    onOrder = { order = it },
                    onCollapse = { expanded = emptySet() })
            }
            item("columns") {
                Surface(color = MaterialTheme.colorScheme.surfaceContainer,
                    shape = RoundedCornerShape(topStart = 14.dp, topEnd = 14.dp)) {
                    Row(Modifier.fillMaxWidth().padding(horizontal = if (compact) 10.dp else 22.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Text(if (searching) "Path" else "Name", Modifier.weight(1f), style = MaterialTheme.typography.labelLarge)
                        SizeCell(if (compact) "Packed" else "Compressed", compact, header = true)
                        SizeCell("Original", compact, header = true)
                        if (estimates) SizeCell("Est. download", compact, header = true)
                    }
                }
            }
            if (rows.isEmpty() && searching) {
                item("empty") {
                    Surface(Modifier.fillMaxWidth()) {
                        Text("No matching files or folders", Modifier.padding(32.dp), textAlign = TextAlign.Center)
                    }
                }
            }
            items(rows, key = { "entry/${it.path}" }, contentType = { "entry" }) { entry ->
                EntryRow(entry, entry.path in expanded, searching, compact, estimates) {
                    if (entry.isDirectory && !searching && entry.fileCount != 0) {
                        expanded = if (entry.path in expanded) expanded - entry.path else expanded + entry.path
                    } else {
                        selection = entry
                    }
                }
            }
        }
    }
    selection?.let { entry ->
        EntryDialog(entry, onDismiss = { selection = null }, onPreview = {
            selection = null
            onPreview(entry.path)
        })
    }
}

@Composable
internal fun ArchiveHeading(report: ApkReport, compact: Boolean) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Surface(shape = RoundedCornerShape(14.dp), color = MaterialTheme.colorScheme.primaryContainer) {
            Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                Mark(Glyph.Box, tint = MaterialTheme.colorScheme.onPrimaryContainer, side = 26.dp)
            }
        }
        Column(Modifier.weight(1f)) {
            Text(report.fileName, maxLines = 1, overflow = TextOverflow.Ellipsis, fontWeight = FontWeight.Bold,
                fontSize = if (compact) 21.sp else 26.sp, lineHeight = 32.sp)
            val folders = report.entries.size - report.fileCount
            Text("${report.fileCount} ${if (report.fileCount == 1) "file" else "files"}   ·   $folders ${if (folders == 1) "folder" else "folders"}",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
internal fun Summary(report: ApkReport, compact: Boolean, overview: Boolean = false) {
    Surface(
        shape = RoundedCornerShape(18.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min).padding(vertical = if (compact) 16.dp else 22.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Metric(Glyph.Box, "APK size", report.apkSizeBytes, compact)
            VerticalDivider()
            if (overview && report.downloadSizeEstimateBytes != null) {
                Metric(Glyph.Shrink, if (compact) "Est. download" else "Estimated download",
                    checkNotNull(report.downloadSizeEstimateBytes), compact)
            } else {
                Metric(Glyph.Shrink, if (compact) "Packed" else "Compressed files", report.compressedBytes, compact)
            }
            VerticalDivider()
            Metric(Glyph.Layers, if (compact) "Original" else "Original files", report.uncompressedBytes, compact)
        }
    }
}

@Composable
private fun RowScope.Metric(glyph: Glyph, label: String, bytes: Long, compact: Boolean) {
    Row(
        modifier = Modifier.weight(1f).padding(horizontal = if (compact) 8.dp else 20.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = if (compact) Arrangement.Center else Arrangement.spacedBy(14.dp),
    ) {
        if (!compact) Mark(glyph, tint = MaterialTheme.colorScheme.primary, side = 24.dp)
        Column(horizontalAlignment = if (compact) Alignment.CenterHorizontally else Alignment.Start) {
            Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = if (compact) 12.sp else 14.sp)
            Text(bytes.sizeLabel(), fontSize = if (compact) 16.sp else 22.sp, fontWeight = FontWeight.SemiBold,
                lineHeight = 28.sp, textAlign = TextAlign.Center)
        }
    }
}

@Composable
private fun Toolbar(
    query: String, order: Order, canCollapse: Boolean, compact: Boolean,
    onQuery: (String) -> Unit, onOrder: (Order) -> Unit, onCollapse: () -> Unit,
) {
    var showMenu by remember { mutableStateOf(false) }
    Row(
        modifier = Modifier.fillMaxWidth().padding(top = 24.dp, bottom = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (!compact) {
            Text("Archive contents", Modifier.weight(1f), style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold)
        }
        OutlinedTextField(
            value = query, onValueChange = onQuery,
            modifier = if (compact) Modifier.weight(1f) else Modifier.width(255.dp),
            label = { Text("Search paths") }, singleLine = true,
            leadingIcon = { Mark(Glyph.Search) },
            trailingIcon = if (query.isNotEmpty()) {
                { IconButton(onClick = { onQuery("") }) { Mark(Glyph.Close, "Clear search") } }
            } else null,
            shape = RoundedCornerShape(14.dp),
        )
        if (canCollapse) {
            IconButton(onClick = onCollapse) { Mark(Glyph.Shrink, "Collapse all folders") }
        }
        Box {
            IconButton(onClick = { showMenu = true }) { Mark(Glyph.Sort, "Sort by ${order.label}") }
            DropdownMenu(expanded = showMenu, onDismissRequest = { showMenu = false }) {
                Order.entries.forEach { item ->
                    DropdownMenuItem(
                        text = { Text(item.label, color = if (item == order) MaterialTheme.colorScheme.primary else LocalContentColor.current) },
                        onClick = {
                            showMenu = false
                            onOrder(item)
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun EntryRow(
    entry: ArchiveEntry, expanded: Boolean, searching: Boolean, compact: Boolean, estimates: Boolean, onClick: () -> Unit,
) {
    val expandable = entry.isDirectory && !searching && entry.fileCount > 0
    val indent = if (searching) 0 else entry.path.count { it == '/' }.coerceAtMost(if (compact) 3 else 10)
    Surface {
        Column {
            Row(
                modifier = Modifier.fillMaxWidth().clickable(
                    onClickLabel = if (!expandable) "View details" else if (expanded) "Collapse" else "Expand",
                    onClick = onClick,
                ).semantics {
                    if (expandable) stateDescription = if (expanded) "Expanded" else "Collapsed"
                }.heightIn(min = 55.dp)
                    .padding(horizontal = if (compact) 10.dp else 22.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    Modifier.weight(1f).padding(start = (indent * if (compact) 10 else 22).dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(if (compact) 5.dp else 9.dp),
                ) {
                    if (expandable) {
                        Mark(if (expanded) Glyph.Down else Glyph.Next, side = 15.dp)
                    } else if (!searching) Spacer(Modifier.width(15.dp))
                    if (entry.isDirectory) Mark(Glyph.Folder, tint = MaterialTheme.colorScheme.primary)
                    else Mark(Glyph.File, tint = MaterialTheme.colorScheme.onSurfaceVariant, side = 18.dp)
                    Text(
                        if (searching) entry.path else entry.name,
                        maxLines = if (compact || searching) 2 else 1, overflow = TextOverflow.Ellipsis,
                        fontWeight = if (entry.isDirectory) FontWeight.SemiBold else FontWeight.Normal,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                SizeCell(entry.compressedBytes.sizeLabel(), compact)
                SizeCell(entry.uncompressedBytes.sizeLabel(), compact)
                if (estimates) SizeCell(entry.downloadSizeEstimateBytes?.sizeLabel() ?: "—", compact)
            }
            HorizontalDivider()
        }
    }
}

@Composable
private fun SizeCell(text: String, compact: Boolean, header: Boolean = false) {
    Text(text, modifier = Modifier.width(if (compact) 71.dp else 148.dp), textAlign = TextAlign.End,
        fontSize = if (compact) 12.sp else 14.sp, lineHeight = 18.sp,
        fontWeight = if (header) FontWeight.SemiBold else FontWeight.Normal)
}

@Composable
private fun EntryDialog(entry: ArchiveEntry, onDismiss: () -> Unit, onPreview: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (entry.isDirectory) "Folder details" else "File details") },
        text = {
            SelectionContainer {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(entry.path, fontWeight = FontWeight.SemiBold)
                    HorizontalDivider()
                    Text("Compressed  ·  ${entry.compressedBytes} bytes")
                    Text("Original  ·  ${entry.uncompressedBytes} bytes")
                    entry.downloadSizeEstimateBytes?.let { Text("Estimated download  ·  $it bytes") }
                    entry.crc32?.let { Text("CRC-32  ·  ${it.toUInt().toHexString()}") }
                    if (!entry.isDirectory && entry.uncompressedBytes > MAX_PREVIEW_BYTES) {
                        Note("Previews are available for files up to 4 MiB.")
                    }
                    Text(when (val method = entry.compressionMethod) {
                        null -> "Files  ·  ${entry.fileCount}"
                        0 -> "Stored without compression"
                        8 -> "DEFLATE compression"
                        else -> "ZIP compression method $method"
                    })
                }
            }
        },
        dismissButton = {
            if (!entry.isDirectory && entry.uncompressedBytes <= MAX_PREVIEW_BYTES) {
                FilledTonalButton(onClick = onPreview) { Text("Preview") }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Done") } },
    )
}
