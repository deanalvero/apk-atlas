package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.deanalvero.apkatlas.DexInstruction
import io.github.deanalvero.apkatlas.DexUsages
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield

private fun Int.address() = "0x" + toString(16).padStart(4, '0')

@Composable
private fun InspectionHeader(title: String, back: String, onInspect: (DexAction) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        TextButton(onClick = { onInspect(DexAction.Back) }) {
            Mark(Glyph.Back, side = 16.dp)
            Text("  $back")
        }
        Spacer(Modifier.weight(1f))
        Text(title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
    }
}

@Composable
internal fun UsagesPage(result: DexUsages, padding: PaddingValues, onInspect: (DexAction) -> Unit) {
    Column(Modifier.fillMaxSize().padding(padding)) {
        InspectionHeader("Usages", "Class", onInspect)
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            item {
                Panel(result.target.signature) {
                    Note(result.target.owner)
                    Detail("Matching instructions", result.sites.size)
                    Note("Exact references across indexed DEX files. Open a caller to highlight the instruction. Exports include these results.")
                    if (result.unindexedFiles > 0) Detail("Unindexed DEX files", result.unindexedFiles)
                    if (result.truncated) Note("Only the first matches are shown. The result limit was reached.")
                }
            }
            items(result.sites) { site ->
                InspectionRow("${site.caller.owner}.${site.caller.signature}",
                    "${site.caller.dex}  ·  ${site.offset.address()}  ·  ${site.opcode}") {
                    onInspect(DexAction.Open(site.caller, site.offset))
                }
            }
        }
    }
}

@Composable
internal fun BytecodePage(inspection: InspectionState, padding: PaddingValues, onInspect: (DexAction) -> Unit) {
    val code = checkNotNull(inspection.code)
    val all = code.instructions
    var query by rememberSaveable { mutableStateOf("") }
    var focus by rememberSaveable { mutableStateOf(inspection.offset) }
    val list = rememberLazyListState()
    val rows by produceState(all, query) {
        val text = query.trim()
        value = if (text.isEmpty()) all else {
            delay(150)
            withContext(Dispatchers.Default) {
                all.filterIndexed { index, row ->
                    if (index % 1024 == 0) yield()
                    row.mnemonic.contains(text, true) || row.operands.contains(text, true) ||
                        row.offset.address().contains(text, true)
                }
            }
        }
    }
    var jump by remember { mutableStateOf(inspection.offset) }
    LaunchedEffect(jump, rows) {
        val address = jump
        if (address != null && rows.size == all.size) {
            val index = all.binarySearchBy(address) { it.offset }
            if (index >= 0) list.scrollToItem(index)
            jump = null
        } else if (address == null && query.isNotEmpty()) list.scrollToItem(0)
    }
    Column(Modifier.fillMaxSize().padding(padding).imePadding()) {
        InspectionHeader("Bytecode", if (inspection.usages == null) "Class" else "Usages", onInspect)
        Text(
            "${code.target.owner.substringAfterLast('.')}.${code.target.signature}",
            style = MaterialTheme.typography.titleMedium,
            maxLines = 2,
            overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
        )
        Note("${code.target.dex}  ·  ${code.registers} registers  ·  ${code.inputWords} in  ·  ${code.outputWords} out")
        SearchField(query, "Search instructions or operands") { query = it }
        Spacer(Modifier.height(8.dp))
        Note("Showing ${rows.size} of ${all.size}  ·  Offsets in code units  ·  Full listing included in export")
        Spacer(Modifier.height(8.dp))
        LazyColumn(state = list, verticalArrangement = Arrangement.spacedBy(3.dp)) {
            if (rows.isEmpty()) item { Note("No matching instructions") }
            items(rows, key = { it.offset }) { row ->
                InstructionRow(row, row.offset == focus) { destination ->
                    query = ""
                    focus = destination
                    jump = destination
                }
            }
        }
    }
}

@Composable
private fun InstructionRow(row: DexInstruction, selected: Boolean, onJump: (Int) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(
        shape = MaterialTheme.shapes.small,
        color = if (selected) colors.primaryContainer else colors.surface,
    ) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp)) {
            Text(row.offset.address(), color = colors.primary, style = MaterialTheme.typography.labelLarge,
                fontFamily = FontFamily.Monospace)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                SelectionContainer {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                        Text(row.mnemonic, fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Bold)
                        if (row.operands.isNotEmpty()) {
                            Text(row.operands, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                }
                row.target?.let { address ->
                    TextButton(onClick = { onJump(address) }) { Text("Go to ${address.address()}") }
                }
            }
        }
    }
}
