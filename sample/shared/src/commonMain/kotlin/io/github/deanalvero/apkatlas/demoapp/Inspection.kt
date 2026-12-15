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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.deanalvero.apkatlas.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield

@Composable
internal fun SearchField(value: String, label: String, onChange: (String) -> Unit) {
    OutlinedTextField(
        value = value, onValueChange = onChange, singleLine = true,
        modifier = Modifier.fillMaxWidth(), label = { Text(label) },
        trailingIcon = {
            if (value.isNotEmpty()) TextButton(onClick = { onChange("") }) { Text("Clear") }
        },
    )
}

@Composable
internal fun Choice(label: String, values: List<String>, selected: String?, onSelect: (String?) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        FilterChip(
            selected = selected != null,
            onClick = { open = true },
            label = { Text(selected ?: label) },
            trailingIcon = { Mark(Glyph.Down, side = 14.dp) },
        )
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            DropdownMenuItem(text = { Text(label) }, onClick = { open = false; onSelect(null) })
            values.forEach { item ->
                DropdownMenuItem(text = { Text(item) }, onClick = { open = false; onSelect(item) })
            }
        }
    }
}

@Composable
internal fun InspectionRow(title: String, detail: String, onClick: () -> Unit) {
    Surface(onClick = onClick, shape = MaterialTheme.shapes.medium, modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Note(detail)
            }
            Spacer(Modifier.width(8.dp))
            Mark(Glyph.Next, side = 16.dp)
        }
    }
}

@Composable
internal fun DexPage(
    index: ArchiveIndex,
    report: ApkReport,
    padding: PaddingValues,
    inspection: InspectionState,
    onInspect: (DexAction) -> Unit,
) {
    val holder = rememberSaveableStateHolder()
    when {
        inspection.code != null -> BytecodePage(inspection, padding, onInspect)
        inspection.usages != null -> holder.SaveableStateProvider("usages") {
            UsagesPage(inspection.usages, padding, onInspect)
        }
        else -> holder.SaveableStateProvider("browser") {
            DexBrowser(index, report, padding, onInspect)
        }
    }
}

@Composable
private fun DexBrowser(
    index: ArchiveIndex,
    report: ApkReport,
    padding: PaddingValues,
    onInspect: (DexAction) -> Unit,
) {
    var browse by rememberSaveable { mutableStateOf(false) }
    var dex by rememberSaveable { mutableStateOf<String?>(null) }
    var query by rememberSaveable { mutableStateOf("") }
    var references by rememberSaveable { mutableStateOf(false) }
    var pkg by rememberSaveable(report.mapping) { mutableStateOf<String?>(null) }
    var selected by rememberSaveable(report.mapping) { mutableStateOf<Int?>(null) }
    val current = selected?.let { report.dexClasses.getOrNull(it) }
    if (current != null) {
        ClassDetails(current, padding, query, onInspect) { selected = null }
        return
    }
    Column(Modifier.fillMaxSize().padding(padding).imePadding()) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(!browse, onClick = { browse = false }, label = { Text("Summary") })
            FilterChip(browse, onClick = { browse = true }, label = { Text("Packages & classes") })
        }
        if (!browse) {
            DexSummaryList(report, onInspect)
            return@Column
        }
        if (report.dexClasses.isEmpty()) {
            Note("No indexed classes. Check the DEX summary and Overview for details.")
            return@Column
        }
        SearchField(query, "Search classes, methods and fields") { query = it }
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Choice("All DEX files", index.dexNames, dex) { dex = it; pkg = null }
            FilterChip(references, onClick = { references = !references }, label = { Text("Include references") })
        }
        if (pkg != null) {
            TextButton(onClick = { pkg = null }) {
                Mark(Glyph.Back, side = 16.dp)
                Text("  ${pkg.orEmpty().ifEmpty { "(default)" }}")
            }
        }
        val result by produceState<DexResults?>(null, report.dexClasses, query, dex, references, pkg) {
            val filter = DexFilter(query.trim(), dex, references, pkg)
            value = null
            if (filter.text.isNotEmpty()) delay(160)
            value = withContext(Dispatchers.Default) { filter.apply(report.dexClasses) }
        }
        val rows = result
        if (rows == null) {
            LinearProgressIndicator(Modifier.fillMaxWidth())
        } else key(rows) {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (rows.classes.isEmpty() && rows.packages.isEmpty()) item { Note("No matching classes") }
                items(rows.packages, key = { it.name }) { group ->
                    InspectionRow(group.name.ifEmpty { "(default)" },
                        "${group.classes} defined classes  ·  ${group.definedMethods} methods  ·  ${group.instructionBytes.sizeLabel()} of instructions") {
                        pkg = group.name
                    }
                }
                items(rows.classes, key = { it }) { position ->
                    val cls = report.dexClasses[position]
                    val status = if (cls.accessFlags == null) "Referenced only" else "${cls.definedMethods} defined methods"
                    val raw = if (cls.displayName == cls.name) "" else "${cls.name}  ·  "
                    InspectionRow(cls.displayName, "$raw${cls.dex}  ·  $status  ·  ${cls.fields.size} fields") {
                        selected = position
                    }
                }
            }
        }
    }
}

private fun DexMember.matchesName(text: String): Boolean =
    signature.contains(text, true) || originalSignature?.contains(text, true) == true

private fun DexClass.matchesName(text: String): Boolean =
    name.contains(text, true) || originalName?.contains(text, true) == true

internal class DexResults(val packages: List<DexPackage>, val classes: List<Int>)

internal data class DexFilter(val text: String, val dex: String?, val references: Boolean, val pkg: String?) {
    suspend fun apply(classes: List<DexClass>): DexResults {
        val ids = mutableListOf<Int>()
        classes.forEachIndexed { i, cls ->
            if (i % 256 == 0) yield()
            if (dex != null && dex != cls.dex || pkg != null && pkg != cls.packageName) return@forEachIndexed
            if (!references && cls.accessFlags == null) return@forEachIndexed
            fun matches(member: DexMember) = (references || member.accessFlags != null) &&
                member.matchesName(text)
            if (text.isEmpty() || cls.matchesName(text) || cls.methods.any(::matches) || cls.fields.any(::matches)) {
                ids += i
            }
        }
        return if (text.isEmpty() && pkg == null) {
            DexResults(ids.map(classes::get).packageStats(), emptyList())
        } else DexResults(emptyList(), ids.sortedBy { classes[it].displayName })
    }
}

private fun modifiers(flags: Int?): String = if (flags == null) "Referenced only" else buildList {
    if (flags and 1 != 0) add("public")
    if (flags and 2 != 0) add("private")
    if (flags and 4 != 0) add("protected")
    if (flags and 8 != 0) add("static")
    if (flags and 16 != 0) add("final")
    if (flags and 256 != 0) add("native")
    if (flags and 512 != 0) add("interface")
    if (flags and 1024 != 0) add("abstract")
    if (flags and 4096 != 0) add("synthetic")
}.joinToString(" ").ifEmpty { "package-private" }

@Composable
internal fun ClassDetails(
    cls: DexClass,
    padding: PaddingValues,
    initialQuery: String,
    onInspect: (DexAction) -> Unit,
    backLabel: String = "Classes",
    back: () -> Unit,
) {
    var query by rememberSaveable {
        mutableStateOf(if (cls.matchesName(initialQuery)) "" else initialQuery)
    }
    var keep by remember(cls) { mutableStateOf<String?>(null) }
    keep?.let { rule ->
        AlertDialog(
            onDismissRequest = { keep = null },
            title = { Text("R8 keep rule") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Note("Select the rule to copy it. Check that the names match the source build.")
                    SelectionContainer {
                        Text(rule, fontFamily = FontFamily.Monospace,
                            modifier = Modifier.horizontalScroll(rememberScrollState()))
                    }
                }
            },
            confirmButton = { TextButton(onClick = { keep = null }) { Text("Done") } },
        )
    }
    val groups = remember(cls, query) {
        val text = query.trim()
        listOf(true to cls.methods, false to cls.fields).map { (method, members) ->
            method to members.filter { it.matchesName(text) }
        }
    }
    Column(Modifier.fillMaxSize().padding(padding).imePadding()) {
        TextButton(onClick = back) { Mark(Glyph.Back, side = 16.dp); Text("  $backLabel") }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            item {
                Panel(cls.displayName) {
                    if (cls.displayName != cls.name) Detail("DEX name", cls.name)
                    Note("${cls.dex}  ·  ${modifiers(cls.accessFlags)}")
                    cls.superClass?.let { Detail("Extends", it) }
                    if (cls.interfaces.isNotEmpty()) Detail("Implements", cls.interfaces.joinToString())
                    Detail("Instructions", cls.instructionBytes.sizeLabel())
                    Detail("Defined methods", cls.definedMethods)
                    Detail("Method references", cls.methods.size)
                    if (cls.accessFlags != null) {
                        TextButton(onClick = { keep = cls.keepRule() ?: "No valid rule for this name." }) {
                            Text("Keep class and members")
                        }
                    }
                }
            }
            item { SearchField(query, "Filter members") { query = it } }
            for ((method, matches) in groups) {
                val kind = if (method) "Methods" else "Fields"
                item { Text("$kind (${matches.size})", style = MaterialTheme.typography.titleMedium) }
                items(matches, key = { "$kind/${it.index}" }) { member ->
                    Surface(shape = MaterialTheme.shapes.medium) {
                        Column(Modifier.fillMaxWidth().padding(16.dp)) {
                            SelectionContainer {
                                Text(member.originalSignature ?: member.signature, style = MaterialTheme.typography.bodyMedium)
                            }
                            if (member.originalSignature != null) Note("DEX  ·  ${member.signature}")
                            Note(modifiers(member.accessFlags) + (member.dispatch?.let {
                                "  ·  $it  ·  ${member.instructionBytes} instruction bytes"
                            } ?: ""))
                            val target = DexTarget(cls.dex, cls.name, member.signature, method)
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                if (member.instructionBytes > 0) {
                                    FilledTonalButton(onClick = { onInspect(DexAction.Open(target)) }) {
                                        Text("View bytecode")
                                    }
                                }
                                if (member.accessFlags != null && !member.signature.startsWith("<clinit>")) {
                                    TextButton(onClick = {
                                        keep = cls.keepRule(member) ?: "No valid rule for this member."
                                    }) { Text("Keep rule") }
                                }
                                TextButton(onClick = { onInspect(DexAction.Find(target)) }) {
                                    Text("Find usages")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
