package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import androidx.compose.ui.unit.dp
import io.github.deanalvero.apkatlas.ApkReport

@Composable
internal fun ManifestPage(index: ArchiveIndex, padding: PaddingValues) {
    val info = index.report.manifest
    if (info == null) {
        MissingManifest(index.report, padding)
        return
    }
    var xml by rememberSaveable { mutableStateOf(false) }
    Column(Modifier.fillMaxSize().padding(padding)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = !xml, onClick = { xml = false }, label = { Text("Details") })
            FilterChip(selected = xml, onClick = { xml = true }, label = { Text("AndroidManifest.xml") })
        }
        Spacer(Modifier.height(8.dp))
        if (xml) {
            val surface = MaterialTheme.colorScheme.surface
            SelectionContainer {
                LazyColumn(Modifier.fillMaxSize().background(surface), contentPadding = PaddingValues(14.dp)) {
                    items(index.xmlLines) { line ->
                        XmlLine(line)
                    }
                }
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                item {
                    Panel("Application flags") {
                        Detail("Debuggable", info.debuggable)
                        Detail("Allow backup", info.allowBackup)
                        Detail("Cleartext traffic", info.usesCleartextTraffic)
                        Note("A dash means the manifest has no explicit value. Resource references keep their IDs.")
                    }
                }
                names("Features", info.features)
                item { Text("Components (${info.components.size})", style = MaterialTheme.typography.titleMedium) }
                items(info.components) { component ->
                    Panel(component.name) {
                        Detail("Type", component.kind)
                        Detail("Exported", component.exported)
                        if (component.launcher) Text("Launcher", color = MaterialTheme.colorScheme.primary)
                    }
                }
            }
        }
    }
}

@Composable
internal fun PermissionsPage(report: ApkReport, padding: PaddingValues) {
    val info = report.manifest
    if (info == null) {
        MissingManifest(report, padding)
        return
    }
    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = padding,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { Note("The manifest lists permission requests and definitions. Actual grants depend on the device and user.") }
        names("Requested permissions", info.requestedPermissions)
        names("Declared permissions", info.declaredPermissions)
    }
}

private fun LazyListScope.names(title: String, values: List<String>) {
    item { Text("$title (${values.size})", style = MaterialTheme.typography.titleMedium) }
    if (values.isEmpty()) item { Note("None listed") }
    items(values) { value ->
        Surface(shape = MaterialTheme.shapes.medium) {
            SelectionContainer {
                Text(value, Modifier.fillMaxWidth().padding(16.dp), style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun MissingManifest(report: ApkReport, padding: PaddingValues) {
    Box(Modifier.padding(padding)) {
        Panel("Manifest unavailable") {
            Note(report.warnings.firstOrNull { it.path == "AndroidManifest.xml" }?.message
                ?: "No manifest data was decoded.")
        }
    }
}

@Composable
private fun XmlLine(line: String) {
    val primary = MaterialTheme.colorScheme.primary
    val annotated = remember(line, primary) {
        buildAnnotatedString {
            append(line)
            val start = line.indexOf('<')
            if (start >= 0) {
                val space = line.indexOf(' ', start)
                val end = if (space == -1) line.length else space
                addStyle(SpanStyle(color = primary, fontWeight = FontWeight.SemiBold), start, end)
            }
        }
    }
    Text(annotated, fontFamily = FontFamily.Monospace, fontSize = 14.sp, lineHeight = 21.sp)
}
