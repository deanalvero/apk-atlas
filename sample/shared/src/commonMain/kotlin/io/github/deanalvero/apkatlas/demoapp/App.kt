package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.deanalvero.apkatlas.AnalysisProgress
import io.github.deanalvero.apkatlas.AnalysisStage
import io.github.deanalvero.apkatlas.SecurityProgress

private val Light = lightColorScheme(
    primary = Color(0xFF6141DB), onPrimary = Color.White,
    primaryContainer = Color(0xFFEEE9FF), onPrimaryContainer = Color(0xFF4F35BD),
    surface = Color.White, surfaceContainerLow = Color(0xFFF6F7FC),
    surfaceContainer = Color(0xFFF1F2F8), onSurface = Color(0xFF1C2037),
    onSurfaceVariant = Color(0xFF60657D), outline = Color(0xFF9195AC),
    outlineVariant = Color(0xFFE0E2EF),
)

private val Dark = darkColorScheme(
    primary = Color(0xFFBEACFF), onPrimary = Color(0xFF21134A),
    primaryContainer = Color(0xFF362D60), onPrimaryContainer = Color(0xFFE5DBFF),
    surface = Color(0xFF202133), surfaceContainerLow = Color(0xFF151622),
    surfaceContainer = Color(0xFF2A2B40), onSurface = Color(0xFFF2F0FF),
    onSurfaceVariant = Color(0xFFB9BCD2), outlineVariant = Color(0xFF3C3E58),
)

@Composable
fun App() {
    val dialogs = rememberFileDialogs()
    val model = viewModel { ExplorerViewModel(dialogs) }
    val state by model.state.collectAsStateWithLifecycle()
    val systemDark = isSystemInDarkTheme()
    var perFile by rememberSaveable { mutableStateOf(false) }
    var dark by rememberSaveable(systemDark) { mutableStateOf(systemDark) }
    val notifications = remember { SnackbarHostState() }
    LaunchedEffect(state.message) {
        state.message?.let {
            notifications.showSnackbar(it, withDismissAction = true, duration = SnackbarDuration.Short)
            model.dismissMessage()
        }
    }

    MaterialTheme(colorScheme = if (dark) Dark else Light) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
            contentColor = MaterialTheme.colorScheme.onSurface,
            snackbarHost = { SnackbarHost(notifications) },
            topBar = {
                AtlasBar(
                    hasReport = state.archive != null,
                    enabled = state.operation == null,
                    dark = dark,
                    onTheme = { dark = !dark },
                    onClose = model::close,
                    onImport = { model.open(sample = false, perFile = perFile) },
                    onExport = model::export,
                )
            },
        ) { insets ->
            Box(Modifier.fillMaxSize().padding(insets).consumeWindowInsets(insets), contentAlignment = Alignment.Center) {
                val archive = state.archive
                if (archive == null) {
                    Welcome(
                        enabled = state.operation == null,
                        perFile = perFile,
                        onToggle = { perFile = it },
                        onOpen = { sample -> model.open(sample, perFile) },
                    )
                } else {
                    key(archive) {
                        Analyzer(
                            archive, state, model::compare, model::clearComparison, model::inspect, model::preview,
                            model::review, model::inspectReview,
                        )
                    }
                }
                state.preview?.let { PreviewDialog(it) { model.preview(null) } }
                val operation = state.operation
                if (operation != null && operation != Operation.Picking) {
                    ProgressDialog(operation, state.progress, state.reviewProgress, onCancel = model::cancel)
                }
            }
        }
    }
}

@Composable
private fun AtlasBar(
    hasReport: Boolean,
    enabled: Boolean,
    dark: Boolean,
    onTheme: () -> Unit,
    onClose: () -> Unit,
    onImport: () -> Unit,
    onExport: (ReportFormat) -> Unit,
) {
    Surface {
        Column(Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))) {
            BoxWithConstraints(Modifier.fillMaxWidth()) {
                val compact = maxWidth < 660.dp
                Row(
                    modifier = Modifier.fillMaxWidth().height(if (compact) 64.dp else 76.dp)
                        .padding(horizontal = if (compact) 8.dp else 32.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (hasReport) {
                        IconButton(onClick = onClose, enabled = enabled) { Mark(Glyph.Back, "Close archive") }
                    }
                    if (!compact || !hasReport) {
                        AtlasLogo(Modifier.size(36.dp))
                        Text("APK Atlas", fontSize = 22.sp, fontWeight = FontWeight.Bold, letterSpacing = (-0.7).sp)
                    }
                    Spacer(Modifier.weight(1f))
                    if (hasReport) {
                        if (compact) {
                            IconButton(onClick = onImport, enabled = enabled) { Mark(Glyph.Import, "Import APK") }
                        } else {
                            OutlinedButton(onClick = onImport, enabled = enabled) { Text("Import APK") }
                        }
                        ExportButton(compact, enabled, onExport)
                    }
                    IconButton(onClick = onTheme) {
                        Mark(if (dark) Glyph.Sun else Glyph.Moon, if (dark) "Use light theme" else "Use dark theme", side = 22.dp)
                    }
                }
            }
            HorizontalDivider()
        }
    }
}

@Composable
private fun Welcome(
    enabled: Boolean,
    perFile: Boolean,
    onToggle: (Boolean) -> Unit,
    onOpen: (Boolean) -> Unit,
) {
    Column(
        modifier = Modifier.widthIn(max = 680.dp).fillMaxWidth().verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 30.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Surface(
            shape = RoundedCornerShape(28.dp),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 22.dp, vertical = 36.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                PackageArt(Modifier.widthIn(max = 390.dp).fillMaxWidth().aspectRatio(1.85f))
                Spacer(Modifier.height(18.dp))
                Text("Explore an APK", fontWeight = FontWeight.Bold, fontSize = 32.sp,
                    lineHeight = 40.sp, letterSpacing = (-1).sp, textAlign = TextAlign.Center)
                Spacer(Modifier.height(10.dp))
                Text(
                    "Browse code and resources, compare two APKs and export a report.",
                    modifier = Modifier.widthIn(max = 408.dp),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyLarge,
                    textAlign = TextAlign.Center,
                )
                Row(
                    modifier = Modifier.padding(vertical = 10.dp)
                        .toggleable(perFile, enabled = enabled, role = Role.Checkbox, onValueChange = onToggle)
                        .heightIn(min = 48.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Checkbox(checked = perFile, onCheckedChange = null, enabled = enabled)
                    Text("Estimate download size per file", style = MaterialTheme.typography.bodyMedium)
                }
                Button(
                    onClick = { onOpen(false) }, enabled = enabled,
                    modifier = Modifier.widthIn(min = 194.dp).heightIn(min = 52.dp),
                    shape = RoundedCornerShape(15.dp),
                ) {
                    Mark(Glyph.Import)
                    Spacer(Modifier.width(10.dp))
                    Text("Import APK", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                }
                Spacer(Modifier.height(6.dp))
                TextButton(onClick = { onOpen(true) }, enabled = enabled) {
                    Text("Open sample APK")
                    Spacer(Modifier.width(5.dp))
                    Mark(Glyph.Next, side = 14.dp)
                }
            }
        }
        Spacer(Modifier.height(22.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Mark(Glyph.Shield, tint = MaterialTheme.colorScheme.onSurfaceVariant, side = 17.dp)
            Spacer(Modifier.width(7.dp))
            Text("Your files stay on this device", style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun ExportButton(compact: Boolean, enabled: Boolean, onExport: (ReportFormat) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Box {
        Button(onClick = { expanded = true }, enabled = enabled) {
            Mark(Glyph.Export, side = 18.dp)
            Spacer(Modifier.width(8.dp))
            Text(if (compact) "Export" else "Export report")
        }
        DropdownMenu(expanded, onDismissRequest = { expanded = false }) {
            for (format in ReportFormat.entries) {
                DropdownMenuItem(
                    text = { Text("$format report") },
                    onClick = {
                        expanded = false
                        onExport(format)
                    },
                )
            }
        }
    }
}

@Composable
private fun ProgressDialog(
    operation: Operation,
    progress: AnalysisProgress?,
    review: SecurityProgress?,
    onCancel: () -> Unit,
) {
    val reading = operation != Operation.Exporting
    val label = when {
        !reading -> "Preparing report…"
        operation == Operation.Reviewing -> "Reviewing security references…"
        operation == Operation.Mapping -> "Restoring DEX names…"
        operation == Operation.Previewing -> "Opening file preview…"
        operation == Operation.Inspecting -> "Inspecting bytecode…"
        else -> when (progress?.stage) {
            null, AnalysisStage.DIRECTORY -> "Reading archive…"
            AnalysisStage.RESOURCES -> "Decoding resources…"
            AnalysisStage.MANIFEST -> "Decoding manifest…"
            AnalysisStage.DEX -> "Analyzing DEX ${progress.completed + 1} of ${progress.total}…"
            AnalysisStage.ENTRIES -> "Recompressing file ${progress.completed + 1} of ${progress.total}…"
            AnalysisStage.DOWNLOAD -> "Estimating download size…"
        }
    }
    Dialog(onDismissRequest = { if (reading) onCancel() }) {
        Surface(shape = RoundedCornerShape(24.dp)) {
            Column(Modifier.padding(28.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Text(label, style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(20.dp))
                if (review != null && review.total > 0) {
                    Note(review.path.take(96))
                    Spacer(Modifier.height(12.dp))
                    LinearProgressIndicator(progress = { review.completed.toFloat() / review.total })
                } else if (progress != null && progress.total > 0) {
                    LinearProgressIndicator(progress = { progress.completed.toFloat() / progress.total })
                } else {
                    LinearProgressIndicator()
                }
                if (reading) {
                    Spacer(Modifier.height(12.dp))
                    TextButton(onClick = onCancel) { Text("Cancel") }
                }
            }
        }
    }
}
