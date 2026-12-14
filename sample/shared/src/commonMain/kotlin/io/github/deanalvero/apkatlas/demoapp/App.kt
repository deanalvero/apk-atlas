package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel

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
                    onImport = { model.open() },
                    onExport = model::export,
                )
            },
        ) { insets ->
            Box(Modifier.fillMaxSize().padding(insets).consumeWindowInsets(insets), contentAlignment = Alignment.Center) {
                val archive = state.archive
                if (archive == null) {
                    Welcome(enabled = state.operation == null, onOpen = model::open)
                } else {
                    key(archive) { Explorer(archive) }
                }
                if (state.operation == Operation.Reading || state.operation == Operation.Exporting) {
                    val reading = state.operation == Operation.Reading
                    Dialog(onDismissRequest = { if (reading) model.cancel() }) {
                        Surface(shape = RoundedCornerShape(24.dp)) {
                            Column(Modifier.padding(32.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                                CircularProgressIndicator()
                                Spacer(Modifier.height(18.dp))
                                Text(if (reading) "Reading archive…" else "Preparing report…")
                                if (reading) TextButton(onClick = { model.cancel() }) { Text("Cancel") }
                            }
                        }
                    }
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
    onExport: () -> Unit,
) {
    Surface {
        Column(Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))) {
            BoxWithConstraints(Modifier.fillMaxWidth()) {
                val compact = maxWidth < 600.dp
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
                        Button(onClick = onExport, enabled = enabled) {
                            Mark(Glyph.Export, side = 18.dp)
                            Spacer(Modifier.width(8.dp))
                            Text("Export JSON")
                        }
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
private fun Welcome(enabled: Boolean, onOpen: (Boolean) -> Unit) {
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
                    "Browse files and folders, compare compressed and original sizes, and export a JSON report.",
                    modifier = Modifier.widthIn(max = 408.dp),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyLarge,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.height(28.dp))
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
