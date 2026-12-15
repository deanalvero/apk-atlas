package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.deanalvero.apkatlas.ApkReport
import io.github.deanalvero.apkatlas.ManifestInfo
import kotlin.math.roundToInt

private enum class Page { Overview, Files, Manifest, Permissions, DEX, Native, Resources, Signing, Security, Compare }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun Analyzer(
    index: ArchiveIndex,
    state: ExplorerState,
    onCompare: (Boolean) -> Unit,
    clearComparison: () -> Unit,
    onInspect: (DexAction) -> Unit,
    onPreview: (String) -> Unit,
    onReview: (Boolean) -> Unit,
    onReviewInspect: (DexAction) -> Unit,
) {
    var selected by rememberSaveable { mutableIntStateOf(0) }
    val tabs = rememberSaveableStateHolder()
    BoxWithConstraints(Modifier.widthIn(max = 1120.dp).fillMaxSize()) {
        val compact = maxWidth < 750.dp
        val inset = if (compact) 12.dp else 32.dp
        Column(Modifier.fillMaxSize()) {
            Box(Modifier.padding(horizontal = inset, vertical = if (compact) 12.dp else 22.dp)) {
                ArchiveHeading(index.report, compact)
            }
            val labels: @Composable () -> Unit = {
                Page.entries.forEachIndexed { position, page ->
                    Tab(
                        selected = selected == position,
                        onClick = { selected = position },
                        text = { Text(page.name, maxLines = 1) },
                    )
                }
            }
            PrimaryScrollableTabRow(selectedTabIndex = selected, edgePadding = 4.dp, tabs = labels)
            val page = Page.entries[selected]
            tabs.SaveableStateProvider(page.name) {
                val padding = PaddingValues(horizontal = inset, vertical = if (compact) 14.dp else 22.dp)
                when (page) {
                    Page.Overview -> Overview(index.report, padding, compact)
                    Page.Files -> Explorer(index, onPreview)
                    Page.Manifest -> ManifestPage(index, padding)
                    Page.Permissions -> PermissionsPage(index.report, padding)
                    Page.DEX -> DexPage(index, state.mappedReport ?: index.report, padding, state.inspection, onInspect)
                    Page.Resources -> ResourcesPage(index, padding)
                    Page.Security -> SecurityPage(
                        state, state.mappedReport ?: index.report, padding, onReview, onReviewInspect, onPreview,
                    )
                    Page.Signing -> SigningPage(index.report.signing, padding)
                    Page.Compare -> ComparePage(state.comparison, padding, onCompare, clearComparison)
                    Page.Native -> NativePage(index, padding)
                }
            }
        }
    }
}

@Composable
internal fun Panel(title: String, modifier: Modifier = Modifier, body: @Composable ColumnScope.() -> Unit) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            body()
        }
    }
}

@Composable
internal fun Detail(label: String, value: Any?) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(label, Modifier.weight(1f), color = MaterialTheme.colorScheme.onSurfaceVariant,
            style = MaterialTheme.typography.bodyMedium)
        Text(value?.toString() ?: "—", Modifier.weight(1.5f, fill = false),
            style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
    }
}

@Composable
internal fun Note(text: String) {
    Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun Overview(report: ApkReport, padding: PaddingValues, compact: Boolean) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = padding,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item { Summary(report, compact, overview = true) }
        items(report.warnings) {
            Surface(color = MaterialTheme.colorScheme.errorContainer, shape = RoundedCornerShape(14.dp)) {
                Text("${it.path} • ${it.message}", Modifier.fillMaxWidth().padding(16.dp))
            }
        }
        val manifest = report.manifest
        if (compact || manifest == null) {
            item { SizeChart(report) }
            if (manifest != null) item { ApplicationPanel(manifest) }
        } else {
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp), modifier = Modifier.height(IntrinsicSize.Min)) {
                    SizeChart(report, Modifier.weight(1f).fillMaxHeight())
                    ApplicationPanel(manifest, Modifier.weight(1f).fillMaxHeight())
                }
            }
        }
        if (report.downloadSizeEstimateBytes != null) {
            item { Note("The gzip estimate uses the browser default on web and level 9 elsewhere. Store delivery sizes may vary.") }
        }
    }
}

@Composable
private fun ApplicationPanel(info: ManifestInfo, modifier: Modifier = Modifier) {
    Panel("Application", modifier) {
        SelectionContainer {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(info.packageName, style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium, color = MaterialTheme.colorScheme.primary)
                HorizontalDivider()
                Detail("Label", info.label)
                Detail("Version name", info.versionName)
                Detail("Version code", info.versionCode)
                Detail("Min / target SDK", "${info.minSdk ?: "—"} / ${info.targetSdk ?: "—"}")
                Detail("Compile SDK", info.compileSdk)
                Detail("Launch activity", info.components.firstOrNull { it.launcher }?.name)
                Detail("Permissions", info.requestedPermissions.size)
            }
        }
    }
}

private val palette = listOf(
    Color(0xFF7351E9), Color(0xFF18ABA0), Color(0xFF4987E9),
    Color(0xFFF4A239), Color(0xFFDE6895), Color(0xFF8B94AF),
)

internal fun percentage(part: Long, total: Long): String {
    if (part == 0L || total == 0L) return "0%"
    val tenths = (1000.0 * part / total).roundToInt()
    return if (tenths == 0) "<0.1%" else "${tenths / 10}.${tenths % 10}%"
}

@Composable
private fun SizeChart(report: ApkReport, modifier: Modifier = Modifier) {
    Panel("Packed size", modifier) {
        val groups = report.sizeBreakdown
        val total = report.compressedBytes
        Row(Modifier.fillMaxWidth().height(20.dp).clip(CircleShape)) {
            groups.forEachIndexed { index, group ->
                if (group.compressedBytes > 0) {
                    Box(Modifier.weight(group.compressedBytes.toFloat()).fillMaxHeight().background(palette[index]))
                }
            }
        }
        groups.forEachIndexed { index, group ->
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Box(Modifier.size(10.dp).background(palette[index], CircleShape))
                Text(group.name, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                Text(group.compressedBytes.sizeLabel(), style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium)
                Box(Modifier.width(62.dp), contentAlignment = Alignment.CenterEnd) {
                    Note(percentage(group.compressedBytes, total))
                }
            }
        }
        HorizontalDivider()
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Note("Total packed files")
            Text(total.sizeLabel(), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
        }
    }
}
