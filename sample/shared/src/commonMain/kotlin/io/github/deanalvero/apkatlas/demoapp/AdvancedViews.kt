package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.foundation.Image
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.deanalvero.apkatlas.FilePreview
import io.github.deanalvero.apkatlas.PreviewKind
import io.github.deanalvero.apkatlas.SigningInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jetbrains.compose.resources.decodeToImageBitmap

@Composable
internal fun SigningPage(signing: SigningInfo?, padding: PaddingValues) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = padding,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Panel("Signing metadata") {
                Note("These are structural markers. Signature validity and certificate trust have not been verified.")
                if (signing == null) {
                    Note("Signing details unavailable. See Overview for warnings.")
                } else {
                    Detail("v1 signature file pairs", signing.jarSignatureFiles.size)
                    Detail("APK Signing Block", signing.blockBytes.toLong().sizeLabel())
                    Detail("Schemes in block", signing.signers.map { it.scheme }.distinct().joinToString().ifEmpty { "None detected" })
                    Note("v4 signatures are stored in a separate .idsig file.")
                }
            }
        }
        if (signing != null) {
            items(signing.jarSignatureFiles) { path -> Panel("v1 signature file") { Text(path) } }
            items(signing.signers) { signer ->
                Panel("${signer.scheme} signer") {
                    signer.minimumSdk?.let { Detail("SDK range", "$it – ${signer.maximumSdk}") }
                    Note("Leaf certificate SHA-256")
                    SelectionContainer {
                        Text(signer.certificateSha256 ?: "Unavailable on this platform",
                            fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        }
    }
}

@Composable
internal fun PreviewDialog(preview: FilePreview, close: () -> Unit) {
    var hex by remember(preview) { mutableStateOf(preview.kind == PreviewKind.HEX) }
    Dialog(onDismissRequest = close, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(
            modifier = Modifier.padding(16.dp).widthIn(max = 900.dp).fillMaxWidth().fillMaxHeight(0.9f),
            shape = MaterialTheme.shapes.extraLarge,
        ) {
            Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(preview.path, style = MaterialTheme.typography.titleMedium, maxLines = 2)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (preview.kind != PreviewKind.HEX) {
                        val label = when (preview.kind) {
                            PreviewKind.PNG -> "Image"
                            PreviewKind.ANDROID_XML -> "Decoded XML"
                            else -> "Text"
                        }
                        FilterChip(!hex, { hex = false }, label = { Text(label) })
                    }
                    FilterChip(hex, { hex = true }, label = { Text("Hex") })
                }
                if (hex) Note("Showing up to the first 4 KiB")
                else if (preview.truncated) Note("Showing the first 65,536 characters")
                Box(Modifier.weight(1f).fillMaxWidth()) {
                    val png = preview.png
                    if (png != null && !hex) {
                        PngPreview(png, preview.path)
                    } else key(hex) {
                        val text = if (hex) preview.hex else preview.text.orEmpty()
                        val scroll = Modifier.verticalScroll(rememberScrollState())
                        SelectionContainer {
                            Text(text.ifEmpty { "Empty file" },
                                modifier = if (hex) scroll.horizontalScroll(rememberScrollState()) else scroll,
                                fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                TextButton(onClick = close) { Text("Close preview") }
            }
        }
    }
}

@Composable
private fun PngPreview(data: ByteArray, path: String) {
    var failed by remember(data) { mutableStateOf(false) }
    val image by produceState<ImageBitmap?>(null, data) {
        value = withContext(Dispatchers.Default) {
            try {
                data.decodeToImageBitmap()
            } catch (_: Exception) {
                null
            }
        }
        failed = value == null
    }
    val bitmap = image
    when {
        bitmap != null -> Image(bitmap, path, Modifier.fillMaxSize())
        failed -> Note("Unable to decode this image. Switch to Hex to inspect the bytes.")
        else -> CircularProgressIndicator()
    }
}
