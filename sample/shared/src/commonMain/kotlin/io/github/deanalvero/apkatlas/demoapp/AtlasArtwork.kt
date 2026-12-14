package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.material3.LocalContentColor
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

internal enum class Glyph(val path: String) {
    Import("M12 16V3 M6.5 8.5L12 3L17.5 8.5 M3 15V19Q3 21 5 21H19Q21 21 21 19V15"),
    Export("M12 3V16 M6.5 10.5L12 16L17.5 10.5 M3 15V19Q3 21 5 21H19Q21 21 21 19V15"),
    Moon("M21 14A9 9 0 0 1 10 3A9.2 9.2 0 1 0 21 14Z"),
    Sun("M17 12A5 5 0 1 1 7 12A5 5 0 1 1 17 12 M12 1V3M12 21V23M1 12H3M21 12H23M4 4L5.5 5.5M18.5 18.5L20 20M4 20L5.5 18.5M18.5 5.5L20 4"),
    Shield("M12 2L20 5V11Q20 18 12 22Q4 18 4 11V5Z M8.5 11.5L11 14L15.5 9.5"),
    Box("M12 2L21 7V17L12 22L3 17V7Z M3 7L12 12L21 7 M12 12V22 M7.5 4.5L16.5 9.5"),
    Folder("M2 6Q2 4 4 4H9L12 7H20Q22 7 22 9V18Q22 20 20 20H4Q2 20 2 18Z M2 10H22"),
    File("M6 2H14L20 8V20Q20 22 18 22H6Q4 22 4 20V4Q4 2 6 2Z M14 2V8H20 M8 13H16 M8 17H14"),
    Search("M17 10A7 7 0 1 1 3 10A7 7 0 1 1 17 10 M15 15L21 21"),
    Sort("M3 6H21 M3 12H15 M3 18H9"),
    Next("M9 5L16 12L9 19"),
    Down("M5 9L12 16L19 9"),
    Close("M6 6L18 18 M18 6L6 18"),
    Back("M11 5L4 12L11 19 M4 12H21"),
    Layers("M12 2L22 7L12 12L2 7Z M2 12L12 17L22 12 M2 17L12 22L22 17"),
    Shrink("M3 9H9V3 M9 9L2 2 M21 15H15V21 M15 15L22 22 M15 3V9H21 M15 9L22 2 M3 15H9V21 M9 15L2 22"),
}

@Composable
internal fun Mark(
    glyph: Glyph,
    description: String? = null,
    tint: Color = LocalContentColor.current,
    side: Dp = 20.dp,
) {
    val path = remember(glyph) { PathParser().parsePathString(glyph.path).toPath() }
    Canvas(Modifier.size(side).semantics { if (description != null) contentDescription = description }) {
        scale(size.width / 24f, pivot = Offset.Zero) {
            drawPath(path, tint, style = Stroke(1.85f, cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
    }
}

@Composable
internal fun AtlasLogo(modifier: Modifier) {
    Canvas(modifier) {
        scale(size.width / 36f, pivot = Offset.Zero) {
            listOf(0xFF4424AE, 0xFF7552EE, 0xFFAB96FF).forEachIndexed { index, color ->
                translate(0f, 15f - index * 6.8f) {
                    val tile = Path().apply {
                        moveTo(2f, 10f)
                        lineTo(18f, 1.5f)
                        lineTo(34f, 10f)
                        lineTo(18f, 18.5f)
                        close()
                    }
                    drawPath(tile, Color(color))
                    drawPath(tile, Color(color), style = Stroke(2.3f, join = StrokeJoin.Round))
                }
            }
        }
    }
}

@Composable
internal fun PackageArt(modifier: Modifier) {
    Canvas(modifier) {
        val factor = minOf(size.width / 360f, size.height / 200f)
        translate(center.x, center.y) {
            scale(factor, pivot = Offset.Zero) {
                val purple = Color(0xFF6645E4)
                drawCircle(Brush.radialGradient(listOf(purple.copy(.16f), Color.Transparent), Offset.Zero, 155f), 155f, Offset.Zero)
                for (x in -11..11) for (y in -6..6) {
                    val fade = 1f - (x * x / 132f + y * y / 44f)
                    if (fade > 0) drawCircle(Color(0xFF9584DF).copy(.44f * fade), 1.2f, Offset(x * 15f, y * 15f))
                }
                fun spark(x: Float, y: Float, radius: Float, color: Color) {
                    val point = Path().apply {
                        moveTo(x, y - radius)
                        quadraticTo(x, y, x + radius, y)
                        quadraticTo(x, y, x, y + radius)
                        quadraticTo(x, y, x - radius, y)
                        quadraticTo(x, y, x, y - radius)
                    }
                    drawPath(point, color)
                }
                spark(-106f, -32f, 12f, Color(0xFF9B83FF))
                spark(100f, -54f, 8f, Color(0xFF795CEF))
                spark(115f, 24f, 12f, Color(0xFF36BFB4))
                spark(-98f, 45f, 6f, Color(0xFF36BFB4))
                val tile = Path().apply {
                    moveTo(-68f, -6f)
                    lineTo(-9f, -36f)
                    quadraticTo(0f, -40f, 9f, -36f)
                    lineTo(68f, -6f)
                    quadraticTo(79f, 0f, 68f, 6f)
                    lineTo(9f, 36f)
                    quadraticTo(0f, 40f, -9f, 36f)
                    lineTo(-68f, 6f)
                    quadraticTo(-79f, 0f, -68f, -6f)
                    close()
                }
                fun layer(y: Float, from: Color, to: Color, edge: Color) {
                    translate(0f, y) {
                        for (step in 1..10) translate(0f, 11f - step) {
                            drawPath(tile, Brush.horizontalGradient(listOf(to, edge, to), -74f, 74f))
                        }
                        drawPath(tile, Brush.linearGradient(listOf(from, to), Offset(-30f, -32f), Offset(24f, 42f)))
                        drawPath(tile, Color.White.copy(.5f), style = Stroke(1.3f))
                    }
                }
                layer(36f, Color(0xFFF0EBFF), Color(0xFFB3A0FF), Color(0xFF856CEF))
                layer(1f, Color(0xFFAB95FF), Color(0xFF7550F6), Color(0xFF5132C9))
                layer(-37f, Color(0xFF926AFF), purple, Color(0xFF3A239B))

                translate(0f, -37f) {
                    val line = Path().apply {
                        moveTo(0f, -21f)
                        lineTo(30f, -6f)
                        lineTo(30f, 6f)
                        lineTo(0f, 21f)
                        lineTo(-30f, 6f)
                        lineTo(-30f, -6f)
                        close()
                        moveTo(-30f, -6f)
                        lineTo(0f, 9f)
                        lineTo(30f, -6f)
                        moveTo(0f, 9f)
                        lineTo(0f, 21f)
                        moveTo(-15f, -13.5f)
                        lineTo(15f, 1.5f)
                    }
                    drawPath(line, Color.White, style = Stroke(3.5f, join = StrokeJoin.Round))
                }
            }
        }
    }
}
