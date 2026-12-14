package io.github.deanalvero.apkatlas.demoapp

import io.github.deanalvero.apkatlas.ApkReport
import io.github.deanalvero.apkatlas.ArchiveEntry
import kotlin.test.Test
import kotlin.test.assertEquals

class ArchiveIndexTest {
    private val archive = ArchiveIndex(
        ApkReport(1, "demo.apk", 500, 220, 440, 3, listOf(
            ArchiveEntry("classes.dex", false, 140, 160, 1, 8),
            ArchiveEntry("res/drawable/icon.xml", false, 60, 260, 1, 8),
            ArchiveEntry("AndroidManifest.xml", false, 20, 20, 1, 0),
            ArchiveEntry("res", true, 60, 260, 1, null),
            ArchiveEntry("res/drawable", true, 60, 260, 1, null),
        ))
    )

    @Test
    fun expandsOnlyVisibleDescendants() {
        fun visible(vararg expanded: String) = archive.rows(expanded.toSet(), "", Order.Name).map { it.name }
        val root = listOf("res", "AndroidManifest.xml", "classes.dex")
        assertEquals(root, visible())
        assertEquals(root, visible("res/drawable"))
        assertEquals("drawable", visible("res")[1])
        assertEquals("icon.xml", visible("res", "res/drawable")[2])
    }

    @Test
    fun searchesThroughCollapsedFoldersAndSortsSiblings() {
        assertEquals("res/drawable/icon.xml", archive.rows(emptySet(), "ICON", Order.Name).single().path)
        assertEquals("classes.dex", archive.rows(emptySet(), "", Order.Compressed).first().name)
        assertEquals("res", archive.rows(emptySet(), "", Order.Original).first().name)
    }

    @Test
    fun displaysBinaryUnits() {
        assertEquals("0 B", 0L.sizeLabel())
        assertEquals("1.0 KiB", 1024L.sizeLabel())
        assertEquals("1.5 MiB", 1572864L.sizeLabel())
        assertEquals("4.0 GiB", 4294967296L.sizeLabel())
    }
}
