package io.github.deanalvero.apkatlas.demoapp

import io.github.deanalvero.apkatlas.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import java.io.File
import kotlin.test.*

class BytecodeIntegrationTest {
    private val file = File("src/commonMain/composeResources/files/summit.apk")
    private val fixture = "io.github.deanalvero.apkatlas.fixture"
    private val ascent = DexTarget("classes2.dex", "$fixture.Trail", "ascent(int, int): int")
    private val create = DexTarget("classes.dex", "$fixture.MainActivity", "onCreate(android.os.Bundle): void")

    @Test
    fun matchesDexdumpAcrossStoredAndDeflatedDexFiles() = runTest {
        val apk = LocalApk(file)
        val report = apk.analyzeApk()
        val usages = apk.withApk { size, source -> report.findUsages(ascent, size, source) }
        assertEquals(listOf(DexUsage(create, 7, "invoke-static")), usages.sites)
        assertFalse(usages.truncated)
        assertEquals(0, usages.unindexedFiles)
        val code = apk.withApk { size, source -> report.disassemble(usages.sites.single().caller, size, source) }
        assertEquals(3, code.registers)
        assertEquals(2, code.inputWords)
        assertEquals(2, code.outputWords)
        val rows = code.instructions.associateBy { it.offset }
        assertEquals("{v2, v0}, $fixture.Trail.ascent(int, int): int", rows.getValue(7).operands)
        assertEquals(20, rows.getValue(15).target)
        assertEquals("v2, \"Valley\"", rows.getValue(20).operands)
        val method = apk.withApk { size, source -> report.disassemble(ascent, size, source) }
        assertEquals(listOf(0, 1, 2, 5, 6), method.instructions.map { it.offset })
        assertEquals("{v1, v0}, java.lang.Math.max(int, int): int", method.instructions[2].operands)
        val inspection = InspectionState(code, 7, usages)
        assertEquals(InspectionState(usages = usages), inspection.back())
        assertEquals(InspectionState(), inspection.back().back())
    }

    @Test
    fun findsFieldReadsAndWritesAndReferenceOnlyMethods() = runTest {
        val apk = LocalApk(file)
        val report = apk.analyzeApk()
        apk.withApk { size, source ->
            val field = create.copy(signature = "gain: int", method = false)
            val sites = report.findUsages(field, size, source).sites
            assertEquals(listOf(DexUsage(create, 11, "iput"), DexUsage(create, 13, "iget")), sites)
            val max = ascent.copy(owner = "java.lang.Math", signature = "max(int, int): int")
            assertEquals(DexUsage(ascent, 2, "invoke-static"), report.findUsages(max, size, source).sites.single())
            assertTrue(report.findUsages(create, size, source).sites.isEmpty())
            assertFailsWith<InvalidApkException> { report.disassemble(max, size, source) }
            assertFailsWith<InvalidApkException> { report.disassemble(field, size, source) }
            assertFailsWith<InvalidApkException> {
                report.findUsages(max.copy(signature = "max(long, long): long"), size, source)
            }
        }
    }

    @Test
    fun rejectsChangedDexAndPropagatesCancellation() = runTest {
        val apk = LocalApk(file)
        val report = apk.analyzeApk()
        val changed = report.copy(entries = report.entries.map {
            if (it.path == "classes.dex") it.copy(crc32 = 0) else it
        })
        apk.withApk { size, source ->
            assertFailsWith<InvalidApkException> { changed.disassemble(create, size, source) }
            assertFailsWith<InvalidApkException> { report.findUsages(ascent, size - 1, source) }
            assertFailsWith<CancellationException> {
                report.findUsages(ascent, size) { _, _ -> throw CancellationException() }
            }
        }
        assertNull(report.bytecode)
        assertNull(report.usages)
    }
}
