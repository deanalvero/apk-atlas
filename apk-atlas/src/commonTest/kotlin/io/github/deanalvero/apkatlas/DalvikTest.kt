package io.github.deanalvero.apkatlas

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlin.test.*

class DalvikTest {
    private fun code(vararg units: Int): Dalvik {
        val bytes = ByteArray(16 + units.size * 2)
        bytes[0] = 16
        bytes[12] = units.size.toByte()
        units.forEachIndexed { index, unit ->
            bytes[16 + index * 2] = unit.toByte()
            bytes[17 + index * 2] = (unit ushr 8).toByte()
        }
        return Dalvik(bytes, 0)
    }

    private suspend fun Dalvik.listing() = decode { pool, id -> "$pool@$id" }

    @Test
    fun registerFormatsSignedLiteralsAndTargets() = runTest {
        val rows = code(
            0xf112, 0x0213, 0x8000, 0x0318, 0, 0, 0, 0x8000,
            0x5371, 2, 0x4210, 0x0377, 3, 8, 0xf228, 0x000e,
        ).listing()
        assertEquals(listOf(0, 1, 3, 8, 11, 14, 15), rows.map { it.offset })
        assertEquals("v1, #-1", rows[0].operands)
        assertEquals("v2, #-32768", rows[1].operands)
        assertEquals("v3, #-9223372036854775808", rows[2].operands)
        assertEquals("{v0, v1, v2, v4, v3}, METHOD@2", rows[3].operands)
        assertEquals("{v8 .. v10}, METHOD@3", rows[4].operands)
        assertEquals(0, rows[5].target)
    }

    @Test
    fun payloadsAreDataEvenWhenTheyLookLikeCalls() = runTest {
        val block = code(0x26, 4, 0, 0xe, 0x300, 1, 5, 0, 0x71, 9, 0)
        val rows = block.listing()
        assertEquals(listOf(3, 1, 7), rows.map { it.width })
        assertEquals(4, rows.first().target)
        assertContains(rows.last().operands, "5 elements")
        block.walk { pc, op, _ -> assertFalse(block.matches(pc, op, true, 9)) }
        val packed = code(0x2b, 4, 0, 0xe, 0x100, 1, 42, 0, 3, 0).listing()
        assertContains(packed.last().operands, "42: 3")
        val sparse = code(0x2c, 4, 0, 0xe, 0x200, 1, 0xffff, 0xffff, 3, 0).listing()
        assertContains(sparse.last().operands, "-1: 3")
    }

    @Test
    fun rejectsBadWidthsReservedOpcodesAndInvalidJumps() = runTest {
        for (block in listOf(
            code(0x18, 5), code(0x3e), code(0x28 + 0x200, 0x13, 0),
            code(0x300, 8, 0xffff, 0xffff), code(0x100, 65535),
            code(0x2b, 4, 0, 0xe, 0x200, 0), code(0x6071, 0, 0), code(0x28 + 0xff00),
        )) assertFailsWith<InvalidApkException> { block.listing() }
    }

    @Test
    fun differentiatesFieldMethodAndCustomPools() = runTest {
        val block = code(0x52, 4, 0x71, 4, 0, 0xfa, 4, 0, 2, 0xfc, 4, 0, 0xff, 3)
        val fields = mutableListOf<Int>()
        val methods = mutableListOf<Int>()
        block.walk { pc, op, _ ->
            if (block.matches(pc, op, true, 4)) methods += pc
            if (block.matches(pc, op, false, 4)) fields += pc
        }
        assertEquals(listOf(0), fields)
        assertEquals(listOf(2, 5), methods)
        val rows = block.listing()
        assertContains(rows[2].operands, "METHOD@4, PROTOTYPE@2")
        assertContains(rows.last().operands, "PROTOTYPE@3")
    }

    @Test
    fun escapesAllInspectionStringsAndRoundTrips() {
        val target = DexTarget("classes.dex", "<owner>", "<init>(): void")
        val row = DexInstruction(0, 2, "const-string", "<script>")
        val report = ApkReport(4, "test.apk", 1, 1, 1, 1, emptyList(),
            bytecode = DexBytecode(target, 1, 1, 0, listOf(row)),
            usages = DexUsages(target, listOf(DexUsage(target, 2, "invoke-direct")), 1, true))
        assertEquals(report, Json.decodeFromString<ApkReport>(report.toJson()))
        val html = report.toHtml()
        assertContains(html, "&lt;script&gt;")
        assertContains(html, "&lt;owner&gt;")
        assertContains(html, "Results truncated")
        assertFalse("<script>" in html)
    }
}
