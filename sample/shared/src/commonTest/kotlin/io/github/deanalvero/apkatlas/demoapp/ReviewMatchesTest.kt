package io.github.deanalvero.apkatlas.demoapp

import androidx.compose.runtime.AbstractApplier
import androidx.compose.runtime.Composition
import androidx.compose.runtime.Recomposer
import androidx.compose.runtime.State
import io.github.deanalvero.apkatlas.SecurityEvidence
import io.github.deanalvero.apkatlas.SecurityFinding
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class ReviewMatchesTest {
    @Test
    fun broadReferencesCanShrinkBeforeFilteringFinishes() = runTest {
        val broad = List(9) { i ->
            SecurityFinding("rule-$i", SecurityEvidence.STRING_LITERAL, "api$i", "classes.dex", "", emptyList())
        }
        val normal = broad.take(7)
        val dispatcher = StandardTestDispatcher(testScheduler)
        val recomposer = Recomposer(coroutineContext)
        val composition = Composition(object : AbstractApplier<Unit>(Unit) {
            override fun insertTopDown(index: Int, instance: Unit) = Unit
            override fun insertBottomUp(index: Int, instance: Unit) = Unit
            override fun remove(index: Int, count: Int) = Unit
            override fun move(from: Int, to: Int, count: Int) = Unit
            override fun onClear() = Unit
        }, recomposer)
        try {
            fun render(rows: List<SecurityFinding>, query: String = ""): State<List<Int>?> {
                lateinit var matches: State<List<Int>?>
                composition.setContent {
                    matches = rememberReviewMatches(rows, ReviewFilter(query), dispatcher)
                }
                return matches
            }

            for (rows in listOf(normal, broad, normal)) {
                val matches = render(rows)
                assertNull(matches.value)
                testScheduler.advanceUntilIdle()
                assertEquals(rows.indices.toList(), matches.value)
            }
            val filtered = render(normal, "api6")
            assertNull(filtered.value)
            testScheduler.advanceUntilIdle()
            assertEquals(listOf(6), filtered.value)

            val pending = render(broad, "api8")
            testScheduler.runCurrent()
            val latest = render(normal, "api8")
            testScheduler.advanceUntilIdle()
            assertNull(pending.value)
            assertEquals(emptyList(), latest.value)
        } finally {
            composition.dispose()
            recomposer.cancel()
        }
    }
}
