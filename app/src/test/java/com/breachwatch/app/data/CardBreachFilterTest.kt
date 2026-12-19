package com.breachwatch.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

class CardBreachFilterTest {
    private val us = fakeAlert(id = "us", countryCode = "US", severity = "HIGH")
    private val unknown = fakeAlert(
        id = "unknown", countryCode = "", usState = "",
        source = "Have I Been Pwned", severity = "CRITICAL"
    )
    private val nonUs = fakeAlert(id = "ca", countryCode = "CA", usState = "")
    private val all = listOf(us, unknown, nonUs)
    private fun visible(state: CardBreachFilter.State) =
        CardBreachFilter.filter(all, state, emptySet(), emptyList())

    @Test fun defaultScopeShowsUsAndCountryNotStatedOnly() {
        assertEquals(
            listOf("us", "unknown"),
            visible(CardBreachFilter.State()).map { it.id }
        )
    }

    @Test fun scopeOffShowsKnownNonUsToo() {
        assertEquals(
            3, visible(CardBreachFilter.State(usaScope = false)).size
        )
    }

    @Test fun criticalCountMatchesListItOpens() {
        val state = CardBreachFilter.State()
        val candidate = state.copy(mode = "CRITICAL")
        val count = CardBreachFilter.countAfterTap(
            all, state, emptySet(), emptyList(), candidate
        )
        assertEquals(1, count)
        assertEquals(count, visible(candidate).size)
    }

    @Test fun savedModeBypassesScope() {
        val state = CardBreachFilter.State(mode = "SAVED")
        assertEquals(3, visible(state).size)
    }

    @Test fun searchCountryNotStatedTokens() {
        assertEquals(
            listOf("unknown"),
            visible(CardBreachFilter.State(query = "country not stated"))
                .map { it.id }
        )
        assertEquals(
            listOf("unknown"),
            visible(CardBreachFilter.State(query = "unknown")).map { it.id }
        )
    }

    @Test fun turningScopeOnClearsNonUsCountryChip() {
        val state = CardBreachFilter.State(usaScope = false, country = "CA")
        assertEquals(
            "ALL", CardBreachFilter.onScopeToggled(state, true).country
        )
        val usState = CardBreachFilter.State(usaScope = false, country = "US")
        assertEquals(
            "US", CardBreachFilter.onScopeToggled(usState, true).country
        )
    }

    @Test fun countryChipRelaxesScopeOnlyWhenNeeded() {
        val state = CardBreachFilter.State()
        assertFalse(CardBreachFilter.onCountryPicked(state, "CA").usaScope)
        assertTrue(CardBreachFilter.onCountryPicked(state, "US").usaScope)
        assertTrue(
            CardBreachFilter.onCountryPicked(state, "Unknown").usaScope
        )
    }

    @Test fun stateChipClearsCountry() {
        val state = CardBreachFilter.State(country = "CA", usaScope = false)
        val next = CardBreachFilter.onStatePicked(state, "TX")
        assertEquals("ALL", next.country)
        assertEquals("TX", next.state)
    }

    @Test fun deepLinkRelaxesOnlyWhenHidden() {
        val state = CardBreachFilter.State()
        assertTrue(CardBreachFilter.highlightNeedsRelax(state, nonUs))
        assertFalse(CardBreachFilter.highlightNeedsRelax(state, us))
        assertFalse(CardBreachFilter.highlightNeedsRelax(state, unknown))
        val relaxed = CardBreachFilter.relaxForHighlight(state, nonUs)
        assertFalse(relaxed.usaScope)
        assertEquals("ALL", relaxed.country)
    }

    @Test fun dueSoonPredicate() {
        val due = fakeAlert(
            id = "kev", source = "CISA KEV", cisaDueDate = "2026-12-20"
        )
        val state = CardBreachFilter.State(dueSoonOnly = true)
        val today = LocalDate.parse("2026-12-19")
        assertTrue(
            CardBreachFilter.matches(due, state, emptySet(), emptyList(),
                today = today)
        )
        assertFalse(
            CardBreachFilter.matches(us, state, emptySet(), emptyList(),
                today = today)
        )
    }

    @Test fun countryGuessNever() {
        assertFalse(BreachMetadata.isUs(unknown))
        assertTrue(BreachMetadata.isCountryNotStated(unknown))
        assertTrue(BreachMetadata.isUsOrCountryNotStated(unknown))
        assertFalse(BreachMetadata.isUsOrCountryNotStated(nonUs))
    }
}
