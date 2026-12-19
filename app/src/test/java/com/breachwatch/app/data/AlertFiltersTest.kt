package com.breachwatch.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

/**
 * Batch A first wave B (filter predicate), C (KPI counts) and
 * E (escalation thresholds, pure part), v3.2. Pattern-fake.
 */
class AlertFiltersTest {

    private fun feed(
        alert: BreachAlert, severity: String = "ALL",
        state: String = "ALL", query: String = "",
        keywords: List<String> = emptyList()
    ) = CardBreachFilter.feedMatches(
        alert, severity, state, query, keywords
    )

    private fun card(
        alert: BreachAlert,
        state: CardBreachFilter.State = CardBreachFilter.State(),
        reviewed: Set<String> = emptySet(),
        keywords: List<String> = emptyList()
    ) = CardBreachFilter.matches(alert, state, reviewed, keywords)

    // ---- B: Feed predicate ----
    @Test fun b01FeedAllPasses() {
        assertTrue(feed(fakeAlert()))
    }

    @Test fun b02FeedCriticalExcludesCappedClaim() {
        val claim = fakeAlert(
            severity = "CRITICAL", source = "Ransomware.live",
            url = "https://ransomware.live/"
        )
        assertFalse(feed(claim, severity = "CRITICAL"))
    }

    @Test fun b03FeedHighIncludesCappedClaim() {
        val claim = fakeAlert(
            severity = "CRITICAL", source = "Ransomware.live",
            url = "https://ransomware.live/"
        )
        assertTrue(feed(claim, severity = "HIGH"))
    }

    @Test fun b04WatchlistWholeWordBank() {
        assertTrue(
            feed(
                fakeAlert(title = "Example Bank breach"),
                severity = "WATCHLIST", keywords = listOf("Bank")
            )
        )
    }

    @Test fun b05WatchlistBankruptcyNoMatch() {
        assertFalse(
            feed(
                fakeAlert(title = "Example bankruptcy filing"),
                severity = "WATCHLIST", keywords = listOf("Bank")
            )
        )
    }

    @Test fun b06SearchMultiWordAnd() {
        assertTrue(feed(fakeAlert(), query = "texas example"))
        assertFalse(feed(fakeAlert(), query = "texas missingword"))
    }

    @Test fun b07SearchStateNameMatchesCode() {
        assertTrue(feed(fakeAlert(usState = "TX"), query = "Texas"))
    }

    @Test fun b08SearchDataTypeLabel() {
        assertTrue(
            feed(
                fakeAlert(dataTypes = listOf("Credentials")),
                query = "credentials"
            )
        )
    }

    @Test fun b09FeedStateFilterOnlyThatState() {
        assertTrue(feed(fakeAlert(usState = "TX"), state = "TX"))
        assertFalse(feed(fakeAlert(usState = "CA"), state = "TX"))
    }

    @Test fun b10NationwideBucketCisaAndStatelessClaim() {
        val cisa = fakeAlert(
            source = "CISA KEV", verificationTier = "CISA KEV",
            usState = ""
        )
        val claim = fakeAlert(
            source = "Ransomware.live", usState = "",
            url = "https://ransomware.live/"
        )
        assertEquals("Nationwide", BreachMetadata.usStateKey(cisa))
        assertEquals("Nationwide", BreachMetadata.usStateKey(claim))
    }

    @Test fun b11NonUsOutsideStateFilter() {
        val gb = fakeAlert(countryCode = "GB", usState = "")
        assertFalse(feed(gb, state = "TX"))
        assertEquals("", BreachMetadata.usStateKey(gb))
    }

    @Test fun b12SeveritySearchStateAllMustPass() {
        val alert = fakeAlert(severity = "HIGH", usState = "TX")
        assertTrue(feed(alert, "HIGH", "TX", "example"))
        assertFalse(feed(alert, "HIGH", "CA", "example"))
        assertFalse(feed(alert, "MEDIUM", "TX", "example"))
    }

    @Test fun b13EmptyQueryPasses() {
        assertTrue(feed(fakeAlert(), query = ""))
        assertTrue(BreachMetadata.matchesSearch(fakeAlert(), "   "))
    }

    @Test fun b14SearchCaseAndExtraSpaces() {
        assertTrue(feed(fakeAlert(), query = "  TEXAS   Example "))
    }

    // ---- B: Card predicate ----
    @Test fun b15CardScopeUsPasses() {
        assertTrue(card(fakeAlert(countryCode = "US")))
    }

    @Test fun b16CardScopeKnownNonUsFails() {
        assertFalse(card(fakeAlert(countryCode = "GB", usState = "")))
    }

    @Test fun b17CardScopeCountryNotStatedPasses() {
        // v3.1 pin: USA + country not stated.
        assertTrue(
            card(fakeAlert(countryCode = "Unknown", usState = ""))
        )
    }

    @Test fun b18SavedBypassesScopeCountryKpiState() {
        val saved = CardBreachFilter.State(
            mode = "SAVED", country = "US", kpi = "UNREVIEWED",
            state = "CA"
        )
        val alert = fakeAlert(
            id = "s1", countryCode = "GB", usState = ""
        )
        assertTrue(card(alert, saved, reviewed = setOf("s1")))
    }

    @Test fun b19SavedSearchStillApplies() {
        val saved = CardBreachFilter.State(
            mode = "SAVED", query = "missingword"
        )
        assertFalse(card(fakeAlert(), saved))
    }

    @Test fun b20SavedSubFilterStillApplies() {
        val saved = CardBreachFilter.State(mode = "SAVED", sub = "KEV")
        assertFalse(card(fakeAlert(), saved))
    }

    @Test fun b21CountryChipExactCode() {
        val state = CardBreachFilter.State(
            usaScope = false, country = "GB"
        )
        assertTrue(card(fakeAlert(countryCode = "GB", usState = ""), state))
        assertFalse(card(fakeAlert(countryCode = "US"), state))
    }

    @Test fun b22CardModeSectorOnlyClaimOutside() {
        val claim = fakeAlert(
            source = "Ransomware.live",
            summary = "Sector: Financial Services. Country: US.",
            dataTypes = listOf("Ransomware"),
            url = "https://ransomware.live/"
        )
        assertFalse(
            card(claim, CardBreachFilter.State(mode = "CARD"))
        )
    }

    @Test fun b23CardModeMedfinancialOutside() {
        val alert = fakeAlert(
            title = "Medfinancial, LLC",
            summary = "Example filing.",
            dataTypes = listOf("Names")
        )
        assertFalse(
            card(alert, CardBreachFilter.State(mode = "CARD"))
        )
    }

    @Test fun b24CardModeCisaGpuDriversOutside() {
        val alert = fakeAlert(
            source = "CISA KEV", verificationTier = "CISA KEV",
            title = "Example GPU Drivers vulnerability",
            summary = "Example advisory.",
            dataTypes = listOf("Vulnerability")
        )
        assertFalse(
            card(alert, CardBreachFilter.State(mode = "CARD"))
        )
    }

    @Test fun b25CardModeBankCardsHeadlineInside() {
        val alert = fakeAlert(
            source = "BleepingComputer",
            title = "Example breach exposes bank cards",
            summary = "Example report.",
            dataTypes = emptyList(),
            url = "https://www.bleepingcomputer.com/news/example/"
        )
        assertTrue(
            card(alert, CardBreachFilter.State(mode = "CARD"))
        )
    }

    @Test fun b26SubPaymentCard() {
        val state = CardBreachFilter.State(sub = "CARD")
        assertTrue(
            card(fakeAlert(dataTypes = listOf("Payment Card / Financial")), state)
        )
        assertFalse(
            card(fakeAlert(dataTypes = listOf("Names")), state)
        )
    }

    @Test fun b27SubSsnIdentity() {
        val state = CardBreachFilter.State(sub = "SSN")
        assertTrue(
            card(fakeAlert(dataTypes = listOf("SSN / Identity")), state)
        )
        assertFalse(
            card(fakeAlert(dataTypes = listOf("Names")), state)
        )
    }

    @Test fun b28SubHipaaMedical() {
        val state = CardBreachFilter.State(sub = "HIPAA")
        assertTrue(
            card(fakeAlert(dataTypes = listOf("Medical / HIPAA")), state)
        )
        // Health insurance is not a HIPAA medical record (v3.0).
        assertFalse(
            card(
                fakeAlert(
                    dataTypes = listOf("Health insurance information")
                ), state
            )
        )
    }

    @Test fun b29SubCisaKev() {
        val state = CardBreachFilter.State(sub = "KEV")
        assertTrue(
            card(
                fakeAlert(
                    source = "CISA KEV",
                    verificationTier = "CISA KEV"
                ), state
            )
        )
        assertFalse(card(fakeAlert(), state))
    }

    @Test fun b30SubCredentialsPii() {
        val state = CardBreachFilter.State(sub = "CREDENTIALS")
        assertTrue(
            card(fakeAlert(dataTypes = listOf("Credentials")), state)
        )
        assertFalse(
            card(fakeAlert(dataTypes = listOf("Vulnerability")), state)
        )
    }

    @Test fun b31SubRansomware() {
        val state = CardBreachFilter.State(sub = "RANSOMWARE")
        assertTrue(
            card(
                fakeAlert(
                    source = "Ransomware.live",
                    url = "https://ransomware.live/"
                ), state
            )
        )
        assertFalse(card(fakeAlert(), state))
    }

    private fun group(
        id: String, severity: String, published: String,
        count: Long = 0
    ) = IncidentGrouping.group(
        listOf(
            fakeAlert(
                id = id, severity = severity,
                publishedAt = published, affectedCount = count
            )
        )
    ).first()

    @Test fun b32SortNewestCriticalFirst() {
        val groups = listOf(
            group("new", "MEDIUM", "2026-12-19T00:00:00Z"),
            group("crit", "CRITICAL", "2026-12-01T00:00:00Z")
        )
        val sorted = CardBreachFilter.sortGroups(
            groups, "NEWEST", emptySet()
        )
        assertEquals("crit", sorted.first().notices.first().id)
    }

    @Test fun b33SortImpactCountDesc() {
        val groups = listOf(
            group("small", "MEDIUM", "2026-12-19T00:00:00Z", 10),
            group("big", "MEDIUM", "2026-12-01T00:00:00Z", 999)
        )
        val sorted = CardBreachFilter.sortGroups(
            groups, "IMPACT", emptySet()
        )
        assertEquals("big", sorted.first().notices.first().id)
    }

    @Test fun b34SortUnreviewedFirst() {
        val groups = listOf(
            group("seen", "MEDIUM", "2026-12-19T00:00:00Z"),
            group("fresh", "MEDIUM", "2026-12-01T00:00:00Z")
        )
        val sorted = CardBreachFilter.sortGroups(
            groups, "UNREVIEWED", setOf("seen")
        )
        assertEquals("fresh", sorted.first().notices.first().id)
    }

    @Test fun b35New24BoundaryInjectedNow() {
        val now = Instant.parse("2026-12-19T12:00:00Z").toEpochMilli()
        val inside = fakeAlert(publishedAt = "2026-12-18T12:01:00Z")
        val outside = fakeAlert(publishedAt = "2026-12-18T11:59:00Z")
        assertTrue(BreachMetadata.isNew24h(inside, now))
        assertFalse(BreachMetadata.isNew24h(outside, now))
    }

    // ---- C: KPI / faceted counts ----
    private fun countAfter(
        alerts: List<BreachAlert>,
        candidate: CardBreachFilter.State,
        reviewed: Set<String> = emptySet(),
        keywords: List<String> = emptyList()
    ) = CardBreachFilter.countAfterTap(
        alerts, CardBreachFilter.State(), reviewed, keywords, candidate
    )

    @Test fun c01CriticalCountUsesDisplaySeverity() {
        val alerts = listOf(
            fakeAlert(id = "1", severity = "CRITICAL"),
            fakeAlert(
                id = "2", severity = "CRITICAL",
                source = "Ransomware.live",
                url = "https://ransomware.live/"
            )
        )
        assertEquals(
            1,
            countAfter(
                alerts,
                CardBreachFilter.State(mode = "CRITICAL")
            )
        )
    }

    @Test fun c02New24Count() {
        val now = Instant.now().toString()
        val alerts = listOf(
            fakeAlert(id = "1", publishedAt = now),
            fakeAlert(id = "2", publishedAt = "2020-01-01T00:00:00Z")
        )
        assertEquals(
            1,
            countAfter(
                alerts, CardBreachFilter.State(kpi = "NEW24")
            )
        )
    }

    @Test fun c03UnreviewedCount() {
        val alerts = listOf(fakeAlert(id = "1"), fakeAlert(id = "2"))
        assertEquals(
            1,
            countAfter(
                alerts,
                CardBreachFilter.State(kpi = "UNREVIEWED"),
                reviewed = setOf("1")
            )
        )
    }

    @Test fun c04WatchlistCountKeywordOnly() {
        val alerts = listOf(
            fakeAlert(id = "1", title = "Example Bank breach"),
            fakeAlert(id = "2", title = "Example Corp breach")
        )
        assertEquals(
            1,
            countAfter(
                alerts,
                CardBreachFilter.State(kpi = "WATCHLIST_PK"),
                keywords = listOf("Bank")
            )
        )
    }

    @Test fun c05PriorityCountryAloneWatchlistZero() {
        // No country parameter exists in the KPI path (v2.9 pin):
        // a US alert with no keyword match counts 0.
        val alerts = listOf(fakeAlert(id = "1", countryCode = "US"))
        assertEquals(
            0,
            countAfter(
                alerts,
                CardBreachFilter.State(kpi = "WATCHLIST_PK"),
                keywords = listOf("Bank")
            )
        )
    }

    @Test fun c06CardKpiSectorClaimNotCounted() {
        val alerts = listOf(
            fakeAlert(
                id = "1", source = "Ransomware.live",
                summary = "Sector: Financial Services. Country: US.",
                dataTypes = listOf("Ransomware"),
                url = "https://ransomware.live/"
            ),
            fakeAlert(
                id = "2",
                dataTypes = listOf("Payment Card / Financial")
            )
        )
        assertEquals(
            1,
            countAfter(alerts, CardBreachFilter.State(kpi = "CARD"))
        )
    }

    @Test fun c07EmptyListCountsZero() {
        assertEquals(
            0,
            countAfter(
                emptyList(),
                CardBreachFilter.State(mode = "CRITICAL")
            )
        )
    }

    @Test fun c08CriticalKpiMatchesOpenedList() {
        val alerts = listOf(
            fakeAlert(id = "1", severity = "CRITICAL"),
            fakeAlert(
                id = "2", severity = "CRITICAL",
                countryCode = "Unknown", usState = "",
                source = "Have I Been Pwned",
                hibpVerified = true,
                url = "https://haveibeenpwned.com/PwnedWebsites#Example"
            ),
            fakeAlert(
                id = "3", severity = "CRITICAL",
                countryCode = "GB", usState = ""
            )
        )
        val candidate = CardBreachFilter.State(mode = "CRITICAL")
        val opened = CardBreachFilter.filter(
            alerts, candidate, emptySet(), emptyList()
        )
        assertEquals(opened.size, countAfter(alerts, candidate))
        assertEquals(2, opened.size)
    }

    @Test fun c09CountryChipBaseMatchesList() {
        val alerts = listOf(
            fakeAlert(id = "1", countryCode = "US"),
            fakeAlert(id = "2", countryCode = "GB", usState = ""),
            fakeAlert(id = "3", countryCode = "GB", usState = "")
        )
        val candidate = CardBreachFilter.onCountryPicked(
            CardBreachFilter.State(), "GB"
        )
        assertEquals(2, countAfter(alerts, candidate))
    }

    @Test fun c10DuplicateIdsCountedTwicePinned() {
        val alerts = listOf(
            fakeAlert(id = "dup", severity = "CRITICAL"),
            fakeAlert(id = "dup", severity = "CRITICAL")
        )
        assertEquals(
            2,
            countAfter(
                alerts,
                CardBreachFilter.State(mode = "CRITICAL")
            )
        )
    }

    @Test fun c11SavedNotInFeedKpi() {
        // KPI counts run on the feed list the screen passes;
        // saved-only alerts are a different list (v1.8 pin).
        val feedAlerts = listOf(fakeAlert(id = "feed1"))
        assertEquals(
            0,
            countAfter(
                feedAlerts,
                CardBreachFilter.State(mode = "CRITICAL")
            )
        )
    }

    @Test fun c12ReviewedIdOutsideFeedNoNegative() {
        val alerts = listOf(fakeAlert(id = "1"))
        assertEquals(
            1,
            countAfter(
                alerts,
                CardBreachFilter.State(kpi = "UNREVIEWED"),
                reviewed = setOf("not-in-feed")
            )
        )
    }

    // ---- E: escalation thresholds (pure decide) ----
    private fun esc(
        oldRank: Int, oldCount: Long, newRank: Int, newCount: Long
    ) = EscalationStore.escalated(oldRank, oldCount, newRank, newCount)

    @Test fun e01MediumToHighEscalates() {
        assertTrue(esc(1, 0, 2, 0))
    }

    @Test fun e02HighToCriticalEscalates() {
        assertTrue(esc(2, 0, 3, 0))
    }

    @Test fun e03SameRankSmallCorrectionSilent() {
        assertFalse(esc(2, 10_000, 2, 10_500))
    }

    @Test fun e04DowngradeSilent() {
        assertFalse(esc(3, 0, 2, 0))
    }

    @Test fun e05DoubleExactly10000JumpSilent() {
        assertFalse(esc(1, 10_000, 1, 20_000))
    }

    @Test fun e06DoubleOver10000JumpEscalates() {
        assertTrue(esc(1, 10_000, 1, 20_001))
    }

    @Test fun e07Cross100kEscalates() {
        assertTrue(esc(1, 90_000, 1, 100_000))
    }

    @Test fun e08Cross1mEscalates() {
        assertTrue(esc(1, 900_000, 1, 1_000_000))
    }

    @Test fun e09NoDoubleNoCrossingSilent() {
        assertFalse(esc(1, 100_000, 1, 150_000))
    }

    @Test fun e10ZeroTo100kEscalates() {
        assertTrue(esc(1, 0, 1, 100_000))
    }

    @Test fun e11ZeroToSmallCountSilent() {
        assertFalse(esc(1, 0, 1, 10_001))
    }
}
