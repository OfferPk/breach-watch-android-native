package com.breachwatch.app.data

/**
 * Card Breach filter predicate + faceted counts (v3.1, P1-1).
 *
 * Until v3.0 the default-ON "USA Only" filter hid every
 * country-Unknown record — all 5 HIBP alerts including the
 * CRITICAL DoorDash breach — while the KPI/chip counts were
 * computed on the whole unfiltered feed, so the Critical chip
 * said 6 and the list showed 5. The fix is the filter's meaning,
 * never the data: the scope is "US + country not stated", known
 * non-US stays hidden, and every count is faceted — the number on
 * a chip/tile is exactly the list size after tapping it, with all
 * other active filters applied. Country is never guessed.
 */
object CardBreachFilter {

    enum class Dimension {
        SCOPE, COUNTRY, MODE, KPI, SUB, STATE, SEARCH, DUE, SECTOR
    }

    /** Sector chip value for records whose sector is not stated. */
    const val SECTOR_NOT_STATED = "__SECTOR_NOT_STATED__"

    data class State(
        val usaScope: Boolean = true,
        val country: String = "ALL",
        val mode: String = "ALL", // ALL | CRITICAL | CARD | SAVED
        val kpi: String? = null, // NEW24 | UNREVIEWED | WATCHLIST_PK | CARD
        val sub: String = "ALL",
        val state: String = "ALL",
        val query: String = "",
        // CISA KEV due-soon/overdue sub-filter (v3.1): only ever
        // set from the KEV line, counts faceted like the rest.
        val dueSoonOnly: Boolean = false,
        // Sector sub-filter (v3.2.3): "ALL", a stated sector
        // wording, or SECTOR_NOT_STATED. Only ever set while the
        // Ransomware sub-filter is active; changing sub resets it
        // (onSubPicked) so a hidden filter can never linger.
        val sector: String = "ALL"
    ) {
        val savedMode: Boolean get() = mode == "SAVED"
    }

    /**
     * One notice against the filter state. [except] skips one
     * dimension — that is how a faceted count for that dimension
     * is computed. Saved mode bypasses the feed-triage dimensions
     * (scope/country/KPI/state) so a bookmarked alert never
     * vanishes from Saved (v1.8 rule); search/category/mode apply.
     */
    fun matches(
        alert: BreachAlert,
        state: State,
        reviewedIds: Set<String>,
        watchlistKeywords: List<String>,
        except: Dimension? = null,
        today: java.time.LocalDate = java.time.LocalDate.now()
    ): Boolean {
        val saved = state.savedMode
        if (except != Dimension.SCOPE && !saved && state.usaScope &&
            !BreachMetadata.isUsOrCountryNotStated(alert)
        ) return false
        if (except != Dimension.COUNTRY && !saved && state.country != "ALL" &&
            BreachMetadata.countryCode(alert) != state.country
        ) return false
        if (except != Dimension.MODE) {
            val modeOk = when (state.mode) {
                "CRITICAL" -> BreachMetadata.displaySeverity(alert) == "CRITICAL"
                "CARD" -> BreachMetadata.isCardOrFinancial(alert)
                else -> true
            }
            if (!modeOk) return false
        }
        if (except != Dimension.KPI && !saved) {
            val kpiOk = when (state.kpi) {
                "NEW24" -> BreachMetadata.isNew24h(alert)
                "UNREVIEWED" -> alert.id !in reviewedIds
                "WATCHLIST_PK" -> WatchlistStore.matchesKeywords(
                    watchlistKeywords, alert
                )
                "CARD" -> BreachMetadata.isCardOrFinancial(alert)
                else -> true
            }
            if (!kpiOk) return false
        }
        if (except != Dimension.SUB) {
            val subOk = when (state.sub) {
                "CARD" -> BreachMetadata.isPaymentCard(alert)
                "SSN" -> BreachMetadata.isSsnIdentity(alert)
                "HIPAA" -> BreachMetadata.isHipaaMedical(alert)
                "KEV" -> BreachMetadata.isCisaKev(alert)
                "CREDENTIALS" -> BreachMetadata.isCredentialsOrPii(alert)
                "RANSOMWARE" -> BreachMetadata.isRansomware(alert)
                "UNREVIEWED" -> alert.id !in reviewedIds
                else -> true
            }
            if (!subOk) return false
        }
        if (except != Dimension.STATE && !saved && state.state != "ALL" &&
            BreachMetadata.usStateKey(alert) != state.state
        ) return false
        if (except != Dimension.DUE && state.dueSoonOnly &&
            !BreachMetadata.isCisaDueSoonOrOverdue(alert, today)
        ) return false
        if (except != Dimension.SECTOR && state.sector != "ALL") {
            val sectorOk = BreachMetadata.isRansomware(alert) &&
                if (state.sector == SECTOR_NOT_STATED) {
                    BreachMetadata.sectorValue(alert).isEmpty()
                } else {
                    BreachMetadata.sectorValue(alert) == state.sector
                }
            if (!sectorOk) return false
        }
        if (except != Dimension.SEARCH &&
            !BreachMetadata.matchesSearch(alert, state.query)
        ) return false
        return true
    }

    fun filter(
        alerts: List<BreachAlert>,
        state: State,
        reviewedIds: Set<String>,
        watchlistKeywords: List<String>
    ): List<BreachAlert> =
        alerts.filter { matches(it, state, reviewedIds, watchlistKeywords) }

    /** Faceted base: everything except one dimension applied. */
    fun base(
        alerts: List<BreachAlert>,
        state: State,
        reviewedIds: Set<String>,
        watchlistKeywords: List<String>,
        except: Dimension
    ): List<BreachAlert> = alerts.filter {
        matches(it, state, reviewedIds, watchlistKeywords, except)
    }

    /**
     * Count for tapping [candidate] in [dimension]: the exact list
     * size that tap produces, including the scope/country
     * auto-relax transitions, so a chip can never promise a
     * different number than the list delivers.
     */
    fun countAfterTap(
        alerts: List<BreachAlert>,
        state: State,
        reviewedIds: Set<String>,
        watchlistKeywords: List<String>,
        candidate: State
    ): Int = filter(alerts, candidate, reviewedIds, watchlistKeywords).size

    // ---- Chip transitions (takrao/reset rules, P1 blueprint §3) ----

    /** Picking a known non-US country turns the scope off. */
    fun onCountryPicked(state: State, code: String): State = when {
        code == "ALL" -> state.copy(country = "ALL")
        code == "US" || code == "Unknown" ->
            state.copy(country = code, state = "ALL")
        else -> state.copy(country = code, state = "ALL", usaScope = false)
    }

    /** Turning the scope on resets a conflicting country chip. */
    fun onScopeToggled(state: State, on: Boolean): State =
        if (on && state.country != "ALL" && state.country != "US" &&
            state.country != "Unknown"
        ) state.copy(usaScope = true, country = "ALL")
        else state.copy(usaScope = on)

    /**
     * Sub-filter transition (v3.2.3): leaving Ransomware resets
     * the sector chip — sector only exists inside that
     * sub-filter, and a hidden filter must never narrow a list
     * the user cannot see the reason for.
     */
    fun onSubPicked(state: State, sub: String): State =
        state.copy(
            sub = sub,
            sector = if (sub == "RANSOMWARE") state.sector else "ALL"
        )

    /** One sector chip: value, label, faceted count. */
    data class SectorChip(
        val value: String, val label: String, val count: Int
    )

    /**
     * Sector chips on the faceted base (v3.2.3): every other
     * filter applied, sector dimension skipped, ransomware
     * records only — so the stated + not-stated chip counts sum
     * exactly to the "All sectors" count, which is the
     * ransomware base. Caller passes the list the screen shows
     * (saved alerts in Saved mode, live feed otherwise) so the
     * counts never describe a different list. Stated sectors by
     * count desc then name; "Sector not stated" pinned last so
     * Not Found records never vanish. Empty when no stated
     * sector exists (old feed: chips row hides, all else same).
     */
    fun sectorChips(
        alerts: List<BreachAlert>,
        state: State,
        reviewedIds: Set<String>,
        watchlistKeywords: List<String>
    ): List<SectorChip> {
        val base = base(
            alerts, state, reviewedIds, watchlistKeywords,
            Dimension.SECTOR
        ).filter { BreachMetadata.isRansomware(it) }
        val stated = base.map { BreachMetadata.sectorValue(it) }
            .filter { it.isNotEmpty() }
            .groupingBy { it }.eachCount()
        if (stated.isEmpty()) return emptyList()
        val chips = mutableListOf(
            SectorChip("ALL", "All sectors", base.size)
        )
        stated.entries
            .sortedWith(
                compareByDescending<Map.Entry<String, Int>> { it.value }
                    .thenBy { it.key }
            )
            .forEach { (sector, count) ->
                chips += SectorChip(sector, sector, count)
            }
        val notStated = base.size - stated.values.sum()
        if (notStated > 0) {
            chips += SectorChip(
                SECTOR_NOT_STATED, "Sector not stated", notStated
            )
        }
        return chips
    }

    /** Picking a US state resets the country chip, scope stays. */
    fun onStatePicked(state: State, picked: String): State =
        if (picked != "ALL") state.copy(state = picked, country = "ALL")
        else state.copy(state = "ALL")

    /**
     * Deep-link session relax (P1 blueprint §2.5): a notification
     * tap must land on its alert even when the alert is known
     * non-US and the scope would hide it. Session-only — the
     * stored preference is never overwritten by this.
     */
    fun relaxForHighlight(state: State, alert: BreachAlert): State =
        if (BreachMetadata.isUsOrCountryNotStated(alert) &&
            (state.country == "ALL" ||
                BreachMetadata.countryCode(alert) == state.country) &&
            (state.state == "ALL" ||
                BreachMetadata.usStateKey(alert) == state.state)
        ) state
        else state.copy(usaScope = false, country = "ALL", state = "ALL")

    fun highlightNeedsRelax(state: State, alert: BreachAlert): Boolean =
        relaxForHighlight(state, alert) != state

    // ---- Feed filter + group sort (v3.2 Batch A extraction) ----
    // Moved 1:1 out of the screens' remember {} blocks so the
    // one pure filter place (this file, chosen in v3.1) also
    // owns Feed severity/state/search and Card group sorting.
    // No filter rule changed in the move.

    /** Feed tab predicate: severity chip + search + state chip. */
    fun feedMatches(
        alert: BreachAlert,
        severityFilter: String,
        stateFilter: String,
        query: String,
        keywords: List<String>,
        includeState: Boolean = true
    ): Boolean {
        val sevOk = when (severityFilter) {
            "ALL" -> true
            "WATCHLIST" -> WatchlistStore.matchesKeywords(
                keywords, alert
            )
            else -> BreachMetadata.displaySeverity(alert) == severityFilter
        }
        val qOk = BreachMetadata.matchesSearch(alert, query)
        val stateOk = !includeState || stateFilter == "ALL" ||
            BreachMetadata.usStateKey(alert) == stateFilter
        return sevOk && qOk && stateOk
    }

    /** Card Breach group sort modes, exactly as the screen had. */
    fun sortGroups(
        groups: List<IncidentGrouping.Group>,
        sortMode: String,
        reviewedIds: Set<String>
    ): List<IncidentGrouping.Group> = when (sortMode) {
        "IMPACT" -> groups.sortedWith(
            compareByDescending<IncidentGrouping.Group> { it.maxAffected }
                .thenByDescending { it.newestPublishedAt }
        )
        "UNREVIEWED" -> groups.sortedWith(
            compareBy<IncidentGrouping.Group> { g ->
                g.notices.all { it.id in reviewedIds }
            }.thenByDescending { it.newestPublishedAt }
        )
        "DUE" -> groups.sortedWith(
            compareBy<IncidentGrouping.Group> { g ->
                g.notices.map { it.cisaDueDate }
                    .filter { it.isNotBlank() }.minOrNull()
                    ?: "9999-12-31"
            }.thenByDescending { it.newestPublishedAt }
        )
        else -> groups.sortedWith(
            compareByDescending<IncidentGrouping.Group> { it.hasCritical }
                .thenByDescending { it.newestPublishedAt }
        )
    }
}
