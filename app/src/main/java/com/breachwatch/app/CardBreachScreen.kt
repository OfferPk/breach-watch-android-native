package com.breachwatch.app

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.border
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Bookmark
import androidx.compose.material.icons.filled.BookmarkBorder
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import com.breachwatch.app.ui.theme.BreachWatchTokens
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.breachwatch.app.data.AlertRepository
import com.breachwatch.app.data.BackupManager
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
import com.breachwatch.app.data.CardBreachFilter
import com.breachwatch.app.data.IncidentGrouping
import com.breachwatch.app.data.ReviewedStore
import com.breachwatch.app.data.WatchlistStore
import com.breachwatch.app.share.AlertCardSharer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Card Breach Alerts: metadata only.
 *
 * Shows which country a breach report relates to, which kinds of data the
 * public report says were exposed (labels only, never actual card numbers,
 * CVVs, SSNs, names or addresses), safety advice, and a link to the public
 * source report so an authority such as NCCIA can trace where the
 * information came from.
 */
sealed class CardDisplayItem {
    data class Single(val alert: BreachAlert) : CardDisplayItem()
    data class Incident(val group: IncidentGrouping.Group) : CardDisplayItem()
    data class Cluster(
        val cluster: IncidentGrouping.CisaCluster
    ) : CardDisplayItem()
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CardBreachScreen(
    initialCriticalFilter: Boolean = false,
    highlightAlertId: String? = null
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var alerts by remember { mutableStateOf<List<BreachAlert>>(emptyList()) }
    var updatedAt by remember { mutableStateOf("Syncing...") }
    var loading by remember { mutableStateOf(true) }
    var countryFilter by remember { mutableStateOf("ALL") }
    var modeFilter by remember {
        mutableStateOf(if (initialCriticalFilter) "CRITICAL" else "ALL")
    }
    var kpiFilter by remember { mutableStateOf<String?>(null) }
    var subFilter by remember { mutableStateOf("ALL") }
    var sortMode by remember { mutableStateOf("NEWEST") }
    var reviewedIds by remember { mutableStateOf(ReviewedStore.reviewedIds(context)) }
    // Pref key/meaning (v3.1): true = "US + country not stated"
    // scope, known non-US hidden. Old pref/backup values keep
    // working; only the scope widened so a verified CRITICAL
    // whose country the source never stated is not hidden.
    var usaOnly by remember { mutableStateOf(WatchlistStore.usaOnly(context)) }
    var stateFilter by remember { mutableStateOf("ALL") }
    var query by remember { mutableStateOf("") }
    var dueSoonOnly by remember { mutableStateOf(false) }
    var highlightRelaxed by remember { mutableStateOf(false) }
    var savedAlerts by remember { mutableStateOf(BackupManager.savedAlerts(context)) }
    val savedIds = remember(savedAlerts) { savedAlerts.map { it.id }.toSet() }
    val watchlistKeywords = remember { WatchlistStore.keywords(context) }
    LaunchedEffect(initialCriticalFilter, highlightAlertId) {
        if (initialCriticalFilter) modeFilter = "CRITICAL"
    }

    fun refresh() {
        scope.launch {
            loading = true
            val feed = withContext(Dispatchers.IO) {
                AlertRepository.fetchRemoteFeed(context) ?: AlertRepository.loadCachedFeed(context)
            }
            alerts = feed.alerts
            updatedAt = feed.updatedAt
            loading = false
        }
    }

    LaunchedEffect(Unit) {
        val cached = withContext(Dispatchers.IO) { AlertRepository.loadCachedFeed(context) }
        alerts = cached.alerts
        updatedAt = cached.updatedAt
        refresh()
    }

    val filterState = CardBreachFilter.State(
        usaScope = usaOnly, country = countryFilter, mode = modeFilter,
        kpi = kpiFilter, sub = subFilter, state = stateFilter,
        query = query, dueSoonOnly = dueSoonOnly
    )
    val savedMode = modeFilter == "SAVED"
    val sourceAlerts = if (savedMode) savedAlerts else alerts

    // Deep-link session relax: notification tap lands on its alert
    // even when known non-US; stored pref is never overwritten.
    LaunchedEffect(alerts, highlightAlertId) {
        val target = alerts.firstOrNull { it.id == highlightAlertId }
        if (target != null &&
            CardBreachFilter.highlightNeedsRelax(filterState, target)
        ) {
            val relaxed = CardBreachFilter.relaxForHighlight(
                filterState, target
            )
            usaOnly = relaxed.usaScope
            countryFilter = relaxed.country
            stateFilter = relaxed.state
            highlightRelaxed = true
        }
    }

    fun countAfter(candidate: CardBreachFilter.State): Int =
        CardBreachFilter.countAfterTap(
            alerts, filterState, reviewedIds, watchlistKeywords, candidate
        )

    // Faceted counts (v3.1): every chip/tile number is the exact
    // list size after tapping it, other filters applied.
    val criticalCount = remember(
        alerts, filterState, reviewedIds, watchlistKeywords
    ) { countAfter(filterState.copy(mode = "CRITICAL")) }
    val kpiCounts = remember(
        alerts, filterState, reviewedIds, watchlistKeywords
    ) {
        listOf("NEW24", "UNREVIEWED", "WATCHLIST_PK", "CARD")
            .associateWith { key ->
                countAfter(filterState.copy(kpi = key))
            }
    }
    val scopeBase = remember(
        alerts, filterState, reviewedIds, watchlistKeywords
    ) {
        CardBreachFilter.base(
            alerts, filterState, reviewedIds, watchlistKeywords,
            CardBreachFilter.Dimension.SCOPE
        )
    }
    val scopeCount = if (usaOnly) {
        scopeBase.count { BreachMetadata.isUsOrCountryNotStated(it) }
    } else {
        scopeBase.size
    }
    val knownNonUsCount = remember(alerts) {
        alerts.count {
            !BreachMetadata.isUs(it) &&
                !BreachMetadata.isCountryNotStated(it)
        }
    }
    val countryCodes = remember(alerts) {
        alerts.map { BreachMetadata.countryCode(it) }.distinct()
            .sortedWith(
                compareByDescending<String> { code ->
                    alerts.count { BreachMetadata.countryCode(it) == code }
                }.thenBy { it }
            )
    }
    val stateBase = remember(
        alerts, filterState, reviewedIds, watchlistKeywords
    ) {
        CardBreachFilter.base(
            alerts, filterState, reviewedIds, watchlistKeywords,
            CardBreachFilter.Dimension.STATE
        )
    }
    val kevDueBase = remember(
        alerts, filterState, reviewedIds, watchlistKeywords
    ) {
        CardBreachFilter.base(
            alerts, filterState, reviewedIds, watchlistKeywords,
            CardBreachFilter.Dimension.DUE
        ).filter { BreachMetadata.isCisaKev(it) }
    }
    val kevDueSoonCount = kevDueBase.count {
        BreachMetadata.isCisaDueSoonOrOverdue(it)
    }
    val kevOverdueCount = kevDueBase.count {
        (BreachMetadata.cisaDueDays(it) ?: 0L) < 0
    }

    // Group first, joint per-notice predicate, then sort groups.
    val groups = remember(
        sourceAlerts, filterState, reviewedIds, watchlistKeywords, sortMode
    ) {
        val grouped = IncidentGrouping.groupFiltered(sourceAlerts) { a ->
            CardBreachFilter.matches(
                a, filterState, reviewedIds, watchlistKeywords
            )
        }
        when (sortMode) {
            "IMPACT" -> grouped.sortedWith(
                compareByDescending<IncidentGrouping.Group> { it.maxAffected }
                    .thenByDescending { it.newestPublishedAt }
            )
            "UNREVIEWED" -> grouped.sortedWith(
                compareBy<IncidentGrouping.Group> { g ->
                    g.notices.all { it.id in reviewedIds }
                }.thenByDescending { it.newestPublishedAt }
            )
            "DUE" -> grouped.sortedWith(
                compareBy<IncidentGrouping.Group> { g ->
                    g.notices.map { it.cisaDueDate }
                        .filter { it.isNotBlank() }.minOrNull()
                        ?: "9999-12-31"
                }.thenByDescending { it.newestPublishedAt }
            )
            else -> grouped.sortedWith(
                compareByDescending<IncidentGrouping.Group> { it.hasCritical }
                    .thenByDescending { it.newestPublishedAt }
            )
        }
    }
    val filteredNoticeCount = groups.sumOf { it.matchingCount }
    // CISA cluster collapse over the filtered single CISA cards.
    val displayItems = remember(groups) {
        val singles = groups.filter { !it.isGroup }
            .map { it.notices.first() }
        val clusters = IncidentGrouping.cisaClusters(
            singles.filter { BreachMetadata.isCisaKev(it) }
        ).filter { it.isCluster }
        val clusteredIds = clusters.flatMap { c ->
            c.entries.map { it.id }
        }.toSet()
        val emittedClusters = mutableSetOf<String>()
        buildList<CardDisplayItem> {
            for (group in groups) {
                val first = group.notices.first()
                if (!group.isGroup && first.id in clusteredIds) {
                    val cluster = clusters.first { c ->
                        c.entries.any { it.id == first.id }
                    }
                    if (emittedClusters.add(cluster.name)) {
                        add(CardDisplayItem.Cluster(cluster))
                    }
                } else if (group.isGroup) {
                    add(CardDisplayItem.Incident(group))
                } else {
                    add(CardDisplayItem.Single(first))
                }
            }
        }
    }
    val filtered = groups.flatMap { it.notices }

    Column(modifier = Modifier.fillMaxSize().padding(12.dp)) {
        Text("Card Breach Alerts", style = MaterialTheme.typography.titleLarge, color = Color.White)
        Text(
            "Breach reports by country. Only data-type labels are shown — never actual " +
                "card numbers, CVVs, SSNs, names or addresses. Each alert links to its " +
                "public source report. Critical marks personal-data breaches where " +
                "scammers can target people, judged from data-type labels, affected " +
                "count and recency only.",
            color = BreachWatchTokens.Muted, fontSize = 13.sp,
            modifier = Modifier.padding(vertical = 6.dp)
        )
        // Search (v1.8): company, source, country, state or data-type
        // label; combines with USA Only, chips, KPI and sort below.
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            placeholder = { Text("Search company, source, country, state, data type...") },
            leadingIcon = { Icon(Icons.Default.Search, contentDescription = "Search") },
            trailingIcon = {
                if (query.isNotEmpty()) {
                    IconButton(onClick = { query = "" }) {
                        Icon(Icons.Default.Close, contentDescription = "Clear search")
                    }
                }
            },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        // Critical Triage Summary Bar: tap a KPI to filter, tap again to clear.
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            listOf(
                "NEW24" to "New (24h)",
                "UNREVIEWED" to "Unreviewed",
                "WATCHLIST_PK" to "Watchlist",
                "CARD" to "Card / Financial"
            ).forEach { (key, label) ->
                val selected = kpiFilter == key
                Surface(
                    color = if (selected) BreachWatchTokens.InfoDeep else BreachWatchTokens.Surface,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.weight(1f)
                        .alpha(if (savedMode) 0.45f else 1f)
                        .clickable(enabled = !savedMode) {
                            kpiFilter = if (selected) null else key
                        }
                ) {
                    Column(
                        Modifier.padding(horizontal = 8.dp, vertical = 10.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Text(
                            "${kpiCounts[key] ?: 0}",
                            color = if (selected) BreachWatchTokens.InfoSoft else Color.White,
                            fontSize = 20.sp, fontWeight = FontWeight.Bold
                        )
                        Text(
                            label, color = BreachWatchTokens.Muted, fontSize = 11.sp,
                            maxLines = 2
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        // USA-first mode: USA Only toggle (default ON) + US-specific chips.
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            FilterChip(
                selected = usaOnly,
                onClick = {
                    val next = CardBreachFilter.onScopeToggled(
                        filterState, !usaOnly
                    )
                    usaOnly = next.usaScope
                    countryFilter = next.country
                    highlightRelaxed = false
                    WatchlistStore.setUsaOnly(context, usaOnly)
                },
                label = {
                    Text("USA + country not stated · $scopeCount")
                }
            )
            listOf(
                "CARD" to "Payment Card",
                "SSN" to "SSN / Identity",
                "HIPAA" to "HIPAA / Medical",
                "KEV" to "CISA KEV",
                "RANSOMWARE" to "Ransomware"
            ).forEach { (key, label) ->
                FilterChip(
                    selected = subFilter == key,
                    onClick = { subFilter = if (subFilter == key) "ALL" else key },
                    label = { Text(label) }
                )
            }
        }
        if (usaOnly && !savedMode) {
            Text(
                "Known non-US hidden ($knownNonUsCount). " +
                    "\"Country not stated\" does not mean USA.",
                color = BreachWatchTokens.Muted, fontSize = 12.sp,
                modifier = Modifier.padding(top = 4.dp)
            )
        }
        if (highlightRelaxed) {
            Text(
                "Showing the alert from your notification " +
                    "(outside USA + country-not-stated scope).",
                color = BreachWatchTokens.WarningSoft, fontSize = 12.sp,
                modifier = Modifier.padding(top = 4.dp)
            )
        }
        if (subFilter == "KEV" && !savedMode) {
            Text(
                "KEV due ≤3d: $kevDueSoonCount · Overdue: " +
                    "$kevOverdueCount" +
                    if (dueSoonOnly) " · showing due-soon only (tap to clear)"
                    else " · tap to show due-soon only",
                color = if (kevOverdueCount > 0) {
                    BreachWatchTokens.Critical
                } else {
                    BreachWatchTokens.InfoSoft
                },
                fontSize = 12.sp, fontWeight = FontWeight.SemiBold,
                modifier = Modifier.padding(top = 4.dp)
                    .clickable { dueSoonOnly = !dueSoonOnly }
            )
        }
        // US state filter with per-state counts (v2.0). Picking a state
        // clears a conflicting country chip so the result is never a
        // confusing empty list.
        UsStateFilterRow(stateBase, stateFilter, enabled = !savedMode) { picked ->
            val next = CardBreachFilter.onStatePicked(filterState, picked)
            stateFilter = next.state
            countryFilter = next.country
        }
        // Sub-filter chips, horizontally scrollable.
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            listOf(
                "ALL" to "All",
                "CARD" to "Card/Payment",
                "CREDENTIALS" to "Credentials/PII",
                "RANSOMWARE" to "Ransomware",
                "UNREVIEWED" to "Unreviewed"
            ).forEach { (key, label) ->
                FilterChip(
                    selected = subFilter == key,
                    onClick = { subFilter = key },
                    label = { Text(label) }
                )
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Sort:", color = Color.Gray, fontSize = 12.sp)
            listOf(
                "NEWEST" to "Newest",
                "IMPACT" to "Largest Impact",
                "UNREVIEWED" to "Unreviewed First",
                "DUE" to "Due date (soonest)"
            ).forEach { (key, label) ->
                FilterChip(
                    selected = sortMode == key,
                    onClick = { sortMode = key },
                    label = { Text(label) }
                )
            }
        }
        Spacer(Modifier.height(4.dp))
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.alpha(if (savedMode) 0.45f else 1f)
        ) {
            FilterChip(
                selected = countryFilter == "ALL",
                enabled = !savedMode,
                onClick = { countryFilter = "ALL" },
                label = {
                    Text(
                        if (usaOnly) {
                            "All in scope · " + countAfter(
                                filterState.copy(country = "ALL")
                            )
                        } else {
                            "All countries · " + countAfter(
                                filterState.copy(country = "ALL")
                            )
                        }
                    )
                }
            )
            countryCodes.forEach { code ->
                val candidate = CardBreachFilter.onCountryPicked(
                    filterState, code
                )
                FilterChip(
                    selected = countryFilter == code,
                    enabled = !savedMode,
                    onClick = {
                        countryFilter = candidate.country
                        stateFilter = candidate.state
                        if (candidate.usaScope != usaOnly) {
                            usaOnly = candidate.usaScope
                            WatchlistStore.setUsaOnly(context, usaOnly)
                        }
                    },
                    label = {
                        Text(
                            "${BreachMetadata.countryLabel(code)} · " +
                                countAfter(candidate)
                        )
                    }
                )
            }
        }
        Spacer(Modifier.height(4.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = modeFilter == "ALL",
                onClick = { modeFilter = "ALL" },
                label = { Text("All breaches") }
            )
            FilterChip(
                selected = modeFilter == "CRITICAL",
                onClick = { modeFilter = "CRITICAL" },
                label = { Text("Critical · $criticalCount") }
            )
            FilterChip(
                selected = modeFilter == "CARD",
                onClick = { modeFilter = "CARD" },
                label = { Text("Card / financial / ID only") }
            )
            FilterChip(
                selected = modeFilter == "SAVED",
                onClick = { modeFilter = "SAVED" },
                label = { Text("Saved · ${savedAlerts.size}") }
            )
        }
        if (modeFilter == "SAVED") {
            Text(
                "Bookmarked alerts stay here on this phone even after they " +
                    "leave the live feed. Search, category chips and sort " +
                    "apply; USA + country-not-stated scope, country, state and KPI filters apply to the " +
                    "live feed only. Removing a bookmark removes it here too.",
                color = BreachWatchTokens.Muted, fontSize = 12.sp,
                modifier = Modifier.padding(top = 4.dp)
            )
        }
        Text(
            text = if (modeFilter == "SAVED") {
                "${groups.size} incidents · $filteredNoticeCount saved notices"
            } else {
                "${groups.size} incidents · $filteredNoticeCount notices · Last sync: $updatedAt"
            },
            color = Color.Gray, fontSize = 12.sp,
            modifier = Modifier.padding(vertical = 6.dp)
        )
        if (modeFilter != "SAVED") FeedAgeLine(updatedAt)
        if (loading && filtered.isEmpty() && modeFilter != "SAVED") {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator()
            }
        } else if (filtered.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    when {
                        modeFilter == "SAVED" && savedAlerts.isEmpty() ->
                            "No saved alerts yet. Tap the bookmark icon on any " +
                                "alert and it will stay here, even after it " +
                                "leaves the live feed."
                        query.isNotBlank() && usaOnly && !savedMode ->
                            "No alerts in USA + country-not-stated scope match. " +
                                "Turn the scope chip off to see known non-US alerts."
                        query.isNotBlank() ->
                            "No alerts match \"$query\" with these filters. " +
                                "Tap the ✕ in the search box to clear it."
                        modeFilter == "SAVED" ->
                            "No saved alerts match these filters."
                        else ->
                            "No alerts match this filter in the current feed."
                    },
                    color = Color.Gray
                )
            }
        } else {
            val listState = rememberLazyListState()
            LaunchedEffect(displayItems, highlightAlertId) {
                val index = displayItems.indexOfFirst { item ->
                    when (item) {
                        is CardDisplayItem.Single ->
                            item.alert.id == highlightAlertId
                        is CardDisplayItem.Incident ->
                            item.group.notices.any { it.id == highlightAlertId }
                        is CardDisplayItem.Cluster ->
                            item.cluster.entries.any { it.id == highlightAlertId }
                    }
                }
                if (index >= 0) listState.animateScrollToItem(index)
            }
            LazyColumn(state = listState, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(
                    displayItems,
                    key = { item ->
                        when (item) {
                            is CardDisplayItem.Single -> item.alert.id
                            is CardDisplayItem.Incident -> "group:${item.group.key}"
                            is CardDisplayItem.Cluster -> "cluster:${item.cluster.name}"
                        }
                    }
                ) { item ->
                    when (item) {
                        is CardDisplayItem.Single -> {
                            val alert = item.alert
                            CardBreachCard(
                                alert,
                                isHighlighted = alert.id == highlightAlertId,
                                reviewed = alert.id in reviewedIds,
                                onReviewedChange = { value ->
                                    ReviewedStore.setReviewed(context, alert.id, value)
                                    reviewedIds = if (value) reviewedIds + alert.id
                                                  else reviewedIds - alert.id
                                },
                                saved = alert.id in savedIds,
                                onSavedChange = { value ->
                                    BackupManager.setSaved(context, alert, value)
                                    savedAlerts = BackupManager.savedAlerts(context)
                                },
                                alwaysShowActions = modeFilter == "SAVED",
                                allAlerts = sourceAlerts
                            )
                        }
                        is CardDisplayItem.Incident -> IncidentGroupCard(
                            group = item.group,
                            isHighlighted = item.group.notices.any {
                                it.id == highlightAlertId
                            },
                            reviewedIds = reviewedIds,
                            savedIds = savedIds,
                            onReviewedChange = { alert, value ->
                                ReviewedStore.setReviewed(context, alert.id, value)
                                reviewedIds = if (value) reviewedIds + alert.id
                                              else reviewedIds - alert.id
                            },
                            onSavedChange = { alert, value ->
                                BackupManager.setSaved(context, alert, value)
                                savedAlerts = BackupManager.savedAlerts(context)
                            },
                            allAlerts = sourceAlerts
                        )
                        is CardDisplayItem.Cluster -> CisaClusterCard(
                            cluster = item.cluster,
                            isHighlighted = item.cluster.entries.any {
                                it.id == highlightAlertId
                            },
                            reviewedIds = reviewedIds,
                            savedIds = savedIds,
                            onReviewedChange = { alert, value ->
                                ReviewedStore.setReviewed(context, alert.id, value)
                                reviewedIds = if (value) reviewedIds + alert.id
                                              else reviewedIds - alert.id
                            },
                            onSavedChange = { alert, value ->
                                BackupManager.setSaved(context, alert, value)
                                savedAlerts = BackupManager.savedAlerts(context)
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun IncidentGroupCard(
    group: IncidentGrouping.Group,
    isHighlighted: Boolean = false,
    reviewedIds: Set<String>,
    savedIds: Set<String>,
    onReviewedChange: (BreachAlert, Boolean) -> Unit,
    onSavedChange: (BreachAlert, Boolean) -> Unit,
    allAlerts: List<BreachAlert> = group.notices
) {
    var showDetail by remember(group.key) { mutableStateOf(false) }
    val allReviewed = group.notices.all { it.id in reviewedIds }
    val savedCount = group.notices.count { it.id in savedIds }
    val reviewedCount = group.notices.count { it.id in reviewedIds }
    val badgeColor = BreachWatchTokens.severityColor(group.severity)
    Surface(
        color = BreachWatchTokens.Surface,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
            .alpha(if (allReviewed) 0.55f else 1f)
            .semantics(mergeDescendants = true) {
                role = Role.Button
                contentDescription = group.displayName + ", " +
                    group.notices.size + " official notices, " +
                    group.severity
            }
            .clickable { showDetail = true }
            .then(
                if (isHighlighted) {
                    Modifier.border(2.dp, BreachWatchTokens.Critical, RoundedCornerShape(12.dp))
                } else Modifier
            )
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.background(badgeColor.copy(alpha = 0.2f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(group.severity, color = badgeColor, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    "${group.notices.size} official notices",
                    color = BreachWatchTokens.Primary, style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.SemiBold
                )
                if (group.notices.any { BreachMetadata.isNew24h(it) }) {
                    Spacer(Modifier.width(8.dp))
                    Box(
                        Modifier.background(BreachWatchTokens.Critical, RoundedCornerShape(20.dp))
                            .padding(horizontal = 8.dp, vertical = 2.dp)
                    ) {
                        Text("NEW", color = Color.White, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                    }
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(group.displayName, color = Color.White, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            group.notices.take(3).forEach { notice ->
                Text(
                    IncidentGrouping.noticeLine(notice),
                    color = BreachWatchTokens.OnSurfaceVariant, style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }
            if (group.notices.size > 3) {
                Text(
                    "+${group.notices.size - 3} more notices",
                    color = Color.Gray, style = MaterialTheme.typography.bodySmall
                )
            }
            if (group.matchingCount < group.notices.size) {
                Text(
                    "${group.matchingCount} of ${group.notices.size} notices matches the current filter",
                    color = BreachWatchTokens.Muted, style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }
            if (group.disagrees) {
                Text(
                    "Notices differ in severity/count — tap for each official notice.",
                    color = BreachWatchTokens.WarningSoft, style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }
            if (savedCount > 0 || reviewedCount > 0) {
                Text(
                    "Saved $savedCount of ${group.notices.size} · Reviewed $reviewedCount of ${group.notices.size}",
                    color = Color.Gray, style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }
            Text(
                "Tap card for all notices and actions",
                color = BreachWatchTokens.Faint, style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = 4.dp)
            )
        }
    }
    if (showDetail) {
        GroupDetailSheet(
            group = group,
            reviewedIds = reviewedIds,
            onReviewedChange = onReviewedChange,
            savedIds = savedIds,
            onSavedChange = onSavedChange,
            onDismiss = { showDetail = false },
            possibleReports = IncidentGrouping.possibleRelatedReports(
                group.notices.first(), allAlerts
            )
        )
    }
}

@Composable
fun CisaClusterCard(
    cluster: IncidentGrouping.CisaCluster,
    isHighlighted: Boolean = false,
    reviewedIds: Set<String>,
    savedIds: Set<String>,
    onReviewedChange: (BreachAlert, Boolean) -> Unit,
    onSavedChange: (BreachAlert, Boolean) -> Unit
) {
    var showDetail by remember(cluster.name) { mutableStateOf(false) }
    val badgeColor = BreachWatchTokens.severityColor(cluster.severity)
    Surface(
        color = BreachWatchTokens.Surface,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
            .semantics(mergeDescendants = true) {
                role = Role.Button
                contentDescription = cluster.name + ", " +
                    cluster.entries.size + " CISA KEV entries, " +
                    cluster.severity
            }
            .clickable { showDetail = true }
            .then(
                if (isHighlighted) {
                    Modifier.border(2.dp, BreachWatchTokens.Critical, RoundedCornerShape(12.dp))
                } else Modifier
            )
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.background(badgeColor.copy(alpha = 0.2f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(cluster.severity, color = badgeColor, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    "${cluster.entries.size} KEV entries",
                    color = BreachWatchTokens.InfoSoft, style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.SemiBold
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(
                cluster.name +
                    (cluster.earliestDue?.let { " — earliest due $it" } ?: ""),
                color = Color.White, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold
            )
            cluster.entries.take(3).forEach { entry ->
                Text(
                    entry.title +
                        (BreachMetadata.cisaDueBadge(entry)?.let { " · $it" } ?: ""),
                    color = BreachWatchTokens.OnSurfaceVariant, style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }
            if (cluster.entries.size > 3) {
                Text(
                    "+${cluster.entries.size - 3} more",
                    color = Color.Gray, style = MaterialTheme.typography.bodySmall
                )
            }
            Text(
                "Tap card for each CVE and actions",
                color = BreachWatchTokens.Faint, style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = 4.dp)
            )
        }
    }
    if (showDetail) {
        CisaClusterSheet(
            cluster = cluster,
            reviewedIds = reviewedIds,
            onReviewedChange = onReviewedChange,
            savedIds = savedIds,
            onSavedChange = onSavedChange,
            onDismiss = { showDetail = false }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CardBreachCard(
    alert: BreachAlert,
    isHighlighted: Boolean = false,
    reviewed: Boolean = false,
    onReviewedChange: (Boolean) -> Unit = {},
    saved: Boolean = false,
    onSavedChange: (Boolean) -> Unit = {},
    // Saved views pass true: victim warning and report pack must stay
    // available on a bookmarked alert even after recency decay means it
    // no longer scores as critical.
    alwaysShowActions: Boolean = false,
    allAlerts: List<BreachAlert> = listOf(alert)
) {
    val context = LocalContext.current
    val displaySeverity = BreachMetadata.displaySeverity(alert)
    val badgeColor = when (displaySeverity) {
        "CRITICAL", "HIGH" -> BreachWatchTokens.Critical
        "MEDIUM" -> BreachWatchTokens.Warning
        else -> BreachWatchTokens.Ok
    }
    val labels = BreachMetadata.dataTypeLabels(alert)
    val sourceUrl = BreachMetadata.safeSourceUrl(alert)
    var actionPlanExpanded by remember(alert.id) { mutableStateOf(false) }
    var showLanguagePicker by remember(alert.id) { mutableStateOf(false) }
    // v1.9: tapping the card opens the full detail sheet with every
    // action in one place; the buttons below keep working as before.
    var showDetail by remember(alert.id) { mutableStateOf(false) }

    Surface(
        color = BreachWatchTokens.Surface,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
            .alpha(if (reviewed) 0.55f else 1f)
            .clickable { showDetail = true }
            .then(
            if (isHighlighted) Modifier.border(2.dp, BreachWatchTokens.Critical, RoundedCornerShape(12.dp))
            else Modifier
        )
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.background(badgeColor.copy(alpha = 0.2f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(displaySeverity, color = badgeColor, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    BreachMetadata.usStateLabel(alert),
                    color = BreachWatchTokens.Primary, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold
                )
                Spacer(Modifier.width(8.dp))
                Text(BreachMetadata.publishedDate(alert), color = Color.Gray, style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val verification = BreachMetadata.verificationLabel(alert)
                val verificationColor = when (verification) {
                    "Verified", "Official US Filing" -> BreachWatchTokens.Ok
                    "CISA KEV" -> BreachWatchTokens.InfoSoft
                    "Ransomware Claim", "Unverified (HIBP)" -> BreachWatchTokens.Warning
                    else -> BreachWatchTokens.Primary
                }
                Box(
                    Modifier.background(
                        verificationColor.copy(alpha = 0.2f), RoundedCornerShape(20.dp)
                    ).padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(
                        verification, color = verificationColor,
                        style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold
                    )
                }
                if (BreachMetadata.isNew24h(alert)) {
                    Box(
                        Modifier.background(BreachWatchTokens.Critical, RoundedCornerShape(20.dp))
                            .padding(horizontal = 8.dp, vertical = 2.dp)
                    ) {
                        Text(
                            "NEW", color = Color.White,
                            style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
            BreachMetadata.cisaDueBadge(alert)?.let { dueBadge ->
                Spacer(Modifier.height(6.dp))
                val dueColor = if (dueBadge.startsWith("OVERDUE")) {
                    BreachWatchTokens.Critical
                } else {
                    BreachWatchTokens.Warning
                }
                Box(
                    Modifier.background(dueColor.copy(alpha = 0.2f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(dueBadge, color = dueColor, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                }
            }
            val criticalReasons = BreachMetadata.criticalReasons(alert)
            if (criticalReasons.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                Text(
                    (if (displaySeverity == "CRITICAL") "Why critical: "
                    else "Why this is high risk: ") +
                        criticalReasons.joinToString("; "),
                    color = BreachWatchTokens.CriticalSoft, style = MaterialTheme.typography.bodyMedium
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(alert.title, color = Color.White, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            BreachMetadata.affectedPill(alert)?.let { pill ->
                Spacer(Modifier.height(4.dp))
                Box(
                    Modifier.background(BreachWatchTokens.WarningSoft.copy(alpha = 0.2f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(pill, color = BreachWatchTokens.WarningSoft, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold)
                }
            }
            Spacer(Modifier.height(6.dp))
            if (labels.isEmpty()) {
                Text(
                    "Data types not confirmed in the source report.",
                    color = BreachWatchTokens.Muted, style = MaterialTheme.typography.bodyMedium
                )
            } else {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    labels.forEach { label ->
                        Box(
                            Modifier.background(BreachWatchTokens.SurfaceVariant, RoundedCornerShape(20.dp))
                                .padding(horizontal = 8.dp, vertical = 3.dp)
                        ) {
                            Text(label, color = BreachWatchTokens.Heading, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
            Text(BreachMetadata.safetyAdvice(alert), color = BreachWatchTokens.OnSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(8.dp))
            Text("Source: ${alert.source}", color = Color.Gray, style = MaterialTheme.typography.bodySmall)
            if (sourceUrl != null) {
                TextButton(onClick = { openAlertSource(context, alert) }) {
                    Text(
                        if (BreachMetadata.isExactSourceLink(alert)) {
                            "Open Source (exact report)"
                        } else {
                            "Open Source (source homepage)"
                        }
                    )
                }
            } else {
                Text(
                    "Source link not shown: not a verified public report.",
                    color = Color.Gray, style = MaterialTheme.typography.bodySmall
                )
            }
            Text(
                "Tap card for full details and all actions",
                color = BreachWatchTokens.Faint, style = MaterialTheme.typography.bodySmall
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = reviewed,
                    onCheckedChange = onReviewedChange
                )
                Text(
                    if (reviewed) "Reviewed ✓" else "Mark reviewed",
                    color = if (reviewed) BreachWatchTokens.Muted else Color.White,
                    style = MaterialTheme.typography.bodyMedium
                )
                Spacer(Modifier.weight(1f))
                IconButton(onClick = { onSavedChange(!saved) }) {
                    Icon(
                        if (saved) Icons.Default.Bookmark else Icons.Default.BookmarkBorder,
                        contentDescription = if (saved) "Remove bookmark" else "Save/Bookmark",
                        tint = BreachWatchTokens.WarningSoft
                    )
                }
                IconButton(onClick = { AlertCardSharer.shareAlertCard(context, alert, IncidentGrouping.related(alert, allAlerts).size) }) {
                    Icon(
                        Icons.Default.Share,
                        contentDescription = "Share Card",
                        tint = BreachWatchTokens.Primary
                    )
                }
                Text("Share Card", color = BreachWatchTokens.Primary, style = MaterialTheme.typography.bodyMedium)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { actionPlanExpanded = !actionPlanExpanded }) {
                    Text(if (actionPlanExpanded) "Hide Action Plan" else "Action Plan")
                }
                OutlinedButton(onClick = { copyAdvisory(context, alert, IncidentGrouping.related(alert, allAlerts)) }) {
                    Text("Copy Advisory")
                }
            }
            if (actionPlanExpanded) {
                Spacer(Modifier.height(4.dp))
                Text(
                    "Immediate Actions",
                    color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 14.sp
                )
                BreachMetadata.immediateActions(alert).forEach { action ->
                    Text(
                        "• $action",
                        color = BreachWatchTokens.OnSurfaceVariant, style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(start = 8.dp, top = 2.dp)
                    )
                }
            }
            // Action buttons key off the personal-data score, not
            // the display label: a capped unconfirmed claim with a
            // high score still needs its victim-warning button.
            if (alwaysShowActions || BreachMetadata.isCritical(alert) ||
                BreachMetadata.isCardOrFinancial(alert)
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { showLanguagePicker = true }) {
                        Text("Victim warning")
                    }
                    OutlinedButton(onClick = { shareReportPack(context, alert, IncidentGrouping.related(alert, allAlerts)) }) {
                        Text("Report pack")
                    }
                }
                Text(
                    "Victim warning is a ready public message with words to say to the bank, " +
                        "in English, Roman Urdu or Urdu — pick the language when sharing. " +
                        "Report pack is metadata, source link and safety advice for NCCIA or the " +
                        "bank/company; sharing it adds a record in Watchlist > Report History. " +
                        "Neither contains personal data values.",
                    color = Color.Gray, style = MaterialTheme.typography.bodySmall
                )
            }
    if (showLanguagePicker) {
        VictimWarningLanguagePicker(alert) { showLanguagePicker = false }
    }
    if (showDetail) {
        AlertDetailSheet(
            alert = alert,
            reviewed = reviewed,
            onReviewedChange = onReviewedChange,
            saved = saved,
            onSavedChange = onSavedChange,
            onDismiss = { showDetail = false },
            related = IncidentGrouping.related(alert, allAlerts),
            possibleReports = IncidentGrouping.possibleRelatedReports(
                alert, allAlerts
            ),
            possibleFilings = IncidentGrouping.possibleRelatedFilings(
                alert, allAlerts
            )
        )
    }

        }
    }
}
