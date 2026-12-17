package com.breachwatch.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.widget.Toast
import android.net.Uri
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
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.breachwatch.app.data.AlertRepository
import com.breachwatch.app.data.BackupManager
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
import com.breachwatch.app.data.ReportHistoryStore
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
    var usaOnly by remember { mutableStateOf(WatchlistStore.usaOnly(context)) }
    var query by remember { mutableStateOf("") }
    // Full saved copies (v1.8): the Saved mode reads from here, so a
    // bookmarked alert stays visible with all its actions even after it
    // rotates out of the live feed.
    var savedAlerts by remember { mutableStateOf(BackupManager.savedAlerts(context)) }
    val savedIds = remember(savedAlerts) { savedAlerts.map { it.id }.toSet() }
    val watchlistKeywords = remember { WatchlistStore.keywords(context) }
    val priorityCountry = remember { WatchlistStore.priorityCountry(context) }
    // Opened from a critical notification while the app was already running.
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

    val countries = remember(alerts) {
        alerts.groupingBy { BreachMetadata.countryCode(it) }.eachCount()
            .entries.sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key })
    }
    val criticalCount = remember(alerts) { alerts.count { BreachMetadata.isCritical(it) } }
    fun isWatchlistOrPriority(a: BreachAlert): Boolean =
        WatchlistStore.matchesText(watchlistKeywords, "${a.title} ${a.summary} ${a.source}") ||
            BreachMetadata.countryCode(a) == priorityCountry
    val kpiCounts = remember(alerts, reviewedIds) {
        mapOf(
            "NEW24" to alerts.count { BreachMetadata.isNew24h(it) },
            "UNREVIEWED" to alerts.count { it.id !in reviewedIds },
            "WATCHLIST_PK" to alerts.count { isWatchlistOrPriority(it) },
            "CARD" to alerts.count { BreachMetadata.isCardOrFinancial(it) }
        )
    }
    val filtered = remember(
        alerts, countryFilter, modeFilter, kpiFilter, subFilter, sortMode, reviewedIds,
        usaOnly, query, savedAlerts
    ) {
        // Saved mode lists the on-device bookmarked copies instead of the
        // live feed. Search, category chips and sort still apply, but the
        // feed-triage filters (USA Only, country, KPI) do not hide saved
        // alerts — a bookmarked non-US alert must never vanish from Saved
        // just because USA Only defaults on.
        val savedMode = modeFilter == "SAVED"
        val source = if (savedMode) savedAlerts else alerts
        val base = source.filter { a ->
            val countryOk = savedMode || countryFilter == "ALL" ||
                BreachMetadata.countryCode(a) == countryFilter
            val modeOk = when (modeFilter) {
                "CRITICAL" -> BreachMetadata.isCritical(a)
                "CARD" -> BreachMetadata.isCardOrFinancial(a)
                else -> true
            }
            val kpiOk = if (savedMode) true else when (kpiFilter) {
                "NEW24" -> BreachMetadata.isNew24h(a)
                "UNREVIEWED" -> a.id !in reviewedIds
                "WATCHLIST_PK" -> isWatchlistOrPriority(a)
                "CARD" -> BreachMetadata.isCardOrFinancial(a)
                else -> true
            }
            val subOk = when (subFilter) {
                "CARD" -> BreachMetadata.isPaymentCard(a)
                "SSN" -> BreachMetadata.isSsnIdentity(a)
                "HIPAA" -> BreachMetadata.isHipaaMedical(a)
                "KEV" -> BreachMetadata.isCisaKev(a)
                "CREDENTIALS" -> BreachMetadata.isCredentialsOrPii(a)
                "RANSOMWARE" -> BreachMetadata.isRansomware(a)
                "UNREVIEWED" -> a.id !in reviewedIds
                else -> true
            }
            val usaOk = savedMode || !usaOnly || BreachMetadata.isUs(a)
            val searchOk = BreachMetadata.matchesSearch(a, query)
            countryOk && modeOk && kpiOk && subOk && usaOk && searchOk
        }
        when (sortMode) {
            "IMPACT" -> base.sortedWith(
                compareByDescending<BreachAlert> { BreachMetadata.affectedCount(it) ?: 0L }
                    .thenByDescending { it.publishedAt }
            )
            "UNREVIEWED" -> base.sortedWith(
                compareBy<BreachAlert> { it.id in reviewedIds }
                    .thenByDescending { it.publishedAt }
            )
            else -> base.sortedWith(
                compareByDescending<BreachAlert> { BreachMetadata.isCritical(it) }
                    .thenByDescending { it.publishedAt }
            )
        }
    }

    Column(modifier = Modifier.fillMaxSize().padding(12.dp)) {
        Text("Card Breach Alerts", style = MaterialTheme.typography.titleLarge, color = Color.White)
        Text(
            "Breach reports by country. Only data-type labels are shown — never actual " +
                "card numbers, CVVs, SSNs, names or addresses. Each alert links to its " +
                "public source report. Critical marks personal-data breaches where " +
                "scammers can target people, judged from data-type labels, affected " +
                "count and recency only.",
            color = Color(0xFF94A3B8), fontSize = 13.sp,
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
                "WATCHLIST_PK" to "Watchlist / $priorityCountry",
                "CARD" to "Card / Financial"
            ).forEach { (key, label) ->
                val selected = kpiFilter == key
                Surface(
                    color = if (selected) Color(0xFF0C4A6E) else Color(0xFF111827),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.weight(1f).clickable {
                        kpiFilter = if (selected) null else key
                    }
                ) {
                    Column(
                        Modifier.padding(horizontal = 8.dp, vertical = 10.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Text(
                            "${kpiCounts[key] ?: 0}",
                            color = if (selected) Color(0xFF7DD3FC) else Color.White,
                            fontSize = 20.sp, fontWeight = FontWeight.Bold
                        )
                        Text(
                            label, color = Color(0xFF94A3B8), fontSize = 11.sp,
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
                    usaOnly = !usaOnly
                    WatchlistStore.setUsaOnly(context, usaOnly)
                },
                label = { Text("USA Only") }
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
                "UNREVIEWED" to "Unreviewed First"
            ).forEach { (key, label) ->
                FilterChip(
                    selected = sortMode == key,
                    onClick = { sortMode = key },
                    label = { Text(label) }
                )
            }
        }
        Spacer(Modifier.height(4.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = countryFilter == "ALL",
                onClick = { countryFilter = "ALL" },
                label = { Text("All countries · ${alerts.size}") }
            )
            countries.forEach { (code, count) ->
                FilterChip(
                    selected = countryFilter == code,
                    onClick = { countryFilter = code },
                    label = { Text("${BreachMetadata.countryLabel(code)} · $count") }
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
                    "apply; USA Only, country and KPI filters apply to the " +
                    "live feed only. Removing a bookmark removes it here too.",
                color = Color(0xFF94A3B8), fontSize = 12.sp,
                modifier = Modifier.padding(top = 4.dp)
            )
        }
        Text(
            text = if (modeFilter == "SAVED") {
                "${filtered.size} saved alerts"
            } else {
                "${filtered.size} alerts · Last sync: $updatedAt"
            },
            color = Color.Gray, fontSize = 12.sp,
            modifier = Modifier.padding(vertical = 6.dp)
        )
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
            LaunchedEffect(filtered, highlightAlertId) {
                val index = filtered.indexOfFirst { it.id == highlightAlertId }
                if (index >= 0) listState.animateScrollToItem(index)
            }
            LazyColumn(state = listState, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(filtered, key = { it.id }) { alert ->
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
                            // Reload the saved copies so Saved mode, the
                            // chip count and bookmark icons stay in sync;
                            // unbookmarking in Saved removes the card now.
                            savedAlerts = BackupManager.savedAlerts(context)
                        },
                        alwaysShowActions = modeFilter == "SAVED"
                    )
                }
            }
        }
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
    alwaysShowActions: Boolean = false
) {
    val context = LocalContext.current
    val badgeColor = when (alert.severity) {
        "CRITICAL", "HIGH" -> Color(0xFFEF4444)
        "MEDIUM" -> Color(0xFFF59E0B)
        else -> Color(0xFF22C55E)
    }
    val labels = BreachMetadata.dataTypeLabels(alert)
    val sourceUrl = BreachMetadata.safeSourceUrl(alert)
    var actionPlanExpanded by remember(alert.id) { mutableStateOf(false) }
    var showLanguagePicker by remember(alert.id) { mutableStateOf(false) }

    Surface(
        color = Color(0xFF111827),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
            .alpha(if (reviewed) 0.55f else 1f)
            .then(
            if (isHighlighted) Modifier.border(2.dp, Color(0xFFEF4444), RoundedCornerShape(12.dp))
            else Modifier
        )
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.background(badgeColor.copy(alpha = 0.2f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(alert.severity, color = badgeColor, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    BreachMetadata.usStateLabel(alert),
                    color = Color(0xFF38BDF8), fontSize = 12.sp, fontWeight = FontWeight.SemiBold
                )
                Spacer(Modifier.width(8.dp))
                Text(BreachMetadata.publishedDate(alert), color = Color.Gray, fontSize = 12.sp)
            }
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val verification = BreachMetadata.verificationLabel(alert)
                val verificationColor = when (verification) {
                    "Verified", "Official US Filing" -> Color(0xFF22C55E)
                    "CISA KEV" -> Color(0xFF7DD3FC)
                    "Ransomware Claim" -> Color(0xFFF59E0B)
                    else -> Color(0xFF38BDF8)
                }
                Box(
                    Modifier.background(
                        verificationColor.copy(alpha = 0.2f), RoundedCornerShape(20.dp)
                    ).padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(
                        verification, color = verificationColor,
                        fontSize = 11.sp, fontWeight = FontWeight.Bold
                    )
                }
                if (BreachMetadata.isNew24h(alert)) {
                    Box(
                        Modifier.background(Color(0xFFEF4444), RoundedCornerShape(20.dp))
                            .padding(horizontal = 8.dp, vertical = 2.dp)
                    ) {
                        Text(
                            "NEW", color = Color.White,
                            fontSize = 11.sp, fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
            val criticalReasons = BreachMetadata.criticalReasons(alert)
            if (criticalReasons.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                Box(
                    Modifier.background(Color(0xFFEF4444), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text("CRITICAL", color = Color.White, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    "Why critical: " + criticalReasons.joinToString("; "),
                    color = Color(0xFFFCA5A5), fontSize = 13.sp
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(alert.title, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
            BreachMetadata.affectedPill(alert)?.let { pill ->
                Spacer(Modifier.height(4.dp))
                Box(
                    Modifier.background(Color(0xFFFBBF24).copy(alpha = 0.2f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(pill, color = Color(0xFFFBBF24), fontSize = 12.sp, fontWeight = FontWeight.Bold)
                }
            }
            Spacer(Modifier.height(6.dp))
            if (labels.isEmpty()) {
                Text(
                    "Data types not confirmed in the source report.",
                    color = Color(0xFF94A3B8), fontSize = 13.sp
                )
            } else {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    labels.forEach { label ->
                        Box(
                            Modifier.background(Color(0xFF1E293B), RoundedCornerShape(20.dp))
                                .padding(horizontal = 8.dp, vertical = 3.dp)
                        ) {
                            Text(label, color = Color(0xFFE2E8F0), fontSize = 12.sp)
                        }
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
            Text(BreachMetadata.safetyAdvice(alert), color = Color(0xFFCBD5E1), fontSize = 13.sp)
            Spacer(Modifier.height(8.dp))
            Text("Source: ${alert.source}", color = Color.Gray, fontSize = 12.sp)
            if (sourceUrl != null) {
                TextButton(onClick = {
                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(sourceUrl)))
                }) {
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
                    color = Color.Gray, fontSize = 12.sp
                )
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = reviewed,
                    onCheckedChange = onReviewedChange
                )
                Text(
                    if (reviewed) "Reviewed ✓" else "Mark reviewed",
                    color = if (reviewed) Color(0xFF94A3B8) else Color.White,
                    fontSize = 13.sp
                )
                Spacer(Modifier.weight(1f))
                IconButton(onClick = { onSavedChange(!saved) }) {
                    Icon(
                        if (saved) Icons.Default.Bookmark else Icons.Default.BookmarkBorder,
                        contentDescription = if (saved) "Remove bookmark" else "Save/Bookmark",
                        tint = Color(0xFFFBBF24)
                    )
                }
                IconButton(onClick = { AlertCardSharer.shareAlertCard(context, alert) }) {
                    Icon(
                        Icons.Default.Share,
                        contentDescription = "Share Card",
                        tint = Color(0xFF38BDF8)
                    )
                }
                Text("Share Card", color = Color(0xFF38BDF8), fontSize = 13.sp)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { actionPlanExpanded = !actionPlanExpanded }) {
                    Text(if (actionPlanExpanded) "Hide Action Plan" else "Action Plan")
                }
                OutlinedButton(onClick = {
                    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE)
                        as ClipboardManager
                    clipboard.setPrimaryClip(
                        ClipData.newPlainText(
                            "Breach Watch advisory",
                            BreachMetadata.copyAdvisoryText(alert)
                        )
                    )
                    Toast.makeText(context, "Advisory copied", Toast.LENGTH_SHORT).show()
                }) {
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
                        color = Color(0xFFCBD5E1), fontSize = 13.sp,
                        modifier = Modifier.padding(start = 8.dp, top = 2.dp)
                    )
                }
            }
            if (alwaysShowActions || BreachMetadata.isCritical(alert) ||
                BreachMetadata.isCardOrFinancial(alert)
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { showLanguagePicker = true }) {
                        Text("Victim warning")
                    }
                    OutlinedButton(onClick = {
                        // Keep an on-device record of this report-pack share;
                        // add who it was sent to later in Watchlist > Report
                        // History, or delete the record there.
                        ReportHistoryStore.recordReportPack(context, alert)
                        val share = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "Breach Watch report pack: ${alert.title}")
                            putExtra(Intent.EXTRA_TEXT, BreachMetadata.shareReportText(alert))
                        }
                        context.startActivity(Intent.createChooser(share, "Share report pack"))
                    }) {
                        Text("Report pack")
                    }
                }
                Text(
                    "Victim warning is a ready public message with words to say to the bank, " +
                        "in English, Roman Urdu or Urdu — pick the language when sharing. " +
                        "Report pack is metadata, source link and safety advice for NCCIA or the " +
                        "bank/company; sharing it adds a record in Watchlist > Report History. " +
                        "Neither contains personal data values.",
                    color = Color.Gray, fontSize = 12.sp
                )
            }
    if (showLanguagePicker) {
        AlertDialog(
            onDismissRequest = { showLanguagePicker = false },
            title = { Text("Victim warning language") },
            text = {
                Column {
                    Text(
                        "Choose the language for the warning message:",
                        color = Color(0xFF94A3B8), fontSize = 13.sp
                    )
                    BreachMetadata.WarningLanguage.values().forEach { language ->
                        TextButton(onClick = {
                            showLanguagePicker = false
                            val share = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(
                                    Intent.EXTRA_SUBJECT,
                                    "Warning: data breach at ${alert.title}"
                                )
                                putExtra(
                                    Intent.EXTRA_TEXT,
                                    BreachMetadata.victimWarningText(alert, language)
                                )
                            }
                            context.startActivity(
                                Intent.createChooser(share, "Share victim warning")
                            )
                        }) {
                            Text(language.label, fontSize = 16.sp)
                        }
                    }
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { showLanguagePicker = false }) {
                    Text("Cancel")
                }
            }
        )
    }

        }
    }
}
