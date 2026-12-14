package com.breachwatch.app

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.border
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Share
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
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
import com.breachwatch.app.data.ReviewedStore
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
    val filtered = remember(alerts, countryFilter, modeFilter) {
        alerts.filter { a ->
            val countryOk = countryFilter == "ALL" || BreachMetadata.countryCode(a) == countryFilter
            val modeOk = when (modeFilter) {
                "CRITICAL" -> BreachMetadata.isCritical(a)
                "CARD" -> BreachMetadata.isCardOrFinancial(a)
                else -> true
            }
            countryOk && modeOk
        }.sortedWith(
            compareByDescending<BreachAlert> { BreachMetadata.isCritical(it) }
                .thenByDescending { BreachMetadata.isCardOrFinancial(it) }
                .thenByDescending { it.publishedAt }
        )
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
        }
        Text(
            text = "${filtered.size} alerts · Last sync: $updatedAt",
            color = Color.Gray, fontSize = 12.sp,
            modifier = Modifier.padding(vertical = 6.dp)
        )
        if (loading && filtered.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator()
            }
        } else if (filtered.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    "No alerts match this filter in the current feed.",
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
                    CardBreachCard(alert, isHighlighted = alert.id == highlightAlertId)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CardBreachCard(alert: BreachAlert, isHighlighted: Boolean = false) {
    val context = LocalContext.current
    val badgeColor = when (alert.severity) {
        "HIGH" -> Color(0xFFEF4444)
        "MEDIUM" -> Color(0xFFF59E0B)
        else -> Color(0xFF22C55E)
    }
    val labels = BreachMetadata.dataTypeLabels(alert)
    val sourceUrl = BreachMetadata.safeSourceUrl(alert)
    var reviewed by remember(alert.id) {
        mutableStateOf(ReviewedStore.isReviewed(context, alert.id))
    }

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
                    BreachMetadata.countryLabel(BreachMetadata.countryCode(alert)),
                    color = Color(0xFF38BDF8), fontSize = 12.sp, fontWeight = FontWeight.SemiBold
                )
                Spacer(Modifier.width(8.dp))
                Text(BreachMetadata.publishedDate(alert), color = Color.Gray, fontSize = 12.sp)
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
            BreachMetadata.affectedLabel(alert)?.let {
                Spacer(Modifier.height(2.dp))
                Text(it, color = Color(0xFFFBBF24), fontSize = 13.sp)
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
                    Text("Open source report")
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
                    onCheckedChange = {
                        reviewed = it
                        ReviewedStore.setReviewed(context, alert.id, it)
                    }
                )
                Text(
                    if (reviewed) "Reviewed ✓" else "Mark reviewed",
                    color = if (reviewed) Color(0xFF94A3B8) else Color.White,
                    fontSize = 13.sp
                )
                Spacer(Modifier.weight(1f))
                IconButton(onClick = { AlertCardSharer.shareAlertCard(context, alert) }) {
                    Icon(
                        Icons.Default.Share,
                        contentDescription = "Share Card",
                        tint = Color(0xFF38BDF8)
                    )
                }
                Text("Share Card", color = Color(0xFF38BDF8), fontSize = 13.sp)
            }
            if (BreachMetadata.isCritical(alert) || BreachMetadata.isCardOrFinancial(alert)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        val share = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "Warning: data breach at ${alert.title}")
                            putExtra(Intent.EXTRA_TEXT, BreachMetadata.victimWarningText(alert))
                        }
                        context.startActivity(Intent.createChooser(share, "Share victim warning"))
                    }) {
                        Text("Victim warning")
                    }
                    OutlinedButton(onClick = {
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
                    "Victim warning is a ready public message with words to say to the bank. " +
                        "Report pack is metadata, source link and safety advice for NCCIA or the " +
                        "bank/company. Neither contains personal data values.",
                    color = Color.Gray, fontSize = 12.sp
                )
            }
        }
    }
}
