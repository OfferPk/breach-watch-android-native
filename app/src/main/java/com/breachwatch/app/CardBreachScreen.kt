package com.breachwatch.app

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.breachwatch.app.data.AlertRepository
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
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
fun CardBreachScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var alerts by remember { mutableStateOf<List<BreachAlert>>(emptyList()) }
    var updatedAt by remember { mutableStateOf("Syncing...") }
    var loading by remember { mutableStateOf(true) }
    var countryFilter by remember { mutableStateOf("ALL") }
    var cardOnly by remember { mutableStateOf(false) }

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
    val filtered = remember(alerts, countryFilter, cardOnly) {
        alerts.filter { a ->
            val countryOk = countryFilter == "ALL" || BreachMetadata.countryCode(a) == countryFilter
            val cardOk = !cardOnly || BreachMetadata.isCardOrFinancial(a)
            countryOk && cardOk
        }.sortedWith(
            compareByDescending<BreachAlert> { BreachMetadata.isCardOrFinancial(it) }
                .thenByDescending { it.publishedAt }
        )
    }

    Column(modifier = Modifier.fillMaxSize().padding(12.dp)) {
        Text("Card Breach Alerts", style = MaterialTheme.typography.titleLarge, color = Color.White)
        Text(
            "Breach reports by country. Only data-type labels are shown — never actual " +
                "card numbers, CVVs, SSNs, names or addresses. Each alert links to its " +
                "public source report.",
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
                selected = !cardOnly,
                onClick = { cardOnly = false },
                label = { Text("All breaches") }
            )
            FilterChip(
                selected = cardOnly,
                onClick = { cardOnly = true },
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
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(filtered, key = { it.id }) { alert ->
                    CardBreachCard(alert)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CardBreachCard(alert: BreachAlert) {
    val context = LocalContext.current
    val badgeColor = when (alert.severity) {
        "HIGH" -> Color(0xFFEF4444)
        "MEDIUM" -> Color(0xFFF59E0B)
        else -> Color(0xFF22C55E)
    }
    val labels = BreachMetadata.dataTypeLabels(alert)
    val sourceUrl = BreachMetadata.safeSourceUrl(alert)

    Surface(color = Color(0xFF111827), shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth()) {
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
        }
    }
}
