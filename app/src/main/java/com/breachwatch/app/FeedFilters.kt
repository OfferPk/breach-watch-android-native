package com.breachwatch.app

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
import com.breachwatch.app.data.SourceHealth

/**
 * US state filter chips with counts (v2.0), shared by Feed and Card
 * Breach: "All US states (198)", "CA (15)", "TX (15)", "Nationwide (n)".
 * Counts come from the live feed's US alerts. Selecting a state is
 * reported through [onSelect]; "ALL" clears the state filter.
 */
@Composable
fun UsStateFilterRow(
    alerts: List<BreachAlert>,
    selectedState: String,
    onSelect: (String) -> Unit
) {
    val counts = remember(alerts) { BreachMetadata.usStateCounts(alerts) }
    if (counts.isEmpty()) return
    val usTotal = remember(counts) { counts.sumOf { it.second } }
    Row(
        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        FilterChip(
            selected = selectedState == "ALL",
            onClick = { onSelect("ALL") },
            label = { Text("All US states ($usTotal)") }
        )
        counts.forEach { (code, count) ->
            FilterChip(
                selected = selectedState == code,
                onClick = { onSelect(if (selectedState == code) "ALL" else code) },
                label = { Text("$code ($count)") }
            )
        }
    }
}

/**
 * Source health (v2.0): which backend sources ran, which failed, when
 * each last succeeded, and how many records it fetched this run / has
 * stored in the feed. Shown collapsed on the Feed and expanded in
 * Watchlist. Older feeds without source_health show an honest note
 * instead of guessing.
 */
@Composable
fun SourceHealthSection(
    health: List<SourceHealth>,
    initiallyExpanded: Boolean = false
) {
    var expanded by remember { mutableStateOf(initiallyExpanded) }
    val okCount = health.count { it.status == "ok" }
    val problemCount = health.count { it.status == "error" || it.status == "offline" }
    Surface(
        color = Color(0xFF111827),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth().clickable { expanded = !expanded }
    ) {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
            Text(
                "Source health" +
                    if (health.isEmpty()) "" else
                        " · $okCount ok" +
                            (if (problemCount > 0) " · $problemCount failed/offline" else "") +
                            if (expanded) "  ▾" else "  ▸",
                color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 14.sp
            )
            if (expanded) {
                Spacer(Modifier.height(6.dp))
                if (health.isEmpty()) {
                    Text(
                        "This feed copy has no source health yet. It appears " +
                            "after the next hourly feed update (v2.0 backend).",
                        color = Color(0xFF94A3B8), fontSize = 13.sp
                    )
                } else {
                    health.forEach { h ->
                        val (badge, badgeColor) = when (h.status) {
                            "ok" -> "OK" to Color(0xFF22C55E)
                            "offline" -> "OFFLINE" to Color(0xFFF59E0B)
                            "skipped" -> "SKIPPED" to Color(0xFF94A3B8)
                            "error" -> "FAILED" to Color(0xFFEF4444)
                            else -> h.status.uppercase() to Color(0xFF94A3B8)
                        }
                        Text(
                            "$badge  ${h.source}",
                            color = badgeColor, fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            buildString {
                                append("Fetched this run: ${h.fetchedThisRun}")
                                append(" · In feed: ${h.storedCount}")
                                if (h.lastSuccessAt.isNotBlank()) {
                                    append("\nLast success: ${h.lastSuccessAt}")
                                } else if (h.status != "ok") {
                                    append("\nLast success: not recorded yet")
                                }
                                if (h.error.isNotBlank()) {
                                    append("\n${h.error}")
                                }
                                if (h.status == "error" && h.storedCount > 0) {
                                    append("\nPreviously stored records are kept.")
                                }
                            },
                            color = Color(0xFF94A3B8), fontSize = 12.sp,
                            modifier = Modifier.padding(start = 8.dp, bottom = 6.dp)
                        )
                    }
                    Text(
                        "Health is written by the hourly backend run into " +
                            "alerts.json. A failed source never removes its " +
                            "already-stored alerts.",
                        color = Color(0xFF64748B), fontSize = 12.sp
                    )
                }
            }
        }
    }
}
