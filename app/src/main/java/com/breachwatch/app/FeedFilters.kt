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
import java.time.Instant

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
                // v2.7: the Nationwide bucket also holds US claims
                // whose state the source never stated.
                label = {
                    Text(
                        if (code == "Nationwide") {
                            "Nationwide / state not stated ($count)"
                        } else {
                            "$code ($count)"
                        }
                    )
                }
            )
        }
    }
}

/**
 * Stale check (v2.1, offline rule v2.4): a source is stale when it
 * has no recorded successful run, or when its last success is older
 * than ~48 hours. A deliberately skipped source (crt.sh with no
 * authorized domains) and a source the backend reports as "offline"
 * (Maine AG: the AG took its public database offline and says it
 * will remain offline; the backend probes it hourly and it
 * auto-resumes) never warn — warning forever about a known-offline
 * source is a false alarm. The OFFLINE badge and reason still show.
 * Returns the warning label and its colour —
 * amber past 48h, red when no success was ever recorded or the last
 * success is over 7 days old — or null when the source is fresh.
 */
private fun staleWarning(h: SourceHealth, nowMs: Long): Pair<String, Color>? {
    if (h.status == "skipped" || h.status == "offline") return null
    if (h.lastSuccessAt.isBlank()) {
        return "⚠ STALE · no successful run recorded yet" to Color(0xFFEF4444)
    }
    val successMs = try {
        Instant.parse(h.lastSuccessAt).toEpochMilli()
    } catch (_: Exception) {
        return "⚠ STALE · last success time unreadable: ${h.lastSuccessAt}" to
            Color(0xFFF59E0B)
    }
    val ageMs = nowMs - successMs
    val staleAfterMs = 48L * 60 * 60 * 1000
    if (ageMs <= staleAfterMs) return null
    val ageHours = ageMs / (60 * 60 * 1000)
    val ageText = if (ageHours >= 48) {
        "${ageHours / 24}d ${ageHours % 24}h ago"
    } else {
        "${ageHours}h ago"
    }
    val color = if (ageMs > 7L * 24 * 60 * 60 * 1000) {
        Color(0xFFEF4444)
    } else {
        Color(0xFFF59E0B)
    }
    return "⚠ STALE · last success $ageText (over 48h)" to color
}

/**
 * Newest-record line (v2.9): how old the newest record a source
 * itself offered is. A source can run green every hour while
 * publishing nothing new (HHS newest filing was 30 days old), which
 * the stale warning cannot see. Amber only, never red and never in
 * the stale count or a notification: slow official filings lag
 * legitimately, so this is information, not an alarm. Fast sources
 * warn past 14 days, slow official filings past 60.
 */
private fun newestRecordLine(h: SourceHealth, nowMs: Long): Pair<String, Color>? {
    if (h.newestRecordAt.isBlank()) return null
    val ms = try {
        Instant.parse(h.newestRecordAt).toEpochMilli()
    } catch (_: Exception) {
        return null
    }
    val ageDays = maxOf(0L, (nowMs - ms) / (24L * 60 * 60 * 1000))
    val slow = h.source in setOf(
        "HHS OCR HIPAA Breach Portal", "Texas Attorney General",
        "California Attorney General", "Maine Attorney General"
    )
    val limitDays = if (slow) 60L else 14L
    val date = h.newestRecordAt.take(10)
    return if (ageDays > limitDays && h.status == "ok") {
        "⚠ Newest record: $date (${ageDays}d old) — no new records " +
            "in ${ageDays}d" to Color(0xFFF59E0B)
    } else {
        "Newest record: $date (${ageDays}d old)" to Color(0xFF94A3B8)
    }
}

/**
 * Source health (v2.0, stale warning v2.1): which backend sources ran,
 * which failed, when each last succeeded, and how many records it
 * fetched this run / has stored in the feed. Stale sources (no success
 * recorded, or last success over ~48h old; skipped never counts) are
 * counted in the header and flagged amber/red per source. Shown
 * collapsed on the Feed and expanded in Watchlist. Older feeds without
 * source_health show an honest note instead of guessing.
 */
@Composable
fun SourceHealthSection(
    health: List<SourceHealth>,
    initiallyExpanded: Boolean = false
) {
    var expanded by remember { mutableStateOf(initiallyExpanded) }
    val okCount = health.count { it.status == "ok" }
    val problemCount = health.count { it.status == "error" }
    val offlineCount = health.count { it.status == "offline" }
    val nowMs = remember(health) { System.currentTimeMillis() }
    val staleCount = remember(health, nowMs) {
        health.count { staleWarning(it, nowMs) != null }
    }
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
                            (if (problemCount > 0) " · $problemCount failed" else "") +
                            (if (offlineCount > 0) " · $offlineCount offline" else "") +
                            (if (staleCount > 0) " · ⚠ $staleCount stale" else "") +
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
                        staleWarning(h, nowMs)?.let { (label, color) ->
                            Text(
                                label,
                                color = color, fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.padding(start = 8.dp)
                            )
                        }
                        newestRecordLine(h, nowMs)?.let { (label, color) ->
                            Text(
                                label,
                                color = color, fontSize = 12.sp,
                                modifier = Modifier.padding(start = 8.dp)
                            )
                        }
                        Text(
                            buildString {
                                append("Fetched this run: ${h.fetchedThisRun}")
                                if (h.parsedThisRun > 0) {
                                    append(" · Parsed: ${h.parsedThisRun}")
                                }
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
                            "already-stored alerts. STALE means no successful " +
                            "run recorded, or the last success is over 48 " +
                            "hours old; a deliberately skipped or " +
                            "known-offline source never warns. Newest record " +
                            "is the newest date the source itself offered; " +
                            "amber there only means nothing new lately, " +
                            "not a failure.",
                        color = Color(0xFF64748B), fontSize = 12.sp
                    )
                }
            }
        }
    }
}
