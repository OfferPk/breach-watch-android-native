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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import com.breachwatch.app.ui.theme.BreachWatchTokens
import com.breachwatch.app.ui.theme.LocalBreachColors
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
import com.breachwatch.app.data.FeedQuality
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
    enabled: Boolean = true,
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
            enabled = enabled,
            onClick = { onSelect("ALL") },
            label = { Text("All US states ($usTotal)") }
        )
        counts.forEach { (code, count) ->
            FilterChip(
                selected = selectedState == code,
                enabled = enabled,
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
private enum class HealthLineLevel { RED, AMBER, MUTED }

private fun staleWarning(
    h: SourceHealth, nowMs: Long
): Pair<String, HealthLineLevel>? {
    if (h.status == "skipped" || h.status == "offline") return null
    if (h.lastSuccessAt.isBlank()) {
        return "⚠ STALE · no successful run recorded yet" to HealthLineLevel.RED
    }
    val successMs = try {
        Instant.parse(h.lastSuccessAt).toEpochMilli()
    } catch (_: Exception) {
        return "⚠ STALE · last success time unreadable: ${h.lastSuccessAt}" to
            HealthLineLevel.AMBER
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
    val level = if (ageMs > 7L * 24 * 60 * 60 * 1000) {
        HealthLineLevel.RED
    } else {
        HealthLineLevel.AMBER
    }
    return "⚠ STALE · last success $ageText (over 48h)" to level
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
private fun newestRecordLine(
    h: SourceHealth, nowMs: Long
): Pair<String, HealthLineLevel>? {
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
            "in ${ageDays}d" to HealthLineLevel.AMBER
    } else {
        "Newest record: $date (${ageDays}d old)" to HealthLineLevel.MUTED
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
        color = BreachWatchTokens.Surface,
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
                color = BreachWatchTokens.OnSurface, fontWeight = FontWeight.SemiBold, fontSize = 14.sp
            )
            if (expanded) {
                Spacer(Modifier.height(6.dp))
                if (health.isEmpty()) {
                    Text(
                        "This feed copy has no source health yet. It appears " +
                            "after the next hourly feed update (v2.0 backend).",
                        color = BreachWatchTokens.Muted, fontSize = 13.sp
                    )
                } else {
                    health.forEach { h ->
                        val (badge, badgeColor) = when (h.status) {
                            "ok" -> "OK" to
                                LocalBreachColors.current.healthOkText
                            "offline" -> "OFFLINE" to
                                LocalBreachColors.current.healthOfflineText
                            "skipped" -> "SKIPPED" to
                                LocalBreachColors.current.healthSkippedText
                            "error" -> "FAILED" to
                                LocalBreachColors.current.healthFailedText
                            else -> h.status.uppercase() to
                                LocalBreachColors.current.healthSkippedText
                        }
                        Text(
                            "$badge  ${h.source}",
                            color = badgeColor, fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        staleWarning(h, nowMs)?.let { (label, level) ->
                            Text(
                                label,
                                color = when (level) {
                                    HealthLineLevel.RED ->
                                        LocalBreachColors.current.staleRedText
                                    HealthLineLevel.AMBER ->
                                        LocalBreachColors.current.staleAmberText
                                    HealthLineLevel.MUTED ->
                                        BreachWatchTokens.Muted
                                },
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.padding(start = 8.dp)
                            )
                        }
                        newestRecordLine(h, nowMs)?.let { (label, level) ->
                            Text(
                                label,
                                color = when (level) {
                                    HealthLineLevel.RED ->
                                        LocalBreachColors.current.staleRedText
                                    HealthLineLevel.AMBER ->
                                        LocalBreachColors.current.staleAmberText
                                    HealthLineLevel.MUTED ->
                                        BreachWatchTokens.Muted
                                },
                                fontSize = 12.sp,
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
                            color = BreachWatchTokens.Muted, fontSize = 12.sp,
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
                        color = BreachWatchTokens.Faint, fontSize = 12.sp
                    )
                }
            }
        }
    }
}

/** Feed-age line (v3.1): amber >3h, red >12h, words not just colour. */
@Composable
fun FeedAgeLine(updatedAt: String) {
    val (level, text) = remember(updatedAt) {
        BreachMetadata.feedAge(updatedAt)
    }
    if (text == null) return
    val color = when (level) {
        BreachMetadata.FeedAgeLevel.RED -> BreachWatchTokens.Critical
        BreachMetadata.FeedAgeLevel.AMBER -> BreachWatchTokens.Warning
        else -> BreachWatchTokens.Faint
    }
    Text(
        text, color = color, style = MaterialTheme.typography.bodySmall,
        fontWeight = if (level == BreachMetadata.FeedAgeLevel.FRESH) {
            FontWeight.Normal
        } else {
            FontWeight.SemiBold
        },
        modifier = Modifier.padding(vertical = 2.dp).semantics {
            contentDescription = text
            if (level != BreachMetadata.FeedAgeLevel.FRESH) {
                liveRegion = LiveRegionMode.Polite
            }
        }
    )
}

/**
 * Feed-quality line (v3.1, Q37-Q52): backend counts from
 * feed_quality when present; on an older feed it says the counts
 * are not in this feed copy and shows only app-counted numbers
 * labelled as such — backend-only zeroes (duplicate/invented)
 * are never claimed by the app. No green tick: these are
 * feed-file counts, not verification of the news. Saved alerts
 * and active filters never change these numbers.
 */
@Composable
fun FeedQualitySection(
    quality: FeedQuality?,
    updatedAt: String,
    appCounted: FeedQuality?
) {
    var expanded by remember { mutableStateOf(false) }
    Surface(
        color = BreachWatchTokens.Surface,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth().clickable { expanded = !expanded }
    ) {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
            if (quality == null) {
                Text(
                    "Feed quality counts are not in this feed copy yet" +
                        if (expanded) "  ▾" else "  ▸",
                    color = BreachWatchTokens.OnSurface, fontWeight = FontWeight.SemiBold,
                    fontSize = 14.sp
                )
                if (expanded && appCounted != null) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Counted in app (from downloaded alerts): " +
                            "${appCounted.total} feed alerts · " +
                            "${appCounted.us} US · " +
                            "${appCounted.countryNotStated} country " +
                            "not stated · ${appCounted.knownNonUs} " +
                            "known non-US · ${appCounted.exactLinks} " +
                            "exact links, ${appCounted.listingLinks} " +
                            "homepage/listing links.",
                        color = BreachWatchTokens.Muted, style = MaterialTheme.typography.bodySmall
                    )
                }
            } else {
                val warningText = if (quality.warnings.isEmpty()) {
                    "no quality warnings"
                } else {
                    "⚠ ${quality.warnings.size} quality warning(s)"
                }
                Text(
                    "Feed quality · ${quality.total} feed alerts · " +
                        "${quality.us} US · ${quality.exactLinks} " +
                        "exact links · $warningText" +
                        if (expanded) "  ▾" else "  ▸",
                    color = BreachWatchTokens.OnSurface, fontWeight = FontWeight.SemiBold,
                    fontSize = 14.sp
                )
                if (expanded) {
                    Spacer(Modifier.height(6.dp))
                    val lines = buildList {
                        add(
                            "Counts counted at: " +
                                quality.countedAt.ifBlank { updatedAt } +
                                " (feed time, not when you opened the app)"
                        )
                        add(
                            "Total ${quality.total} · US ${quality.us} · " +
                                "country not stated " +
                                "${quality.countryNotStated} · known " +
                                "non-US ${quality.knownNonUs}"
                        )
                        add(
                            "CRITICAL ${quality.critical} · HIGH " +
                                "${quality.high} · MEDIUM ${quality.medium}"
                        )
                        add(
                            "Exact links ${quality.exactLinks} · " +
                                "homepage/listing links " +
                                "${quality.listingLinks}. An exact link " +
                                "opens that notice itself; the rest open " +
                                "the source listing."
                        )
                        add(
                            "Duplicate records: ${quality.duplicateExtra} · " +
                                "invented-label records: " +
                                "${quality.inventedLabelRecords}"
                        )
                        add(
                            "Incident groups: ${quality.incidentGroups} " +
                                "(same entity, separate official notices)"
                        )
                        quality.countNotStatedOfficial.entries
                            .sortedBy { it.key }
                            .forEach { (source, count) ->
                                add(
                                    "Count not stated — $source: $count. " +
                                        "Count not stated means the " +
                                        "source gave no number; it is " +
                                        "not 0 people."
                                )
                            }
                        quality.warnings.forEach { add("⚠ $it") }
                    }
                    lines.forEach { line ->
                        Text(
                            line, color = BreachWatchTokens.Muted,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(bottom = 4.dp)
                        )
                    }
                }
            }
        }
    }
}
