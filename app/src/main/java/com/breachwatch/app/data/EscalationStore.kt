package com.breachwatch.app.data

import android.content.Context

/**
 * Amended-filing escalation state (v3.0).
 *
 * Until v2.9 only a brand-new CRITICAL alert notified: when an
 * official filing was amended upward (MEDIUM -> HIGH, or the
 * affected count doubled / crossed 100k or 1M) the feed updated
 * silently and nobody was told the breach they had already seen
 * had grown. This store snapshots each feed alert's display
 * severity rank and affected count; on the next sync an alert
 * that escalated past the thresholds below is reported once as
 * an [UPDATED] notification by the worker.
 *
 * Only alert IDs, severity ranks and counts are stored — metadata
 * only, never personal data values.
 */
object EscalationStore {
    private const val PREFS = "breach_watch_escalation"
    private const val KEY_SNAPSHOT = "snapshot"

    data class Escalation(
        val alert: BreachAlert,
        val oldSeverity: String,
        val newSeverity: String,
        val oldCount: Long,
        val newCount: Long
    ) {
        val severityChanged: Boolean get() = oldSeverity != newSeverity
        val countChanged: Boolean get() = oldCount != newCount
    }

    fun rank(severity: String): Int = when (severity.trim().uppercase()) {
        "CRITICAL" -> 3
        "HIGH" -> 2
        "MEDIUM" -> 1
        else -> 0 // INFO and anything unknown
    }

    private fun severityName(rank: Int): String = when (rank) {
        3 -> "CRITICAL"
        2 -> "HIGH"
        1 -> "MEDIUM"
        else -> "INFO"
    }

    /**
     * Pure escalation decision (logic table in the v3.0 blueprint):
     * severity rank rose, OR count at least doubled with a jump of
     * more than 10,000 (from a known count), OR count crossed the
     * 100k / 1M line. A fall never escalates; the snapshot still
     * updates so later growth is measured from the new base.
     */
    fun escalated(
        oldRank: Int, oldCount: Long, newRank: Int, newCount: Long
    ): Boolean {
        if (newRank > oldRank) return true
        if (oldCount > 0 && newCount >= 2 * oldCount &&
            newCount - oldCount > 10_000
        ) return true
        if (oldCount < 100_000 && newCount >= 100_000) return true
        if (oldCount < 1_000_000 && newCount >= 1_000_000) return true
        return false
    }

    /**
     * Compares the current feed with the stored snapshot and
     * returns the escalations to notify. The snapshot is rebuilt
     * from the current feed on every permitted sync (ids that left
     * the feed are pruned, non-escalated values update, so the
     * same escalation never fires twice).
     *
     * @param canNotify false when notification permission is
     * missing: then the snapshot is not touched at all, so a
     * pending escalation still fires once permission is granted
     * (same rule as CriticalNotificationStore).
     * @param handledIds ids already notified this sync (e.g. a
     * HIGH -> CRITICAL alert the critical store just announced);
     * they are not reported again as [UPDATED].
     */
    /**
     * Retention guard (v3.2): merge quiet-baselined alerts into
     * the snapshot at their current rank/count, preserving every
     * existing entry, so a later genuine amendment still
     * escalates from this base instead of notifying as new.
     * If no snapshot exists yet the first-sync baseline in
     * checkAndMark still owns it, so nothing is written.
     */
    fun markQuiet(context: Context, alerts: List<BreachAlert>) {
        if (alerts.isEmpty()) return
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val stored = prefs.getStringSet(KEY_SNAPSHOT, null) ?: return
        val entries = stored.toMutableSet()
        val quietIds = alerts.map { it.id }.toSet()
        entries.removeAll { it.substringBefore("|") in quietIds }
        alerts.forEach { alert ->
            val rank = rank(BreachMetadata.displaySeverity(alert))
            val count = BreachMetadata.affectedCount(alert) ?: 0L
            entries.add("${alert.id}|$rank|$count")
        }
        prefs.edit().putStringSet(KEY_SNAPSHOT, entries).apply()
    }

    fun checkAndMark(
        context: Context,
        alerts: List<BreachAlert>,
        canNotify: Boolean,
        handledIds: Set<String>
    ): List<Escalation> {
        if (!canNotify) return emptyList()
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val stored = prefs.getStringSet(KEY_SNAPSHOT, null)
        // Snapshot entries are "id|rank|count"; alert ids are hex
        // and never contain "|".
        val old = stored.orEmpty().mapNotNull { entry ->
            val parts = entry.split("|")
            if (parts.size != 3) null
            else parts[0] to (parts[1].toIntOrNull() to parts[2].toLongOrNull())
        }.mapNotNull { (id, rankCount) ->
            val (r, c) = rankCount
            if (r == null || c == null) null else id to (r to c)
        }.toMap()

        val current = alerts.associate { alert ->
            alert.id to (rank(BreachMetadata.displaySeverity(alert)) to
                (BreachMetadata.affectedCount(alert) ?: 0L))
        }
        // First permitted sync: baseline silently, no flood. When
        // permission was missing nothing was written, so this is
        // still the baseline whenever permission first arrives.
        val firstSync = stored == null
        val escalations = if (firstSync) emptyList() else alerts.mapNotNull { alert ->
            val (oldRank, oldCount) = old[alert.id] ?: return@mapNotNull null
            val (newRank, newCount) = current.getValue(alert.id)
            if (alert.id in handledIds) return@mapNotNull null
            if (!escalated(oldRank, oldCount, newRank, newCount)) {
                return@mapNotNull null
            }
            Escalation(
                alert = alert,
                oldSeverity = severityName(oldRank),
                newSeverity = severityName(newRank),
                oldCount = oldCount,
                newCount = newCount
            )
        }
        prefs.edit().putStringSet(
            KEY_SNAPSHOT,
            current.map { (id, rankCount) ->
                "$id|${rankCount.first}|${rankCount.second}"
            }.toSet()
        ).apply()
        return escalations
    }
}
