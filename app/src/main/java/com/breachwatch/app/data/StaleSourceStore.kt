package com.breachwatch.app.data

import android.content.Context
import java.time.Instant

/**
 * Stale-source local notifications (v2.2, zero Firebase).
 *
 * A source is stale exactly as the Source Health UI defines it (v2.1,
 * offline rule v2.4): it was not deliberately skipped, is not reported
 * known-offline by the backend (Maine AG's database is offline by the
 * AG's own decision and is probed hourly), and either no successful
 * run was ever recorded, or its last success is older than 48 hours. When a source
 * crosses into stale, the background worker posts ONE local
 * notification for it; the source is then remembered here and never
 * notified again until it recovers (a fresh successful run), after
 * which a later crossing notifies once more. This is the anti-spam
 * rule: one notification per source per stale episode, however long
 * the episode lasts.
 *
 * Only source names are stored — no personal data of any kind.
 */
object StaleSourceStore {
    private const val PREFS = "breach_watch_stale_sources"
    private const val KEY_ENABLED = "stale_source_notifications_enabled"
    private const val KEY_NOTIFIED = "stale_notified_sources"

    const val STALE_AFTER_MS = 48L * 60 * 60 * 1000

    fun enabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_ENABLED, true)

    fun setEnabled(context: Context, value: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ENABLED, value).apply()
        BackupManager.scheduleAutoBackup(context)
    }

    /** Same stale rule as the Source Health warning in FeedFilters.kt. */
    fun isStale(h: SourceHealth, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (h.status == "skipped" || h.status == "offline") return false
        if (h.lastSuccessAt.isBlank()) return true
        val successMs = try {
            Instant.parse(h.lastSuccessAt).toEpochMilli()
        } catch (_: Exception) {
            // Unreadable timestamp: the UI warns amber; notify once too,
            // so a broken health record is not silently trusted.
            return true
        }
        return nowMs - successMs > STALE_AFTER_MS
    }

    /** Human age of the last success, for the notification body. */
    fun staleAgeText(h: SourceHealth, nowMs: Long = System.currentTimeMillis()): String {
        if (h.lastSuccessAt.isBlank()) return "no successful run recorded yet"
        val successMs = try {
            Instant.parse(h.lastSuccessAt).toEpochMilli()
        } catch (_: Exception) {
            return "last success time unreadable"
        }
        val ageHours = (nowMs - successMs) / (60 * 60 * 1000)
        return if (ageHours >= 48) {
            "last success ${ageHours / 24}d ${ageHours % 24}h ago"
        } else {
            "last success ${ageHours}h ago"
        }
    }

    /**
     * Returns the sources that have newly crossed into stale and marks
     * them notified. Sources that recovered since the last check are
     * forgotten, so a future crossing notifies again.
     *
     * @param canNotify false when notification permission is missing or
     * the feature toggle is off. Then newly stale sources are NOT
     * marked, so they still notify on a later run once notifications
     * are allowed, instead of being silently dropped. Recovery
     * pruning still happens either way.
     */
    fun checkAndMark(
        context: Context,
        health: List<SourceHealth>,
        canNotify: Boolean,
        nowMs: Long = System.currentTimeMillis()
    ): List<SourceHealth> {
        if (health.isEmpty()) return emptyList()
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val notified = prefs.getStringSet(KEY_NOTIFIED, emptySet())?.toMutableSet()
            ?: mutableSetOf()
        val staleNow = health.filter { isStale(it, nowMs) }
        val staleNames = staleNow.map { it.source }.toSet()

        // Recovered (or vanished) sources: forget them so the next
        // crossing is a fresh episode that notifies once more.
        val pruned = notified.retainAll(staleNames)

        val fresh = staleNow.filter { it.source !in notified }
        if (fresh.isEmpty()) {
            if (pruned) prefs.edit().putStringSet(KEY_NOTIFIED, notified).apply()
            return emptyList()
        }
        if (!canNotify) {
            if (pruned) prefs.edit().putStringSet(KEY_NOTIFIED, notified).apply()
            return emptyList()
        }
        notified.addAll(fresh.map { it.source })
        prefs.edit().putStringSet(KEY_NOTIFIED, notified).apply()
        return fresh
    }
}
