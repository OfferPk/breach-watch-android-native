package com.breachwatch.app.data

import android.content.Context

/**
 * State for immediate critical-breach notifications.
 *
 * Only alert IDs are stored. No personal data values are ever fetched,
 * stored or notified; notifications carry breach metadata labels only.
 */
object CriticalNotificationStore {
    private const val PREFS = "breach_watch_critical"
    private const val KEY_ENABLED = "critical_notifications_enabled"
    private const val KEY_NOTIFIED_IDS = "notified_critical_ids"
    private const val KEY_BASELINE_DONE = "critical_baseline_done"
    // v2.9: the critical definition changed to the one display
    // severity (unconfirmed claims capped below CRITICAL, confirmed
    // feed-CRITICAL included). The first sync after the change
    // re-baselines with at most one summary instead of flooding
    // individual notifications for alerts that only became
    // "critical" because the definition moved.
    private const val KEY_DEFINITION_VERSION = "critical_definition_version"
    private const val DEFINITION_VERSION = 2

    fun enabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_ENABLED, true)

    fun setEnabled(context: Context, value: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ENABLED, value).apply()
    }

    data class CriticalCheck(
        /** Critical alerts that have never been notified before. */
        val newCritical: List<BreachAlert>,
        /**
         * On the first run after this feature arrives, alerts already in
         * the feed are marked as notified without a flood of notifications.
         * This count lets the worker send at most one summary notification.
         */
        val baselineCriticalCount: Int
    )

    /**
     * Works out which critical alerts still need a notification and marks
     * them as notified.
     *
     * @param canNotify false when notification permission is missing. Then
     * nothing is marked, so the alert is still notified on a later run
     * once permission is granted, instead of being silently dropped.
     */
    /**
     * Retention guard (v3.2): mark quiet-baselined critical ids
     * as notified so the guard summary is the only notification
     * they ever produce. Non-critical ids are not stored here.
     */
    fun markQuiet(context: Context, alerts: List<BreachAlert>) {
        val criticalIds = alerts.filter {
            BreachMetadata.displaySeverity(it) == "CRITICAL"
        }.map { it.id }
        if (criticalIds.isEmpty()) return
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val notified = prefs.getStringSet(KEY_NOTIFIED_IDS, emptySet())
            ?.toMutableSet() ?: mutableSetOf()
        notified.addAll(criticalIds)
        prefs.edit().putStringSet(KEY_NOTIFIED_IDS, notified).apply()
    }

    fun checkAndMark(context: Context, alerts: List<BreachAlert>, canNotify: Boolean): CriticalCheck {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val critical = alerts.filter {
            BreachMetadata.displaySeverity(it) == "CRITICAL"
        }
        val notified = prefs.getStringSet(KEY_NOTIFIED_IDS, emptySet())?.toMutableSet()
            ?: mutableSetOf()
        val baselineDone = prefs.getBoolean(KEY_BASELINE_DONE, false)

        if (!enabled(context)) {
            // Feature off: quietly mark everything current as handled so
            // turning it on later does not unleash a flood of old alerts.
            notified.addAll(critical.map { it.id })
            prefs.edit()
                .putStringSet(KEY_NOTIFIED_IDS, notified)
                .putBoolean(KEY_BASELINE_DONE, true)
                .putInt(KEY_DEFINITION_VERSION, DEFINITION_VERSION)
                .apply()
            return CriticalCheck(emptyList(), 0)
        }

        val definitionCurrent =
            prefs.getInt(KEY_DEFINITION_VERSION, 0) >= DEFINITION_VERSION
        if (!baselineDone || !definitionCurrent) {
            if (!canNotify) return CriticalCheck(emptyList(), 0)
            val freshCount = critical.count { it.id !in notified }
            notified.addAll(critical.map { it.id })
            prefs.edit()
                .putStringSet(KEY_NOTIFIED_IDS, notified)
                .putBoolean(KEY_BASELINE_DONE, true)
                .putInt(KEY_DEFINITION_VERSION, DEFINITION_VERSION)
                .apply()
            // First run: summary of everything already critical.
            // Definition change: summary only for the newly-critical
            // ones the old definition had not notified.
            return CriticalCheck(
                emptyList(), if (baselineDone) freshCount else critical.size
            )
        }

        val fresh = critical.filter { it.id !in notified }
        if (fresh.isEmpty()) return CriticalCheck(emptyList(), 0)
        if (!canNotify) return CriticalCheck(emptyList(), 0)
        notified.addAll(fresh.map { it.id })
        prefs.edit().putStringSet(KEY_NOTIFIED_IDS, notified).apply()
        return CriticalCheck(fresh, 0)
    }
}
