package com.breachwatch.app.data

import android.content.Context

/**
 * Local alert triage: which breach cards the user has marked Reviewed.
 * Only alert IDs are stored on-device.
 */
object ReviewedStore {
    private const val PREFS = "breach_watch_reviewed"
    private const val KEY_REVIEWED_IDS = "reviewed_alert_ids"

    fun reviewedIds(context: Context): Set<String> =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getStringSet(KEY_REVIEWED_IDS, emptySet())?.toSet() ?: emptySet()

    fun isReviewed(context: Context, alertId: String): Boolean =
        alertId in reviewedIds(context)

    fun replaceAll(context: Context, ids: Set<String>) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putStringSet(KEY_REVIEWED_IDS, ids).apply()
    }

    fun setReviewed(context: Context, alertId: String, reviewed: Boolean) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val ids = reviewedIds(context).toMutableSet()
        if (reviewed) ids.add(alertId) else ids.remove(alertId)
        prefs.edit().putStringSet(KEY_REVIEWED_IDS, ids).apply()
        BackupManager.scheduleAutoBackup(context)
    }
}
