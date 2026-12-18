package com.breachwatch.app.data

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Handler
import android.os.Looper
import androidx.documentfile.provider.DocumentFile
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant

/**
 * Zero-Firebase Backup & Restore via Android Storage Access Framework.
 *
 * The backup file holds only the app's own state: watchlist, settings,
 * reviewed alert IDs and bookmarked alert metadata. Actual personal data
 * values are never included, and no leak-file or dark-web link is stored.
 * SAF needs no legacy storage permission, and an auto-backup folder chosen
 * by the user survives app close, updates and uninstall/reinstall.
 */
object BackupManager {
    private const val PREFS = "breach_watch_backup"
    private const val KEY_LAST_BACKUP_AT = "last_backup_at"
    private const val KEY_AUTO_FOLDER_URI = "auto_backup_folder_uri"
    private const val KEY_LAST_AUTO_AT = "last_auto_backup_at"
    private const val KEY_SAVED_ALERTS = "saved_alerts_json"
    // v2 (app v1.7) adds reportHistory. Schema v1 backups still restore:
    // they simply have no reportHistory field, so existing history is kept.
    const val SCHEMA_VERSION = 2
    const val AUTO_BACKUP_FILENAME = "breach-watch-autobackup.json"

    // ---------- Saved / bookmarked alerts ----------

    fun savedAlerts(context: Context): List<BreachAlert> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_SAVED_ALERTS, null) ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            buildList { for (i in 0 until arr.length()) add(alertFromJson(arr.getJSONObject(i))) }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun isSaved(context: Context, alertId: String): Boolean =
        savedAlerts(context).any { it.id == alertId }

    fun setSaved(context: Context, alert: BreachAlert, saved: Boolean) {
        val current = savedAlerts(context).toMutableList()
        current.removeAll { it.id == alert.id }
        if (saved) current.add(0, alert)
        saveSavedAlerts(context, current)
        scheduleAutoBackup(context)
    }

    private fun saveSavedAlerts(context: Context, alerts: List<BreachAlert>) {
        val arr = JSONArray()
        alerts.forEach { arr.put(alertToJson(it)) }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY_SAVED_ALERTS, arr.toString()).apply()
    }

    private fun alertToJson(a: BreachAlert): JSONObject = JSONObject().apply {
        put("id", a.id); put("source", a.source); put("severity", a.severity)
        put("title", a.title); put("summary", a.summary)
        // Only a verified public reporting link is ever backed up.
        put("url", BreachMetadata.safeSourceUrl(a) ?: "")
        put("published_at", a.publishedAt)
        put("country", a.countryCode)
        put("data_types", JSONArray(a.dataTypes))
        put("affected_count", a.affectedCount)
        put("us_state", a.usState)
        put("source_type", a.sourceType)
        put("verification_tier", a.verificationTier)
        put("exact_source_link", BreachMetadata.isExactSourceLink(a))
        a.ransomwareKnown?.let { put("ransomware_known", it) }
        a.hibpVerified?.let { put("hibp_verified", it) }
        a.hibpKind?.let { put("hibp_kind", it) }
    }

    private fun alertFromJson(obj: JSONObject): BreachAlert = BreachAlert(
        id = obj.optString("id"),
        source = obj.optString("source"),
        severity = obj.optString("severity", "INFO"),
        title = obj.optString("title"),
        summary = obj.optString("summary"),
        url = obj.optString("url"),
        publishedAt = obj.optString("published_at"),
        countryCode = obj.optString("country"),
        dataTypes = obj.optJSONArray("data_types")?.let { arr ->
            buildList { for (j in 0 until arr.length()) add(arr.optString(j)) }
        } ?: emptyList(),
        affectedCount = obj.optLong("affected_count", 0),
        usState = obj.optString("us_state"),
        sourceType = obj.optString("source_type"),
        verificationTier = obj.optString("verification_tier"),
        exactSourceLink = obj.optBoolean("exact_source_link", false),
        ransomwareKnown = if (
            obj.has("ransomware_known") && !obj.isNull("ransomware_known")
        ) obj.optBoolean("ransomware_known") else null,
        hibpVerified = if (
            obj.has("hibp_verified") && !obj.isNull("hibp_verified")
        ) obj.optBoolean("hibp_verified") else null,
        hibpKind = obj.optString("hibp_kind").takeIf { it.isNotBlank() }
    )

    // ---------- Backup schema ----------

    fun buildBackupJson(context: Context, appVersion: String): String {
        val root = JSONObject().apply {
            put("schemaVersion", SCHEMA_VERSION)
            put("exportedAt", Instant.now().toString())
            put("appVersion", appVersion)
            put("watchlist", JSONArray(WatchlistStore.keywords(context)))
            put("priorityCountry", WatchlistStore.priorityCountry(context))
            put("notificationPreferences", JSONObject().apply {
                put("criticalAlerts", CriticalNotificationStore.enabled(context))
                put("notifyOnlyMatches", WatchlistStore.notifyOnlyMatches(context))
                put("quietHours", WatchlistStore.quietHoursEnabled(context))
                put("staleSourceAlerts", StaleSourceStore.enabled(context))
                put("quietHoursWindow", "23:00-07:00")
                put("usaOnly", WatchlistStore.usaOnly(context))
            })
            put("reviewedAlertIds", JSONArray(ReviewedStore.reviewedIds(context).toList()))
            val saved = JSONArray()
            savedAlerts(context).forEach { saved.put(alertToJson(it)) }
            put("savedAlerts", saved)
            val history = JSONArray()
            ReportHistoryStore.entries(context).forEach {
                history.put(ReportHistoryStore.entryToJson(it))
            }
            put("reportHistory", history)
        }
        return root.toString(2)
    }

    data class RestoreSummary(
        val watchlistCount: Int,
        val reviewedCount: Int,
        val savedCount: Int,
        val historyCount: Int = 0
    )

    /**
     * Validates and applies a backup. Throws IllegalArgumentException with
     * a clean message on a bad file; the app state is left untouched then.
     * Merge keeps current data and adds the backup; Replace overwrites.
     */
    fun restoreFromJson(context: Context, raw: String, merge: Boolean): RestoreSummary {
        val root = try {
            JSONObject(raw)
        } catch (_: Exception) {
            throw IllegalArgumentException("That file is not a valid Breach Watch backup.")
        }
        val schema = root.optInt("schemaVersion", -1)
        if (schema < 1 || schema > SCHEMA_VERSION) {
            throw IllegalArgumentException(
                "Unsupported backup version. Please export a fresh backup from the app."
            )
        }
        val backupKeywords = root.optJSONArray("watchlist")?.let { arr ->
            buildList { for (i in 0 until arr.length()) add(arr.optString(i)) }
                .filter { it.isNotBlank() }
        } ?: emptyList()
        val backupReviewed = root.optJSONArray("reviewedAlertIds")?.let { arr ->
            buildList { for (i in 0 until arr.length()) add(arr.optString(i)) }
                .filter { it.isNotBlank() }.toSet()
        } ?: emptySet()
        val backupSaved = root.optJSONArray("savedAlerts")?.let { arr ->
            buildList {
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { add(alertFromJson(it)) }
                }
            }.filter { it.id.isNotBlank() }
        } ?: emptyList()

        // Report history: absent in schema v1 backups. Null means the
        // backup predates the feature, so current history is kept as-is
        // in both Merge and Replace instead of being wiped.
        val backupHistory: List<ReportHistoryEntry>? =
            root.optJSONArray("reportHistory")?.let { arr ->
                buildList {
                    for (i in 0 until arr.length()) {
                        arr.optJSONObject(i)?.let {
                            add(ReportHistoryStore.entryFromJson(it))
                        }
                    }
                }.filter { it.id.isNotBlank() }
            }

        // Watchlist
        val currentKeywords = WatchlistStore.keywords(context)
        val finalKeywords = if (merge) {
            (currentKeywords + backupKeywords).distinctBy { it.lowercase() }
        } else backupKeywords
        finalKeywords.forEach { WatchlistStore.addKeyword(context, it) }
        if (!merge) {
            currentKeywords.filterNot { k ->
                finalKeywords.any { it.equals(k, ignoreCase = true) }
            }.forEach { WatchlistStore.removeKeyword(context, it) }
        }

        // Reviewed
        val finalReviewed = if (merge) {
            ReviewedStore.reviewedIds(context) + backupReviewed
        } else backupReviewed
        ReviewedStore.replaceAll(context, finalReviewed)

        // Saved alerts
        val finalSaved = if (merge) {
            val byId = savedAlerts(context).associateBy { it.id }.toMutableMap()
            backupSaved.forEach { byId[it.id] = it }
            byId.values.toList()
        } else backupSaved
        saveSavedAlerts(context, finalSaved)

        // Settings (backup wins for preferences in both modes)
        root.optString("priorityCountry").takeIf { it.isNotBlank() }?.let {
            WatchlistStore.setPriorityCountry(context, it)
        }
        root.optJSONObject("notificationPreferences")?.let { prefs ->
            if (prefs.has("criticalAlerts")) {
                CriticalNotificationStore.setEnabled(context, prefs.optBoolean("criticalAlerts", true))
            }
            if (prefs.has("notifyOnlyMatches")) {
                WatchlistStore.setNotifyOnlyMatches(context, prefs.optBoolean("notifyOnlyMatches", false))
            }
            if (prefs.has("quietHours")) {
                WatchlistStore.setQuietHoursEnabled(context, prefs.optBoolean("quietHours", false))
            }
            if (prefs.has("staleSourceAlerts")) {
                StaleSourceStore.setEnabled(context, prefs.optBoolean("staleSourceAlerts", true))
            }
            if (prefs.has("usaOnly")) {
                WatchlistStore.setUsaOnly(context, prefs.optBoolean("usaOnly", true))
            }
        }
        // Report history
        val finalHistory = when {
            backupHistory == null -> ReportHistoryStore.entries(context)
            merge -> {
                val byId = ReportHistoryStore.entries(context)
                    .associateBy { it.id }.toMutableMap()
                backupHistory.forEach { byId[it.id] = it }
                byId.values.sortedByDescending { it.sharedAt }
            }
            else -> backupHistory
        }
        ReportHistoryStore.replaceAll(context, finalHistory)

        scheduleAutoBackup(context)
        return RestoreSummary(
            finalKeywords.size, finalReviewed.size, finalSaved.size,
            finalHistory.size
        )
    }

    // ---------- Export / restore bookkeeping ----------

    fun markBackupExported(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY_LAST_BACKUP_AT, Instant.now().toString()).apply()
    }

    fun lastBackupAt(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_LAST_BACKUP_AT, null)

    fun lastAutoBackupAt(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_LAST_AUTO_AT, null)

    // ---------- Auto-backup folder (uninstall-proof) ----------

    fun autoBackupFolderUri(context: Context): Uri? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_AUTO_FOLDER_URI, null)?.let { Uri.parse(it) }

    fun autoBackupFolderName(context: Context): String? {
        val uri = autoBackupFolderUri(context) ?: return null
        return try {
            DocumentFile.fromTreeUri(context, uri)?.name ?: uri.lastPathSegment
        } catch (_: Exception) {
            uri.lastPathSegment
        }
    }

    fun setAutoBackupFolder(context: Context, uri: Uri) {
        try {
            context.contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION or
                    Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            )
        } catch (_: Exception) {
            // Permission may already be held; writing will surface any error.
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY_AUTO_FOLDER_URI, uri.toString()).apply()
        scheduleAutoBackup(context)
    }

    fun disableAutoBackup(context: Context) {
        val uri = autoBackupFolderUri(context)
        if (uri != null) {
            try {
                context.contentResolver.releasePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or
                        Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                )
            } catch (_: Exception) {
            }
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().remove(KEY_AUTO_FOLDER_URI).apply()
    }

    private val handler = Handler(Looper.getMainLooper())
    private var pending: Runnable? = null

    /**
     * Debounced auto-backup: rapid changes (watchlist, settings, reviewed,
     * saved alerts) collapse into one write a few seconds later.
     */
    fun scheduleAutoBackup(context: Context) {
        val appContext = context.applicationContext
        if (autoBackupFolderUri(appContext) == null) return
        pending?.let { handler.removeCallbacks(it) }
        val runnable = Runnable {
            Thread { writeAutoBackup(appContext) }.start()
        }
        pending = runnable
        handler.postDelayed(runnable, 3000)
    }

    private fun writeAutoBackup(context: Context) {
        val treeUri = autoBackupFolderUri(context) ?: return
        try {
            val folder = DocumentFile.fromTreeUri(context, treeUri) ?: return
            val existing = folder.findFile(AUTO_BACKUP_FILENAME)
            val file = existing ?: folder.createFile("application/json", AUTO_BACKUP_FILENAME)
                ?: return
            val version = try {
                context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: ""
            } catch (_: Exception) {
                ""
            }
            context.contentResolver.openOutputStream(file.uri, "wt")?.use { out ->
                out.write(buildBackupJson(context, version).toByteArray(Charsets.UTF_8))
            }
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString(KEY_LAST_AUTO_AT, Instant.now().toString()).apply()
        } catch (_: Exception) {
            // Folder may have been moved/revoked; manual export still works.
        }
    }
}
