package com.breachwatch.app.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.util.UUID

/**
 * On-device report history (v1.7).
 *
 * When the user shares a report pack, a record is kept on the phone:
 * date/time, alert title and source, plus a free-text note the user can
 * add later (for example who it was sent to). Records can be deleted in
 * the Watchlist tab and are included in Backup & Restore. Only breach
 * metadata is stored — never personal data values.
 */
data class ReportHistoryEntry(
    val id: String,
    val sharedAt: String,
    val alertId: String,
    val alertTitle: String,
    val source: String,
    val kind: String = "Report pack",
    val note: String = ""
)

object ReportHistoryStore {
    private const val PREFS = "breach_watch_report_history"
    private const val KEY_ENTRIES = "entries_json"
    private const val MAX_ENTRIES = 200

    fun entries(context: Context): List<ReportHistoryEntry> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_ENTRIES, null) ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { add(entryFromJson(it)) }
                }
            }.filter { it.id.isNotBlank() }
        } catch (_: Exception) {
            emptyList()
        }
    }

    /** Records a report-pack share. Called when the share sheet is opened. */
    fun recordReportPack(context: Context, alert: BreachAlert): ReportHistoryEntry {
        val entry = ReportHistoryEntry(
            id = UUID.randomUUID().toString(),
            sharedAt = Instant.now().toString(),
            alertId = alert.id,
            alertTitle = alert.title,
            source = alert.source,
            kind = "Report pack"
        )
        save(context, (listOf(entry) + entries(context)).take(MAX_ENTRIES))
        BackupManager.scheduleAutoBackup(context)
        return entry
    }

    fun setNote(context: Context, entryId: String, note: String) {
        save(
            context,
            entries(context).map {
                if (it.id == entryId) it.copy(note = note.trim()) else it
            }
        )
        BackupManager.scheduleAutoBackup(context)
    }

    fun delete(context: Context, entryId: String) {
        save(context, entries(context).filterNot { it.id == entryId })
        BackupManager.scheduleAutoBackup(context)
    }

    fun clearAll(context: Context) {
        save(context, emptyList())
        BackupManager.scheduleAutoBackup(context)
    }

    /** Used by Backup & Restore; does not itself trigger an auto-backup. */
    fun replaceAll(context: Context, newEntries: List<ReportHistoryEntry>) {
        save(context, newEntries.take(MAX_ENTRIES))
    }

    private fun save(context: Context, list: List<ReportHistoryEntry>) {
        val arr = JSONArray()
        list.forEach { arr.put(entryToJson(it)) }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY_ENTRIES, arr.toString()).apply()
    }

    fun entryToJson(e: ReportHistoryEntry): JSONObject = JSONObject().apply {
        put("id", e.id)
        put("sharedAt", e.sharedAt)
        put("alertId", e.alertId)
        put("alertTitle", e.alertTitle)
        put("source", e.source)
        put("kind", e.kind)
        put("note", e.note)
    }

    fun entryFromJson(obj: JSONObject): ReportHistoryEntry = ReportHistoryEntry(
        id = obj.optString("id"),
        sharedAt = obj.optString("sharedAt"),
        alertId = obj.optString("alertId"),
        alertTitle = obj.optString("alertTitle"),
        source = obj.optString("source"),
        kind = obj.optString("kind", "Report pack"),
        note = obj.optString("note")
    )
}
