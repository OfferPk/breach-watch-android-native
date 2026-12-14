package com.breachwatch.app.data

import android.content.Context
import com.breachwatch.app.Config
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

data class BreachAlert(
    val id: String,
    val source: String,
    val severity: String,
    val title: String,
    val summary: String,
    val url: String,
    val publishedAt: String,
    // Metadata only: country code, exposed data-type labels, affected count.
    // Actual leaked values are never fetched, stored or shown.
    val countryCode: String = "",
    val dataTypes: List<String> = emptyList(),
    val affectedCount: Long = 0
)

data class AlertsFeed(
    val updatedAt: String,
    val alerts: List<BreachAlert>
)

object AlertRepository {
    private const val PREFS = "breach_watch_prefs"
    private const val KEY_CACHE = "cached_alerts_json"
    private const val KEY_SEEN_IDS = "seen_alert_ids"

    fun fetchRemoteFeed(context: Context): AlertsFeed? {
        return try {
            val conn = (URL("${Config.ALERTS_JSON_URL}?t=${System.currentTimeMillis()}").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 15000
                readTimeout = 15000
                setRequestProperty("User-Agent", "BreachWatchAndroid/1.2")
            }
            if (conn.responseCode != 200) return null
            val raw = conn.inputStream.bufferedReader().use { it.readText() }
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString(KEY_CACHE, raw).apply()
            parseFeed(raw)
        } catch (_: Exception) {
            null
        }
    }

    fun loadCachedFeed(context: Context): AlertsFeed {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_CACHE, null) ?: return AlertsFeed("Not synced yet", emptyList())
        return parseFeed(raw)
    }

    fun findNewAlertsAndMarkSeen(context: Context, alerts: List<BreachAlert>): List<BreachAlert> {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val seen = prefs.getStringSet(KEY_SEEN_IDS, emptySet())?.toMutableSet() ?: mutableSetOf()
        val isFirstRun = seen.isEmpty()
        val fresh = alerts.filter { it.id !in seen }
        seen.addAll(alerts.map { it.id })
        prefs.edit().putStringSet(KEY_SEEN_IDS, seen).apply()
        return if (isFirstRun) emptyList() else fresh
    }

    private fun parseFeed(raw: String): AlertsFeed {
        val root = JSONObject(raw)
        val updatedAt = root.optString("updated_at", "Unknown")
        val arr = root.optJSONArray("alerts") ?: JSONArray()
        val list = buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                add(
                    BreachAlert(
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
                        affectedCount = obj.optLong("affected_count", 0)
                    )
                )
            }
        }
        return AlertsFeed(updatedAt, list)
    }
}
