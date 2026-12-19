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
    val affectedCount: Long = 0,
    // USA Breach Intelligence metadata (v1.6): state, source kind, tier.
    val usState: String = "",
    val sourceType: String = "",
    val verificationTier: String = "",
    // True when url points at the exact public report for this alert,
    // false when it is only the source homepage / listing page (v1.7).
    val exactSourceLink: Boolean = false,
    // CISA KEV only (v2.5): true when CISA itself states known
    // ransomware campaign use, false when it does not state that,
    // null for every other source / older feeds without the field.
    val ransomwareKnown: Boolean? = null,
    // Have I Been Pwned only (v2.7): true when HIBP itself verified
    // the breach, false when HIBP lists it without verification,
    // null for every other source / older feeds without the field.
    // Until v2.6 the app labelled every HIBP alert "Verified" whether
    // HIBP had verified it or not.
    val hibpVerified: Boolean? = null,
    // Have I Been Pwned only (v2.9): "breach", "malware" or
    // "stealer-log" — HIBP's IsMalware / IsStealerLog flags, unread
    // until v2.8, so malware-collected data and stealer-log
    // collections read as a breach of the named company. Null for
    // every other source / older feeds without the field.
    val hibpKind: String? = null,
    // v3.1 additive fields; empty/null on older feeds and saved
    // records, which keep working exactly as before.
    val incidentKey: String = "",
    val cisaDueDate: String = "",
    val cisaRequiredAction: String = "",
    val cisaVendor: String = "",
    val cisaProduct: String = "",
    val caBreachDates: List<String> = emptyList(),
    val caDetailStatus: String = "",
    val caNoticeCount: Long? = null,
    // v3.2 additive RSS headline count (backend parse lands in
    // the retention-backend batch; until then these parse to
    // 0/empty/false on the current feed and nothing is shown).
    // Never merged into affectedCount: a headline number is
    // unverified and carries its own scope noun.
    val headlineCount: Long = 0,
    val headlineCountScope: String = "",
    val headlineCountApprox: Boolean = false,
    // v3.2.3 sector (Batch B): Ransomware.live only, the source's
    // own activity wording; "" = not stated (label "Sector not
    // stated"). Additive: older feeds/saved records parse to "".
    // Never guessed, never a link.
    val sector: String = ""
)

/**
 * Per-source feed health (v2.0): how each backend source's last run
 * went. Additive in alerts.json — older feeds without source_health
 * parse to an empty list and everything else works as before.
 */
data class SourceHealth(
    val source: String,
    val status: String, // ok | error | offline | skipped | unknown
    val lastAttemptAt: String = "",
    val lastSuccessAt: String = "",
    val fetchedThisRun: Int = 0,
    val storedCount: Int = 0,
    val error: String = "",
    // v2.9: records parsed from the source before filters (the
    // zero-yield guard's count) and the newest record date the
    // source itself offered, so a green-but-stale source (HHS
    // newest filing 30 days old) is visible. Empty/0 on older feeds.
    val parsedThisRun: Int = 0,
    val newestRecordAt: String = ""
)

/**
 * Backend feed-quality counts (v3.1): exact counts over the final
 * feed, computed by the hourly backend. Null on older feeds — the
 * app then says the counts are not in this feed copy instead of
 * claiming a backend check it cannot run.
 */
data class FeedQuality(
    val countedAt: String = "",
    val total: Int = 0,
    val us: Int = 0,
    val countryNotStated: Int = 0,
    val knownNonUs: Int = 0,
    val critical: Int = 0,
    val high: Int = 0,
    val medium: Int = 0,
    val exactLinks: Int = 0,
    val listingLinks: Int = 0,
    val duplicateExtra: Int = 0,
    val inventedLabelRecords: Int = 0,
    val incidentGroups: Int = 0,
    val countNotStatedOfficial: Map<String, Int> = emptyMap(),
    val warnings: List<String> = emptyList()
)

data class AlertsFeed(
    val updatedAt: String,
    val alerts: List<BreachAlert>,
    val sourceHealth: List<SourceHealth> = emptyList(),
    val feedQuality: FeedQuality? = null
)

/** Result of a conditional feed fetch. [notModified] is true on HTTP 304. */
data class FeedFetchResult(
    val feed: AlertsFeed?,
    val notModified: Boolean
)

object AlertRepository {
    private const val PREFS = "breach_watch_prefs"
    private const val KEY_CACHE = "cached_alerts_json"
    private const val KEY_SEEN_IDS = "seen_alert_ids"
    private const val KEY_ETAG = "alerts_etag"
    private const val KEY_LAST_MODIFIED = "alerts_last_modified"

    fun fetchRemoteFeed(context: Context): AlertsFeed? =
        fetchRemoteFeedConditional(context).feed

    /**
     * Conditional polling: sends the stored ETag / Last-Modified validators
     * for alerts.json. On HTTP 304 the cached feed is returned with
     * notModified = true so callers (the background worker) can skip
     * parsing and notification processing entirely. No cache-busting query
     * string is used, because that would defeat conditional requests.
     */
    fun fetchRemoteFeedConditional(context: Context): FeedFetchResult {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return try {
            val conn = (URL(Config.ALERTS_JSON_URL).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 15000
                readTimeout = 15000
                setRequestProperty("User-Agent", "BreachWatchAndroid/3.2")
                prefs.getString(KEY_ETAG, null)?.let { setRequestProperty("If-None-Match", it) }
                prefs.getString(KEY_LAST_MODIFIED, null)?.let {
                    setRequestProperty("If-Modified-Since", it)
                }
            }
            when (conn.responseCode) {
                HttpURLConnection.HTTP_NOT_MODIFIED ->
                    FeedFetchResult(loadCachedFeed(context), notModified = true)
                HttpURLConnection.HTTP_OK -> {
                    val raw = conn.inputStream.bufferedReader().use { it.readText() }
                    val editor = prefs.edit().putString(KEY_CACHE, raw)
                    conn.getHeaderField("ETag")?.let { editor.putString(KEY_ETAG, it) }
                    conn.getHeaderField("Last-Modified")?.let {
                        editor.putString(KEY_LAST_MODIFIED, it)
                    }
                    editor.apply()
                    FeedFetchResult(parseFeed(raw), notModified = false)
                }
                else -> FeedFetchResult(null, notModified = false)
            }
        } catch (_: Exception) {
            FeedFetchResult(null, notModified = false)
        }
    }

    fun loadCachedFeed(context: Context): AlertsFeed {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_CACHE, null) ?: return AlertsFeed("Not synced yet", emptyList())
        // v3.2 cache self-heal: a damaged cache must not crash
        // every screen/worker run forever; clear it and report
        // the honest not-synced state so the next fetch refills.
        return try {
            parseFeed(raw)
        } catch (_: Exception) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().remove(KEY_CACHE).remove(KEY_ETAG)
                .remove(KEY_LAST_MODIFIED).apply()
            AlertsFeed("Not synced yet", emptyList())
        }
    }

    /** Seen ids without marking anything (retention guard). */
    fun seenIds(context: Context): Set<String> =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getStringSet(KEY_SEEN_IDS, emptySet())?.toSet() ?: emptySet()

    /** Adds ids to the seen set (retention re-baseline guard). */
    fun markSeenIds(context: Context, ids: Set<String>) {
        if (ids.isEmpty()) return
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val seen = prefs.getStringSet(KEY_SEEN_IDS, emptySet())
            ?.toMutableSet() ?: mutableSetOf()
        seen.addAll(ids)
        prefs.edit().putStringSet(KEY_SEEN_IDS, seen).apply()
    }

    /**
     * New alerts since the last sync, marking the feed seen.
     * [deferIds] (retention guard pending notification
     * permission) are neither returned nor marked, so the guard
     * can still baseline them silently once permission arrives
     * instead of this call consuming them first.
     */
    fun findNewAlertsAndMarkSeen(
        context: Context,
        alerts: List<BreachAlert>,
        deferIds: Set<String> = emptySet()
    ): List<BreachAlert> {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val seen = prefs.getStringSet(KEY_SEEN_IDS, emptySet())?.toMutableSet() ?: mutableSetOf()
        val isFirstRun = seen.isEmpty()
        val fresh = alerts.filter { it.id !in seen && it.id !in deferIds }
        seen.addAll(alerts.map { it.id }.filter { it !in deferIds })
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
                        affectedCount = obj.optLong(
                            "affected_count", obj.optLong("affectedCount", 0)
                        ),
                        usState = obj.optString("us_state", obj.optString("usState")),
                        sourceType = obj.optString("source_type", obj.optString("sourceType")),
                        verificationTier = obj.optString(
                            "verification_tier", obj.optString("verificationTier")
                        ),
                        exactSourceLink = obj.optBoolean(
                            "exact_source_link", obj.optBoolean("exactSourceLink", false)
                        ),
                        ransomwareKnown = if (
                            obj.has("ransomware_known") && !obj.isNull("ransomware_known")
                        ) obj.optBoolean("ransomware_known") else null,
                        hibpVerified = if (
                            obj.has("hibp_verified") && !obj.isNull("hibp_verified")
                        ) obj.optBoolean("hibp_verified") else null,
                        hibpKind = obj.optString("hibp_kind")
                            .takeIf { it.isNotBlank() },
                        incidentKey = obj.optString("incident_key"),
                        cisaDueDate = obj.optString("cisa_due_date"),
                        cisaRequiredAction =
                            obj.optString("cisa_required_action"),
                        cisaVendor = obj.optString("cisa_vendor"),
                        cisaProduct = obj.optString("cisa_product"),
                        caBreachDates = obj.optJSONArray("ca_breach_dates")
                            ?.let { arr ->
                                buildList {
                                    for (j in 0 until arr.length()) {
                                        arr.optString(j)
                                            .takeIf { it.isNotBlank() }
                                            ?.let { add(it) }
                                    }
                                }
                            } ?: emptyList(),
                        caDetailStatus = obj.optString("ca_detail_status"),
                        caNoticeCount = if (
                            obj.has("ca_notice_count") &&
                            !obj.isNull("ca_notice_count")
                        ) obj.optLong("ca_notice_count") else null,
                        headlineCount = obj.optLong("headline_count", 0),
                        headlineCountScope =
                            obj.optString("headline_count_scope"),
                        headlineCountApprox =
                            obj.optBoolean("headline_count_approx", false),
                        // Clean guard (v3.2.3): a hand-edited feed
                        // cannot put a sector on a non-ransomware
                        // record or store "Not Found" as a sector.
                        sector = BreachMetadata.cleanSectorForSource(
                            obj.optString("source"),
                            obj.optString("sector")
                        )
                    )
                )
            }
        }
        val healthArr = root.optJSONArray("source_health")
        val health = if (healthArr == null) emptyList() else buildList {
            for (i in 0 until healthArr.length()) {
                val h = healthArr.optJSONObject(i) ?: continue
                add(
                    SourceHealth(
                        source = h.optString("source"),
                        status = h.optString("status", "unknown"),
                        lastAttemptAt = h.optString("last_attempt_at"),
                        lastSuccessAt = h.optString("last_success_at"),
                        fetchedThisRun = h.optInt("fetched_this_run", 0),
                        storedCount = h.optInt("stored_count", 0),
                        error = h.optString("error"),
                        parsedThisRun = h.optInt("parsed_this_run", 0),
                        newestRecordAt = h.optString("newest_record_at")
                    )
                )
            }
        }
        val qualityObj = root.optJSONObject("feed_quality")
        val quality = qualityObj?.let { q ->
            val severity = q.optJSONObject("severity")
            val notStated = q.optJSONObject("count_not_stated_official")
            FeedQuality(
                countedAt = q.optString("counted_at"),
                total = q.optInt("total", 0),
                us = q.optInt("us", 0),
                countryNotStated = q.optInt("country_not_stated", 0),
                knownNonUs = q.optInt("known_non_us", 0),
                critical = severity?.optInt("CRITICAL", 0) ?: 0,
                high = severity?.optInt("HIGH", 0) ?: 0,
                medium = severity?.optInt("MEDIUM", 0) ?: 0,
                exactLinks = q.optInt("exact_links", 0),
                listingLinks = q.optInt("listing_links", 0),
                duplicateExtra = q.optInt("duplicate_id_extra", 0) +
                    q.optInt("duplicate_notice_key_extra", 0),
                inventedLabelRecords =
                    q.optInt("invented_label_records", 0),
                incidentGroups = q.optInt("incident_groups", 0),
                countNotStatedOfficial = if (notStated == null) {
                    emptyMap()
                } else {
                    buildMap {
                        val keys = notStated.keys()
                        while (keys.hasNext()) {
                            val k = keys.next()
                            put(k, notStated.optInt(k, 0))
                        }
                    }
                },
                warnings = q.optJSONArray("warnings")?.let { arr ->
                    buildList {
                        for (j in 0 until arr.length()) {
                            arr.optString(j).takeIf { it.isNotBlank() }
                                ?.let { add(it) }
                        }
                    }
                } ?: emptyList()
            )
        }
        return AlertsFeed(updatedAt, list, health, quality)
    }
}
