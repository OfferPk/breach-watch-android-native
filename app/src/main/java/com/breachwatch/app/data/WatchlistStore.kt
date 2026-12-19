package com.breachwatch.app.data

import android.content.Context

object WatchlistStore {
    private const val PREFS = "breach_watch_watchlist"
    private const val KEY_KEYWORDS = "keywords"
    private const val KEY_ONLY_MATCHES = "notify_only_matches"
    private const val KEY_PRIORITY_COUNTRY = "priority_country"
    private const val KEY_QUIET_HOURS = "quiet_hours_enabled"
    private const val KEY_USA_ONLY = "usa_only_filter"

    val STARTER_KEYWORDS = listOf("Pakistan", "Bank", "Telecom", "JazzCash", "EasyPaisa", "NADRA")

    fun keywords(context: Context): List<String> {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val saved = prefs.getStringSet(KEY_KEYWORDS, null)
        return (saved?.toList() ?: STARTER_KEYWORDS).sorted()
    }

    fun addKeyword(context: Context, keyword: String): List<String> {
        val clean = keyword.trim()
        if (clean.isEmpty()) return keywords(context)
        val updated = (keywords(context) + clean).distinctBy { it.lowercase() }
        save(context, updated)
        return updated.sorted()
    }

    fun removeKeyword(context: Context, keyword: String): List<String> {
        val updated = keywords(context).filterNot { it.equals(keyword, ignoreCase = true) }
        save(context, updated)
        return updated.sorted()
    }

    private fun save(context: Context, keywords: List<String>) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putStringSet(KEY_KEYWORDS, keywords.toSet()).apply()
        BackupManager.scheduleAutoBackup(context)
    }

    fun notifyOnlyMatches(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_ONLY_MATCHES, false)

    fun setNotifyOnlyMatches(context: Context, value: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ONLY_MATCHES, value).apply()
        BackupManager.scheduleAutoBackup(context)
    }

    /**
     * Priority Country: the default filter country. Default United
     * States (US) since v1.6 USA-first mode. A country the user
     * already saved is kept as their override; only users who never
     * chose get the new default. Since v2.9 it no longer makes an
     * alert VIP on its own (see isVipMatch).
     */
    fun priorityCountry(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_PRIORITY_COUNTRY, "US") ?: "US"

    /** USA + country-not-stated scope on Card Breach (v3.1).
     * Default ON. Key/name unchanged so old prefs and backups keep
     * working; true now also shows records whose country the
     * source never stated, known non-US stays hidden. */
    fun usaOnly(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_USA_ONLY, true)

    fun setUsaOnly(context: Context, value: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_USA_ONLY, value).apply()
        BackupManager.scheduleAutoBackup(context)
    }

    fun setPriorityCountry(context: Context, code: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY_PRIORITY_COUNTRY, code.trim().uppercase()).apply()
        BackupManager.scheduleAutoBackup(context)
    }

    fun quietHoursEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_QUIET_HOURS, false)

    fun setQuietHoursEnabled(context: Context, value: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_QUIET_HOURS, value).apply()
        BackupManager.scheduleAutoBackup(context)
    }

    /** Quiet hours are 23:00-07:00 local time. */
    fun inQuietHours(context: Context): Boolean {
        if (!quietHoursEnabled(context)) return false
        val hour = java.time.LocalTime.now().hour
        return hour >= 23 || hour < 7
    }

    /**
     * VIP match (v2.9): a High or Critical alert (the one display
     * severity) matching a watchlist keyword in the entity/title or
     * the title/summary/source. Until v2.8 the selected Priority
     * Country alone also made an alert VIP, so every US HIGH
     * ransomware claim — 147 of 250 live feed alerts — was eligible
     * for a high-priority [WATCHLIST] notification that bypasses
     * quiet hours. That is a flood, not a watchlist. Priority
     * Country now only sets the default filter.
     */
    fun isVipMatch(context: Context, alert: BreachAlert): Boolean {
        val display = BreachMetadata.displaySeverity(alert)
        if (display != "HIGH" && display != "CRITICAL") return false
        return matches(context, alert)
    }

    fun matches(context: Context, alert: BreachAlert): Boolean =
        matchesKeywords(keywords(context), alert)

    /**
     * M18 decision (v3.2.3, Batch B): the sector field IS part of
     * watchlist matching, through this one shared text for every
     * call site (notification/VIP, KPI, feed filter, card badge).
     * Behaviour today is unchanged — the summary already carries
     * "Sector: Healthcare", so a Healthcare keyword already
     * matches; the field pins that match so a future summary
     * wording change cannot silently end it. Whole-word rule
     * stays: "Financial" matches "Financial Services", "Bank"
     * never matches "bankruptcy".
     */
    fun matchText(alert: BreachAlert): String =
        "${alert.title} ${alert.summary} ${alert.source} " +
            BreachMetadata.sectorValue(alert)

    fun matchesKeywords(
        keywords: List<String>, alert: BreachAlert
    ): Boolean = matchesText(keywords, matchText(alert))

    /**
     * Keyword match on word boundaries (v2.8): plain substring
     * matching made the starter keyword "Bank" match "bankruptcy",
     * so a breach at a company in bankruptcy raised a [WATCHLIST]
     * bank alert and a high-priority notification. A keyword now
     * matches as a whole word, allowing a plural s/es ("banks",
     * "telecoms") but never inside a longer word.
     */
    fun matchesText(keywords: List<String>, text: String): Boolean =
        keywords.any { keyword ->
            val clean = keyword.trim()
            clean.isNotEmpty() && Regex(
                "(?<![A-Za-z0-9])" + Regex.escape(clean) +
                    "(?:s|es)?(?![A-Za-z0-9])",
                RegexOption.IGNORE_CASE
            ).containsMatchIn(text)
        }
}
