package com.breachwatch.app.data

import android.content.Context

object WatchlistStore {
    private const val PREFS = "breach_watch_watchlist"
    private const val KEY_KEYWORDS = "keywords"
    private const val KEY_ONLY_MATCHES = "notify_only_matches"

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
    }

    fun notifyOnlyMatches(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_ONLY_MATCHES, false)

    fun setNotifyOnlyMatches(context: Context, value: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ONLY_MATCHES, value).apply()
    }

    fun matches(context: Context, alert: BreachAlert): Boolean =
        matchesText(keywords(context), "${alert.title} ${alert.summary} ${alert.source}")

    fun matchesText(keywords: List<String>, text: String): Boolean =
        keywords.any { it.isNotBlank() && text.contains(it, ignoreCase = true) }
}
