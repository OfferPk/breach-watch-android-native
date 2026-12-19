package com.breachwatch.app.data

import android.content.Context

/**
 * ARTEX Urdu research-paper article (v3.2.2, design audit
 * 2026-12-19). The paper is an offline APK asset, never a feed
 * record: it is not an alert, carries no severity / affected
 * count / breach date, and never notifies. Pure parser + pure
 * visibility/backup decisions so JVM tests can pin them.
 */
object ArtexArticle {
    const val ASSET_PATH = "articles/artex_urdu_v1.md"
    const val TITLE =
        "آرٹیکس (ARTEX) کیا ہے؟ مصنوعی ذہانت سے تیز ہوتے سائبر حملے"
    const val LABEL = "آگاہی مضمون · Article"
    const val SUMMARY =
        "آرٹیکس کوئی عام وائرس نہیں — یہ سیکیورٹی ٹیسٹنگ کا " +
            "نظام ہے جسے حملہ آور استعمال کر رہے ہیں۔ اصل خطرہ " +
            "رفتار اور پیمانہ ہے۔ بچاؤ کا راستہ اس مضمون میں ہے۔"
    const val META_LINE = "آف لائن دستیاب · 9 حصے · 10 ذرائع"
    const val PAPER_SHA256 =
        "231b04d2db098f28a8641268425643e6302eddb56147ed96b19920e55fe8292f"

    /** Exact public source URLs, hu-ba-hu from the paper. */
    val SOURCE_URLS: List<String> = listOf(
        "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/",
        "https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks",
        "https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/",
        "https://censys.com/blog/artex-agentic-asbestos",
        "https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/",
        "https://www.intsignal.com/signal/fbi-flash-artex-ai-attack-framework",
        "https://incidentdatabase.ai/reports/8660/",
        "https://threatbook.io/blog/artex-attacks-south-korean-financial-institutions",
        "https://www.databreachtoday.in/korean-police-say-ai-helped-hacker-breach-60-firms-a-33204",
        "https://www.cyderes.com/howler-cell/artex"
    )

    private val SEARCH_WORDS = listOf(
        "artex", "آرٹیکس", "مضمون", "article", "research", "تحقیق"
    )

    fun searchMatches(query: String): Boolean {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return false
        return SEARCH_WORDS.any { q.contains(it) }
    }

    /**
     * Feed-card visibility (audit §3.1): default view and
     * article search show it; any triage filter (severity /
     * state chip, non-matching search) hides it; dismiss
     * always wins. It is never part of alert counts.
     */
    fun cardVisible(
        query: String,
        severityFilter: String,
        stateFilter: String,
        dismissed: Boolean
    ): Boolean {
        if (dismissed) return false
        if (severityFilter != "ALL") return false
        if (stateFilter != "ALL") return false
        if (query.isBlank()) return true
        return searchMatches(query)
    }

    /** Share/copy text: title + summary + not-an-alert line +
     * the 10 exact source links. Never the whole paper, never
     * a severity word, never an invented download link. */
    fun shareText(): String = buildString {
        append(TITLE).append("\n\n")
        append(SUMMARY).append("\n\n")
        append("یہ آگاہی/بچاؤ کا مضمون ہے، کوئی الرٹ نہیں۔")
        append("\n\nذرائع:\n")
        SOURCE_URLS.forEachIndexed { i, url ->
            append(i + 1).append(". ").append(url).append("\n")
        }
    }.trimEnd()

    /**
     * Backup decision, themeMode rule (audit §8): a stated
     * valid value wins in Merge and Replace; absent field
     * (older backup) or damaged value keeps current state and
     * never fails the restore. Paper text and scroll position
     * are never in the backup.
     */
    fun stateAfterRestore(
        backupRead: Boolean?,
        backupDismissed: Boolean?,
        currentRead: Boolean,
        currentDismissed: Boolean
    ): Pair<Boolean, Boolean> =
        (backupRead ?: currentRead) to (backupDismissed ?: currentDismissed)
}

sealed class ArticleBlock {
    data class Heading(val level: Int, val text: String) : ArticleBlock()
    data class Paragraph(val text: String) : ArticleBlock()
    data class Source(
        val number: Int,
        val description: String,
        val url: String
    ) : ArticleBlock()
}

object ArticleParser {
    private val sourceLine =
        Regex("""^(\d+)\.\s+(.*?):\s+(https://\S+)\s*$""")
    private val citation = Regex("""\[(\d+)]""")

    /**
     * Markdown subset: # / ## / ### headings, blank-line
     * paragraphs (single newlines join with a space, the paper
     * puts one sentence per line), and the numbered source
     * lines under ذرائع become Source blocks. Text itself is
     * never altered beyond that joining.
     */
    fun parse(markdown: String): List<ArticleBlock> {
        val blocks = mutableListOf<ArticleBlock>()
        val paragraph = StringBuilder()
        fun flush() {
            val text = paragraph.toString().trim()
            if (text.isNotEmpty()) blocks.add(ArticleBlock.Paragraph(text))
            paragraph.clear()
        }
        for (rawLine in markdown.replace("\r\n", "\n").split("\n")) {
            val line = rawLine.trim()
            when {
                line.isEmpty() -> flush()
                line.startsWith("### ") -> {
                    flush()
                    blocks.add(ArticleBlock.Heading(3, line.removePrefix("### ").trim()))
                }
                line.startsWith("## ") -> {
                    flush()
                    blocks.add(ArticleBlock.Heading(2, line.removePrefix("## ").trim()))
                }
                line.startsWith("# ") -> {
                    flush()
                    blocks.add(ArticleBlock.Heading(1, line.removePrefix("# ").trim()))
                }
                else -> {
                    val m = sourceLine.matchEntire(line)
                    if (m != null) {
                        flush()
                        blocks.add(
                            ArticleBlock.Source(
                                number = m.groupValues[1].toInt(),
                                description = m.groupValues[2].trim(),
                                url = m.groupValues[3].trim()
                            )
                        )
                    } else {
                        if (paragraph.isNotEmpty()) paragraph.append(' ')
                        paragraph.append(line)
                    }
                }
            }
        }
        flush()
        return blocks
    }

    /** Citation numbers [n] in a paragraph, in order, unique. */
    fun citationsIn(text: String): List<Int> =
        citation.findAll(text).map { it.groupValues[1].toInt() }
            .distinct().toList()

    /** Index of the Source block for citation [n], or -1. */
    fun sourceBlockIndex(blocks: List<ArticleBlock>, number: Int): Int =
        blocks.indexOfFirst {
            it is ArticleBlock.Source && it.number == number
        }
}

/**
 * Local article state: read / dismissed / resume scroll index.
 * Resume is device state only and never goes into the backup.
 */
object ArticleStore {
    private const val PREFS = "breach_watch_articles"
    private const val KEY_READ = "articleArtexUrduV1Read"
    private const val KEY_DISMISSED = "articleArtexUrduV1Dismissed"
    private const val KEY_SCROLL = "articleArtexUrduV1ScrollIndex"

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun isRead(context: Context): Boolean =
        prefs(context).getBoolean(KEY_READ, false)

    fun setRead(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_READ, value).apply()
        BackupManager.scheduleAutoBackup(context)
    }

    fun isDismissed(context: Context): Boolean =
        prefs(context).getBoolean(KEY_DISMISSED, false)

    fun setDismissed(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_DISMISSED, value).apply()
        BackupManager.scheduleAutoBackup(context)
    }

    fun scrollIndex(context: Context): Int =
        prefs(context).getInt(KEY_SCROLL, 0).coerceAtLeast(0)

    fun setScrollIndex(context: Context, index: Int) {
        prefs(context).edit()
            .putInt(KEY_SCROLL, index.coerceAtLeast(0)).apply()
    }

    /** Restore both flags at once (backup path). */
    fun setState(context: Context, read: Boolean, dismissed: Boolean) {
        prefs(context).edit()
            .putBoolean(KEY_READ, read)
            .putBoolean(KEY_DISMISSED, dismissed)
            .apply()
    }
}
