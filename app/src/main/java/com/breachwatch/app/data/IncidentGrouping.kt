package com.breachwatch.app.data

import java.time.LocalDate

/**
 * Incident grouping (v3.1) on the backend incident_key (v3.0).
 *
 * The same breach filed with two official sources is two notices
 * of one incident (Texas AG 34,062 Texans + HHS 500 individuals).
 * Records are NEVER merged: each notice keeps its own record,
 * exact link, severity and count with its own scope label, and
 * counts are never added together. The group badge is the highest
 * notice severity; no notice borrows another's severity or count.
 * Possible-match is a hint only — never a merge, never a
 * notification, no effect on severity/count/filter.
 */
object IncidentGrouping {

    data class Group(
        val key: String,
        val notices: List<BreachAlert>,
        /** Notices passing the current filter (all shown anyway). */
        val matchingCount: Int = notices.size
    ) {
        val isGroup: Boolean get() = notices.size >= 2
        val displayName: String
            get() = notices.first().title
                .replace(Regex("""\s*\(\d[\d,]* accounts\)\s*$"""), "")
                .trim()
        val severity: String
            get() = notices.maxByOrNull { severityRank(it) }
                ?.let { BreachMetadata.displaySeverity(it) } ?: "INFO"
        val newestPublishedAt: String
            get() = notices.maxOfOrNull { it.publishedAt } ?: ""
        val maxAffected: Long
            get() = notices.maxOfOrNull {
                BreachMetadata.affectedCount(it) ?: 0L
            } ?: 0L
        val hasCritical: Boolean
            get() = notices.any {
                BreachMetadata.displaySeverity(it) == "CRITICAL"
            }
        val disagrees: Boolean
            get() = notices.map { BreachMetadata.displaySeverity(it) }
                .distinct().size > 1 ||
                notices.map { BreachMetadata.affectedCount(it) ?: 0L }
                    .distinct().size > 1
    }

    fun severityRank(alert: BreachAlert): Int =
        when (BreachMetadata.displaySeverity(alert)) {
            "CRITICAL" -> 3
            "HIGH" -> 2
            "MEDIUM" -> 1
            else -> 0
        }

    private fun noticeOrder(notices: List<BreachAlert>): List<BreachAlert> =
        notices.sortedWith(
            compareByDescending<BreachAlert> { severityRank(it) }
                .thenByDescending { it.publishedAt }
                .thenBy { it.source }
        )

    /**
     * Group [alerts] by incident_key, preserving first-appearance
     * order of each group/single in the input (feed order). A key
     * with one notice, or an empty key (RSS/CISA/Maine/old feed),
     * is a plain single — group chrome only for 2+ notices.
     */
    fun group(alerts: List<BreachAlert>): List<Group> {
        val byKey = alerts.filter { it.incidentKey.isNotBlank() }
            .groupBy { it.incidentKey }
        val emitted = mutableSetOf<String>()
        val out = mutableListOf<Group>()
        for (alert in alerts) {
            val key = alert.incidentKey
            val notices = if (key.isNotBlank()) byKey[key].orEmpty() else emptyList()
            if (notices.size >= 2) {
                if (emitted.add(key)) {
                    out += Group(key, noticeOrder(notices))
                }
            } else {
                out += Group("single:${alert.id}", listOf(alert))
            }
        }
        return out
    }

    /**
     * Group first, filter second, predicate joint per notice: a
     * group shows when ONE notice passes ALL active filters
     * together (state=TX + HIPAA must hold on the same notice),
     * and then every notice of the group is shown with a
     * "x of y notices matches the current filter" line.
     */
    fun groupFiltered(
        alerts: List<BreachAlert>,
        predicate: (BreachAlert) -> Boolean
    ): List<Group> =
        group(alerts).mapNotNull { g ->
            val matching = g.notices.count(predicate)
            if (matching == 0) null else g.copy(matchingCount = matching)
        }

    /** Related notices of [alert] inside [alerts] (same key). */
    fun related(alert: BreachAlert, alerts: List<BreachAlert>): List<BreachAlert> =
        if (alert.incidentKey.isBlank()) emptyList()
        else noticeOrder(alerts.filter {
            it.incidentKey == alert.incidentKey && it.id != alert.id
        })

    // ---- CISA same-product cluster (separate from incidents) ----

    data class CisaCluster(
        val vendor: String,
        val product: String,
        val entries: List<BreachAlert>
    ) {
        val isCluster: Boolean get() = entries.size >= 2
        val name: String get() = listOf(vendor, product)
            .filter { it.isNotBlank() }.joinToString(" ")
            .ifBlank { entries.firstOrNull()?.title ?: "" }
        val earliestDue: String?
            get() = entries.map { it.cisaDueDate }.filter { it.isNotBlank() }
                .minOrNull()
        fun overdueCount(today: LocalDate): Int = entries.count {
            BreachMetadata.cisaDueDays(it, today)?.let { d -> d < 0 } == true
        }
        val severity: String
            get() = entries.maxByOrNull { severityRank(it) }
                ?.let { BreachMetadata.displaySeverity(it) } ?: "INFO"
    }

    /**
     * Collapse CISA entries sharing vendor+product. Old feeds
     * without cisa_product keep every entry single. A cluster is
     * never an incident group and never a possible-match.
     */
    fun cisaClusters(alerts: List<BreachAlert>): List<CisaCluster> {
        val cisa = alerts.filter { BreachMetadata.isCisaKev(it) }
        val byProduct = cisa.filter {
            it.cisaVendor.isNotBlank() && it.cisaProduct.isNotBlank()
        }.groupBy { it.cisaVendor.lowercase() to it.cisaProduct.lowercase() }
        val emitted = mutableSetOf<Pair<String, String>>()
        val out = mutableListOf<CisaCluster>()
        for (alert in cisa) {
            val key = alert.cisaVendor.lowercase() to
                alert.cisaProduct.lowercase()
            val entries = byProduct[key].orEmpty()
            if (entries.size >= 2) {
                if (emitted.add(key)) {
                    out += CisaCluster(
                        entries.first().cisaVendor,
                        entries.first().cisaProduct,
                        entries.sortedWith(
                            compareBy<BreachAlert> {
                                it.cisaDueDate.ifBlank { "9999-12-31" }
                            }.thenByDescending { it.publishedAt }
                        )
                    )
                }
            } else {
                out += CisaCluster(alert.cisaVendor, alert.cisaProduct,
                    listOf(alert))
            }
        }
        return out
    }

    // ---- Possible match (hint only, auto-merge never) ----

    private val entitySuffixes = setOf(
        "llc", "inc", "incorporated", "company", "corporation", "corp",
        "ltd", "limited", "plc", "gmbh", "holdings"
    )
    private val stopwords = setOf(
        "health", "medical", "group", "services", "university",
        "center", "centre", "clinic", "hospital", "systems", "system",
        "solutions", "technologies", "technology", "international",
        "national", "general", "data", "breach", "report"
    )

    fun entityTokens(title: String): List<String> {
        var words = title.lowercase()
            .replace(Regex("""\(\d[\d,]* accounts\)"""), " ")
            .replace("&", " and ")
            .replace(Regex("[^a-z0-9 ]"), " ")
            .split(Regex("\\s+")).filter { it.isNotEmpty() }
        while (words.size > 1 && words.last() in entitySuffixes) {
            words = words.dropLast(1)
        }
        return words
    }

    private fun isRss(alert: BreachAlert): Boolean =
        alert.source == "BleepingComputer" ||
            alert.source == "DataBreaches.net"

    /**
     * Strict token rule: the official entity tokens must appear as
     * a consecutive phrase in the RSS headline, with either 2+
     * tokens or one uncommon token (length >= 5, not a stopword).
     * "University"/"Health Services" alone never match; "Coinbase"
     * alone does. CISA/Maine/ransomware are never candidates.
     */
    fun possibleMatch(official: BreachAlert, candidate: BreachAlert): Boolean {
        if (!isRss(candidate) || candidate.incidentKey.isNotBlank()) {
            return false
        }
        if (official.incidentKey.isBlank() && !isOfficial(official)) {
            return false
        }
        val tokens = entityTokens(official.title)
        if (tokens.isEmpty()) return false
        val strong = tokens.size >= 2 ||
            (tokens[0].length >= 5 && tokens[0] !in stopwords)
        if (!strong) return false
        if (tokens.all { it in stopwords }) return false
        val headline = entityTokens(candidate.title)
        if (headline.size < tokens.size) return false
        for (i in 0..headline.size - tokens.size) {
            if (headline.subList(i, i + tokens.size) == tokens) return true
        }
        return false
    }

    private fun isOfficial(alert: BreachAlert): Boolean =
        alert.verificationTier.equals("Official US Filing", true) ||
            alert.source == "Have I Been Pwned"

    /** RSS reports possibly related to an official notice. */
    fun possibleRelatedReports(
        official: BreachAlert,
        alerts: List<BreachAlert>
    ): List<BreachAlert> = alerts.filter {
        it.id != official.id && possibleMatch(official, it)
    }

    /** Official filings possibly related to an RSS report. */
    fun possibleRelatedFilings(
        rss: BreachAlert,
        alerts: List<BreachAlert>
    ): List<BreachAlert> =
        if (!isRss(rss)) emptyList()
        else alerts.filter {
            it.id != rss.id && isOfficial(it) && possibleMatch(it, rss)
        }

    // ---- Notification decision (pure; worker applies it) ----

    data class IncidentNotification(
        val title: String,
        val body: String,
        val alertId: String,
        val noticeIds: List<String>
    )

    /**
     * [UPDATED incident] decision: a new notice joining an
     * incident that already has a seen notice, or 2+ notices of
     * one incident arriving in the same sync, is ONE notification.
     * Ids already handled by the critical/escalation paths are
     * excluded by the caller (one id, one notification).
     */
    fun incidentNotifications(
        newAlerts: List<BreachAlert>,
        allAlerts: List<BreachAlert>,
        handledIds: Set<String>
    ): List<IncidentNotification> {
        val fresh = newAlerts.filter {
            it.id !in handledIds && it.incidentKey.isNotBlank()
        }
        val newIds = newAlerts.map { it.id }.toSet()
        return fresh.groupBy { it.incidentKey }.mapNotNull { (key, notices) ->
            val existing = allAlerts.filter {
                it.incidentKey == key && it.id !in newIds
            }
            when {
                notices.size >= 2 -> IncidentNotification(
                    title = "[${notices.maxByOrNull { severityRank(it) }
                        ?.let { BreachMetadata.displaySeverity(it) }}] " +
                        Group(key, noticeOrder(notices)).displayName +
                        " — ${notices.size} official notices (" +
                        notices.joinToString(", ") { shortSource(it) } + ")",
                    body = notices.joinToString("\n") { noticeLine(it) },
                    alertId = notices.first().id,
                    noticeIds = notices.map { it.id }
                )
                existing.isNotEmpty() -> {
                    val notice = notices.first()
                    IncidentNotification(
                        title = "[UPDATED incident] " +
                            Group(key, noticeOrder(notices + existing))
                                .displayName,
                        body = "New ${shortSource(notice)} filing · " +
                            "${BreachMetadata.displaySeverity(notice)}" +
                            (BreachMetadata.affectedLabel(notice)
                                ?.let { " · $it" } ?: "") +
                            ". This entity already has a " +
                            "${shortSource(existing.first())} notice " +
                            "in the feed.",
                        alertId = notice.id,
                        noticeIds = listOf(notice.id)
                    )
                }
                else -> null
            }
        }
    }

    fun shortSource(alert: BreachAlert): String = when {
        alert.source.contains("Texas") -> "Texas AG"
        alert.source.contains("California") -> "California AG"
        alert.source.contains("HHS") -> "HHS OCR"
        alert.source.contains("Have I Been Pwned") -> "Have I Been Pwned"
        alert.source.contains("Ransomware") -> "Ransomware.live claim"
        alert.source.contains("CISA") -> "CISA KEV"
        else -> alert.source
    }

    /** One notice line: source · severity · count+scope · date. */
    fun noticeLine(alert: BreachAlert): String {
        val count = BreachMetadata.affectedLabel(alert)
            ?: "count not stated"
        val claim = if (BreachMetadata.isRansomware(alert)) {
            " · claim — not confirmed"
        } else ""
        val country = if (BreachMetadata.isCountryNotStated(alert)) {
            " · Country not stated"
        } else ""
        return "${shortSource(alert)} · " +
            "${BreachMetadata.displaySeverity(alert)} · $count · " +
            "${BreachMetadata.publishedDate(alert)}$claim$country"
    }
}
