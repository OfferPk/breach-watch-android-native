package com.breachwatch.app.data

import java.net.URI
import java.text.NumberFormat
import java.util.Locale

/**
 * Metadata-only helpers for breach alerts.
 *
 * This file never handles actual leaked values. It only derives labels such
 * as the affected country, the kinds of data a public report says were
 * exposed, and whether a source link is a public report that is safe to open.
 */
object BreachMetadata {

    private val countryRegex = Regex("""Country:\s*([A-Za-z]{2})\b""")
    private val affectedRegex = Regex("""\(([\d,]+)\s+accounts\)""", RegexOption.IGNORE_CASE)

    private val countryNames = mapOf(
        "PK" to "Pakistan", "US" to "United States", "GB" to "United Kingdom",
        "CA" to "Canada", "CH" to "Switzerland", "ZA" to "South Africa",
        "IN" to "India", "TR" to "Türkiye", "NO" to "Norway", "TW" to "Taiwan",
        "AE" to "UAE", "SA" to "Saudi Arabia", "AU" to "Australia",
        "DE" to "Germany", "FR" to "France", "NL" to "Netherlands",
        "ES" to "Spain", "IT" to "Italy", "BR" to "Brazil", "MX" to "Mexico",
        "JP" to "Japan", "CN" to "China", "RU" to "Russia", "UA" to "Ukraine",
        "BD" to "Bangladesh", "LK" to "Sri Lanka", "NP" to "Nepal",
        "AF" to "Afghanistan", "IR" to "Iran", "IQ" to "Iraq"
    )

    // Public reporting / official sources whose links may be shown in the app.
    // Anything else (leak sites, file hosts, onion addresses, unknown hosts)
    // is shown as a source name only, with no tappable link.
    private val safeSourceHosts = listOf(
        "haveibeenpwned.com", "databreaches.net", "ransomware.live", "crt.sh",
        "bleepingcomputer.com", "therecord.media", "techcrunch.com",
        "reuters.com", "apnews.com", "bbc.com", "bbc.co.uk",
        "dawn.com", "tribune.com.pk", "geo.tv", "arynews.tv",
        "thenews.com.pk", "nccia.gov.pk", "gov.pk"
    )

    private val blockedFileExtensions = listOf(
        ".zip", ".rar", ".7z", ".tar", ".gz", ".sql", ".csv", ".dump", ".onion"
    )

    fun countryCode(alert: BreachAlert): String {
        val explicit = alert.countryCode.trim().uppercase()
        if (explicit.length == 2 && explicit != "NA") return explicit
        val fromSummary = countryRegex.find(alert.summary)?.groupValues?.get(1)?.uppercase()
        return if (fromSummary != null && fromSummary != "NA") fromSummary else "Unknown"
    }

    fun countryLabel(code: String): String =
        if (code == "Unknown") "Unknown country"
        else "${countryNames[code] ?: code} ($code)"

    fun dataTypeLabels(alert: BreachAlert): List<String> {
        val raw = alert.dataTypes.ifEmpty { parseExposedTypes(alert.summary) }
        return raw.map { friendlyLabel(it) }.distinct()
    }

    private fun parseExposedTypes(summary: String): List<String> {
        val exposed = summary.substringAfter("Exposed:", "").trim()
        if (exposed.isEmpty()) return emptyList()
        val listPart = exposed.substringBefore(". Breach date").trim().removeSuffix(".")
        if (listPart.isEmpty()) return emptyList()
        return listPart.split(",").map { it.trim() }.filter { it.isNotEmpty() }
    }

    private fun friendlyLabel(raw: String): String {
        val lower = raw.lowercase()
        return when {
            "credit card" in lower || "debit card" in lower || lower == "cards" ||
                "card number" in lower -> "Card numbers exposed"
            "cvv" in lower || "security code" in lower -> "Card security codes exposed"
            "social security" in lower || lower == "ssn" -> "SSN exposed"
            "government" in lower && "id" in lower -> "Government IDs exposed"
            "passport" in lower -> "Passports exposed"
            "driver" in lower && "licen" in lower -> "Driver's licenses exposed"
            "physical address" in lower || lower == "addresses" -> "Addresses exposed"
            "password" in lower -> "Passwords exposed"
            "bank" in lower -> "Bank details exposed"
            "payment" in lower -> "Payment details exposed"
            "financial" in lower -> "Financial data exposed"
            else -> raw.replaceFirstChar { it.uppercase() } + " exposed"
        }
    }

    fun affectedCount(alert: BreachAlert): Long? {
        if (alert.affectedCount > 0) return alert.affectedCount
        val match = affectedRegex.find(alert.title) ?: return null
        return match.groupValues[1].replace(",", "").toLongOrNull()
    }

    fun affectedLabel(alert: BreachAlert): String? {
        val count = affectedCount(alert) ?: return null
        return NumberFormat.getNumberInstance(Locale.US).format(count) + " accounts affected"
    }

    fun isCardOrFinancial(alert: BreachAlert): Boolean {
        val haystack = (dataTypeLabels(alert).joinToString(" ") + " " +
            alert.title + " " + alert.summary).lowercase()
        return listOf(
            "card", "credit", "debit", "bank", "payment", "financial",
            "ssn", "social security", "government id", "passport", "driver"
        ).any { it in haystack }
    }

    /** Returns the source URL only when it is a verified public report. */
    fun safeSourceUrl(alert: BreachAlert): String? {
        val url = alert.url.trim()
        if (!url.startsWith("https://")) return null
        val uri = try { URI(url) } catch (_: Exception) { return null }
        val host = (uri.host ?: return null).lowercase()
        if (host.endsWith(".onion")) return null
        val path = (uri.path ?: "").lowercase()
        if (blockedFileExtensions.any { path.endsWith(it) }) return null
        val allowed = safeSourceHosts.any { host == it || host.endsWith(".$it") }
        return if (allowed) url else null
    }

    fun safetyAdvice(alert: BreachAlert): String {
        val labels = dataTypeLabels(alert).joinToString(" ").lowercase()
        val advice = mutableListOf<String>()
        if ("card" in labels || "bank" in labels || "payment" in labels || "financial" in labels) {
            advice += "If you used a card with this service, ask your bank to block and reissue it, and watch statements for unknown charges."
        }
        if ("ssn" in labels || "government id" in labels || "passport" in labels || "driver" in labels) {
            advice += "Identity documents may be misused. Stay alert for accounts opened in your name and report misuse to your bank and the relevant authority (in Pakistan, NCCIA)."
        }
        if ("password" in labels) {
            advice += "Change this password everywhere you reused it and turn on two-factor authentication."
        }
        if ("email" in labels || "phone" in labels || "address" in labels || "name" in labels) {
            advice += "Expect phishing calls, SMS and emails pretending to be this company. Never share OTPs, CNIC or card details."
        }
        if (advice.isEmpty()) {
            advice += "The source report does not confirm which data types were exposed. Treat unexpected calls, SMS and emails with caution and never share OTPs or card details."
        }
        return advice.joinToString(" ")
    }

    fun publishedDate(alert: BreachAlert): String =
        alert.publishedAt.take(10).ifBlank { "Date unknown" }
}
