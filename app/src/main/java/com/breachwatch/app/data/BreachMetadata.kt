package com.breachwatch.app.data

import java.net.URI
import java.text.NumberFormat
import java.time.Instant
import java.time.LocalDate
import java.time.OffsetDateTime
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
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
        "thenews.com.pk", "nccia.gov.pk", "gov.pk",
        // Official US public sources (federal + state AG filings).
        "cisa.gov", "oag.ca.gov", "texasattorneygeneral.gov",
        "oag.my.site.com", "maine.gov", "identitytheft.gov", "ftc.gov",
        "hhs.gov"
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

    // ---- Sector (v3.2.3, Batch B) ----
    // Only Ransomware.live states a sector, in its own wording.
    // Never guessed: an HHS filing never reads "Healthcare" here.
    // "" means not stated; the label says so plainly. A sector is
    // a metadata label, never a link.

    private val sectorNotStated = setOf(
        "", "not found", "n/a", "na", "unknown", "null", "none", "-"
    )

    fun cleanSector(raw: String): String {
        val clean = raw.replace(Regex("[\u0000-\u001f\u007f]"), " ")
            .replace(Regex("\\s+"), " ").trim()
        if (clean.lowercase() in sectorNotStated) return ""
        if (clean.length > 80) return ""
        if (Regex("https?:|www\\.|\\.onion|/", RegexOption.IGNORE_CASE)
                .containsMatchIn(clean)
        ) return ""
        return clean
    }

    /** Sector only ever survives on a Ransomware.live record. */
    fun cleanSectorForSource(source: String, raw: String): String =
        if (source == "Ransomware.live") cleanSector(raw) else ""

    /** Stated sector wording, "" when not stated / not ransomware. */
    fun sectorValue(alert: BreachAlert): String =
        if (isRansomware(alert)) cleanSector(alert.sector) else ""

    /** Chip/detail label; null for non-ransomware (no row/chip). */
    fun sectorLabel(alert: BreachAlert): String? =
        if (!isRansomware(alert)) null
        else sectorValue(alert).ifEmpty { "Sector not stated" }

    fun sectorDetailValue(alert: BreachAlert): String? =
        if (!isRansomware(alert)) null
        else sectorValue(alert).let {
            if (it.isEmpty()) "Not stated by Ransomware.live"
            else "$it (as stated by Ransomware.live — " +
                "unverified claim)"
        }

    /** Report-pack / copy-advisory sector line, ransomware only. */
    fun sectorReportLine(alert: BreachAlert): String? =
        if (!isRansomware(alert)) null
        else sectorValue(alert).let {
            if (it.isEmpty()) {
                "Sector: not stated by Ransomware.live"
            } else {
                "Sector (as stated by Ransomware.live; " +
                    "unverified claim): $it"
            }
        }

    fun countryLabel(code: String): String =
        // v3.1: the source never stated a country (HIBP catalog,
        // some RSS/claims) — "not stated" is the truth, "unknown"
        // implied we looked and failed.
        if (code == "Unknown") "Country not stated"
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
        val lower = raw.lowercase().trim()
        return when {
            // v2.7: category labels that are not data types must not
            // gain an invented "exposed" — the report pack listed
            // "Ransomware exposed", "Data Breach Report exposed" and
            // "Exposed Data Report exposed" as exposed data types,
            // and Texas AG's "Other" (other personal information
            // types) read as "Other exposed".
            // v3.0: exact labels first — substring order turned
            // "Partial credit card data" into "Card numbers exposed"
            // (the partial truth dropped) and "Health insurance
            // information" into "Medical / HIPAA data exposed"
            // (insurance data is not a medical record).
            lower == "partial credit card data" ->
                "Partial credit card data exposed"
            lower == "health insurance information" ->
                "Health insurance information exposed"
            lower == "ransomware" -> "Ransomware"
            lower == "data breach report" -> "Data Breach Report"
            lower == "exposed data report" -> "Exposed Data Report"
            lower == "other" -> "Other personal information exposed"
            lower.endsWith(" exposed") ->
                raw.trim().replaceFirstChar { it.uppercase() }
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
            "medical" in lower || "hipaa" in lower || "health" in lower ->
                "Medical / HIPAA data exposed"
            "vulnerability" in lower -> "Vulnerability (CISA KEV)"
            "credentials" in lower -> "Credentials exposed"
            "date of birth" in lower -> "Dates of birth exposed"
            else -> raw.replaceFirstChar { it.uppercase() } + " exposed"
        }
    }

    fun affectedCount(alert: BreachAlert): Long? {
        if (alert.affectedCount > 0) return alert.affectedCount
        val match = affectedRegex.find(alert.title) ?: return null
        return match.groupValues[1].replace(",", "").toLongOrNull()
    }

    // Unit the source itself uses (v2.6): until v2.5 every count was
    // labelled "accounts affected", including Texas AG filings
    // (Texans) and HHS OCR filings (individuals) — a report pack
    // then misstated what the official number counts.
    private fun affectedUnit(alert: BreachAlert): String = when {
        alert.source.contains("Texas", ignoreCase = true) -> "Texans affected"
        alert.source.contains("HHS", ignoreCase = true) -> "individuals affected"
        alert.source.contains("Have I Been Pwned", ignoreCase = true) ->
            "accounts affected"
        alert.source.contains("California", ignoreCase = true) ->
            "Californians affected"
        else -> "affected"
    }

    fun affectedLabel(alert: BreachAlert): String? {
        val count = affectedCount(alert) ?: return null
        return NumberFormat.getNumberInstance(Locale.US).format(count) +
            " " + affectedUnit(alert)
    }

    // Strong card/financial/identity phrases for title/summary text
    // (v2.8). Bare substrings over the whole text put 13 of 29 live
    // "Card Breach" alerts there falsely: 11 ransomware claims whose
    // only match was the sector line "Sector: Financial Services",
    // a CISA Apple vulnerability matching "GPU Drivers", and an HHS
    // filing for "Medfinancial, LLC" — none of them states that card,
    // financial or identity data was exposed, yet the Card Breach
    // tab and its KPI counted them as card breaches.
    private val cardFinancialPhrases = listOf(
        Regex("""\b(credit|debit|payment|bank|gift) cards?\b"""),
        Regex("""\bcard (data|numbers?|details|information)\b"""),
        Regex("""\bcvv\b"""),
        Regex("""\bbank (account|details|information)\b"""),
        Regex("""\bfinancial (data|information|records)\b"""),
        Regex("""\bpayment (data|information|details|records)\b"""),
        Regex("""\bssn\b"""),
        Regex("""\bsocial security\b"""),
        Regex("""\bpassport (numbers?|data|details)\b"""),
        Regex("""\bdriver'?s licen[cs]e"""),
        Regex("""\bgovernment[- ]issued id""")
    )

    fun isCardOrFinancial(alert: BreachAlert): Boolean {
        // v3.0: the canonical labels the source itself states
        // decide (exact set, see isPaymentCard/isSsnIdentity).
        // Title/summary strong-phrase fallback runs ONLY when the
        // record states no data types at all (e.g. an RSS headline
        // "500,000 bank cards leaked" with empty labels) — until
        // v2.9 it also ran when labels existed, so a record whose
        // stated types were only Names could enter Card Breach on
        // a summary phrase. Never a bare sector/company substring.
        if (isPaymentCard(alert) || isSsnIdentity(alert)) return true
        if (alert.dataTypes.isNotEmpty()) return false
        val text = (alert.title + " " + alert.summary).lowercase()
        return cardFinancialPhrases.any { it.containsMatchIn(text) }
    }

    fun isUs(alert: BreachAlert): Boolean = countryCode(alert) == "US"

    /** Country the source never stated (v3.1). Never relabelled US. */
    fun isCountryNotStated(alert: BreachAlert): Boolean =
        countryCode(alert) == "Unknown"

    /**
     * Card Breach default scope (v3.1, P1-1): US records plus
     * country-not-stated records. Known non-US stays hidden.
     * isUs keeps its exact meaning everywhere else (US advice,
     * Official US Filing badge), so no false US claim is made.
     */
    fun isUsOrCountryNotStated(alert: BreachAlert): Boolean =
        isUs(alert) || isCountryNotStated(alert)

    /**
     * State filter key for a US alert (v2.0): the 2-letter state code
     * when the filing names one, else "Nationwide" (CISA KEV,
     * ransomware claims and other US-wide reports). Empty for non-US.
     */
    fun usStateKey(alert: BreachAlert): String {
        if (!isUs(alert)) return ""
        val state = alert.usState.trim().uppercase()
        return if (state.length == 2 && state.all { it.isLetter() }) state
        else "Nationwide"
    }

    fun usStateName(code: String): String =
        // v2.7: the Nationwide bucket mixes the federal CISA catalog
        // with US ransomware claims/news whose state the source never
        // stated; calling all of them "Nationwide" claimed a scope
        // the source did not state.
        if (code == "Nationwide") "Nationwide / state not stated"
        else usStateNames[code] ?: code

    /**
     * US state counts for the filter chips, e.g. CA (15), TX (15),
     * Nationwide (n). Specific states first, biggest first;
     * Nationwide last so state filings are easy to reach.
     */
    fun usStateCounts(alerts: List<BreachAlert>): List<Pair<String, Int>> {
        val counts = alerts.map { usStateKey(it) }.filter { it.isNotEmpty() }
            .groupingBy { it }.eachCount()
        val states = counts.entries.filter { it.key != "Nationwide" }
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }
                .thenBy { it.key })
            .map { it.key to it.value }
        val nationwide = counts["Nationwide"]?.let { listOf("Nationwide" to it) }
            ?: emptyList()
        return states + nationwide
    }

    /**
     * e.g. "US · CA" for US alerts, else country label. "Nationwide"
     * is stated only for the federal CISA KEV catalog (v2.7): a US
     * ransomware claim or news report whose state the source never
     * named is "State not stated", not nationwide — 106 of the 133
     * "Nationwide" records in the live feed were such claims.
     */
    fun usStateLabel(alert: BreachAlert): String {
        if (!isUs(alert)) return countryLabel(countryCode(alert))
        val state = alert.usState.trim()
        return when {
            // v2.8: the backend no longer writes a false "Nationwide"
            // us_state for US claims/news; an empty state on a US
            // record means the source never stated one (the federal
            // CISA catalog is the only nationwide scope).
            state.isEmpty() ->
                if (isCisaKev(alert)) "US · Nationwide"
                else "US · State not stated"
            state.equals("Nationwide", ignoreCase = true) ->
                if (isCisaKev(alert)) "US · Nationwide"
                else "US · State not stated"
            else -> "US · $state"
        }
    }

    /**
     * Compact affected pill with its scope (v3.1): "34K Texans
     * affected", never a bare "34K affected" that hides whose
     * count it is. A ransomware claim count is "affected
     * (claimed)" with no invented scope; no count, no pill.
     */
    fun affectedPill(alert: BreachAlert): String? {
        val count = affectedCount(alert) ?: return null
        val compact = when {
            // v3.2.3 wave test caught "1.2MM": the old format
            // already carried M, then M was appended again for
            // every non-.0 million count.
            count >= 1_000_000 -> String.format(
                Locale.US, "%.1f", count / 1_000_000.0
            ).removeSuffix(".0") + "M"
            count >= 1_000 -> "${count / 1_000}K"
            else -> "$count"
        }
        return if (isRansomware(alert)) "$compact affected (claimed)"
        else "$compact ${affectedUnit(alert)}"
    }

    // US state names so search matches "texas" as well as the "TX" code
    // stored in usState.
    private val usStateNames = mapOf(
        "AL" to "Alabama", "AK" to "Alaska", "AZ" to "Arizona",
        "AR" to "Arkansas", "CA" to "California", "CO" to "Colorado",
        "CT" to "Connecticut", "DE" to "Delaware", "DC" to "District of Columbia",
        "FL" to "Florida", "GA" to "Georgia", "HI" to "Hawaii",
        "ID" to "Idaho", "IL" to "Illinois", "IN" to "Indiana",
        "IA" to "Iowa", "KS" to "Kansas", "KY" to "Kentucky",
        "LA" to "Louisiana", "ME" to "Maine", "MD" to "Maryland",
        "MA" to "Massachusetts", "MI" to "Michigan", "MN" to "Minnesota",
        "MS" to "Mississippi", "MO" to "Missouri", "MT" to "Montana",
        "NE" to "Nebraska", "NV" to "Nevada", "NH" to "New Hampshire",
        "NJ" to "New Jersey", "NM" to "New Mexico", "NY" to "New York",
        "NC" to "North Carolina", "ND" to "North Dakota", "OH" to "Ohio",
        "OK" to "Oklahoma", "OR" to "Oregon", "PA" to "Pennsylvania",
        "RI" to "Rhode Island", "SC" to "South Carolina",
        "SD" to "South Dakota", "TN" to "Tennessee", "TX" to "Texas",
        "UT" to "Utah", "VT" to "Vermont", "VA" to "Virginia",
        "WA" to "Washington", "WV" to "West Virginia", "WI" to "Wisconsin",
        "WY" to "Wyoming"
    )

    /**
     * Search match over metadata only (v1.8): company/title, summary,
     * source, country code + name, US state code + name, data-type labels
     * (friendly and raw), severity and verification label. Every word in
     * the query must match somewhere, so "texas card" or
     * "pakistan passwords" narrow the results. Actual personal data is
     * never searched because none exists in the app.
     */
    fun matchesSearch(alert: BreachAlert, query: String): Boolean {
        val terms = query.trim().lowercase()
            .split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (terms.isEmpty()) return true
        val haystack = buildString {
            append(alert.title).append(' ')
            append(alert.summary).append(' ')
            append(alert.source).append(' ')
            append(displaySeverity(alert)).append(' ')
            append(countryCode(alert)).append(' ')
            append(countryLabel(countryCode(alert))).append(' ')
            append(alert.usState).append(' ')
            append(usStateNames[alert.usState.trim().uppercase()] ?: "").append(' ')
            append(usStateLabel(alert)).append(' ')
            append(dataTypeLabels(alert).joinToString(" ")).append(' ')
            append(alert.dataTypes.joinToString(" ")).append(' ')
            append(verificationLabel(alert)).append(' ')
            // v3.1: old habit ("unknown") and new wording
            // ("country not stated") both find the same records;
            // incident-key tokens make slug names searchable.
            if (isCountryNotStated(alert)) {
                append("unknown country not stated ")
            }
            // Sector search (v3.2.3): stated wording, plus the
            // not-stated token so "sector not stated" finds the
            // same records the chip shows. Summary is not parsed.
            append(sectorValue(alert)).append(' ')
            if (isRansomware(alert) && sectorValue(alert).isEmpty()) {
                append("sector not stated ")
            }
            append(alert.incidentKey.replace('-', ' ')).append(' ')
            append(alert.cisaVendor).append(' ')
            append(alert.cisaProduct)
        }.lowercase()
        return terms.all { it in haystack }
    }

    // Canonical data-type labels (v3.0): the feed now stores one
    // taxonomy (backend canonicalDataTypes), so KPIs check exact
    // set membership on the raw labels instead of friendly-label
    // substrings — "Partial credit card data" is a payment-card
    // record, "Health insurance information" is NOT a HIPAA
    // medical record. The alias map keeps older cached/saved
    // alerts (raw HIBP classes) in the same KPIs until refresh.
    private val canonicalAlias = mapOf(
        "email addresses" to "Email Addresses",
        "phone numbers" to "Phone Numbers",
        "physical addresses" to "Addresses",
        "addresses" to "Addresses",
        "dates of birth" to "Date of Birth",
        "date of birth" to "Date of Birth",
        "passwords" to "Credentials",
        "usernames" to "Credentials",
        "credit cards" to "Payment Card / Financial",
        "debit cards" to "Payment Card / Financial",
        "social security numbers" to "SSN / Identity",
        "driver's licenses" to "Driver's License / Government ID",
        "government issued ids" to "Driver's License / Government ID",
        "passport numbers" to "Driver's License / Government ID",
        "medical records" to "Medical / HIPAA",
        "health records" to "Medical / HIPAA",
        "names" to "Names",
        "other" to "Other personal information"
    )

    private fun canonicalTypes(alert: BreachAlert): Set<String> {
        val raw = alert.dataTypes.ifEmpty { parseExposedTypes(alert.summary) }
        return raw.map { label ->
            canonicalAlias[label.trim().lowercase()] ?: label.trim()
        }.toSet()
    }

    fun isPaymentCard(alert: BreachAlert): Boolean =
        canonicalTypes(alert).any {
            it in setOf("Payment Card / Financial", "Partial credit card data")
        }

    fun isSsnIdentity(alert: BreachAlert): Boolean =
        canonicalTypes(alert).any {
            it in setOf("SSN / Identity", "Driver's License / Government ID")
        }

    fun isHipaaMedical(alert: BreachAlert): Boolean =
        "Medical / HIPAA" in canonicalTypes(alert)

    fun isCisaKev(alert: BreachAlert): Boolean =
        alert.sourceType.equals("CISA KEV", true) ||
            alert.verificationTier.equals("CISA KEV", true) ||
            alert.source.equals("CISA KEV", true)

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

    /**
     * True when the safe source URL points at the exact public report for
     * this alert (HIBP breach anchor, CA/TX AG official notice, CISA KEV
     * catalog entry for the CVE, news article), false when it is only the
     * source homepage / listing page. Derived from the URL itself so older
     * cached feeds are classified correctly too.
     */
    fun isExactSourceLink(alert: BreachAlert): Boolean {
        val url = safeSourceUrl(alert) ?: return false
        val uri = try { URI(url) } catch (_: Exception) { return false }
        val host = (uri.host ?: "").lowercase()
        val path = (uri.path ?: "").lowercase()
        val query = uri.rawQuery ?: ""
        val fragment = uri.rawFragment ?: ""
        return when {
            host.endsWith("ransomware.live") -> false // homepage only, by design
            // HHS OCR portal has no per-record public page; the link opens
            // the official breach-report listing, never an exact report.
            host.endsWith("ocrportal.hhs.gov") -> false
            host.endsWith("cisa.gov") -> query.contains("search_api_fulltext=")
            host.endsWith("texasattorneygeneral.gov") -> false // listing page
            // v2.6: the hard homepage/listing hosts above win over the
            // feed's exact_source_link flag, so a stale or saved record
            // can never label a homepage as the exact report.
            alert.exactSourceLink -> true
            host.endsWith("oag.my.site.com") -> fragment.startsWith("BR-")
            host.endsWith("haveibeenpwned.com") -> fragment.isNotEmpty()
            host.endsWith("oag.ca.gov") -> path.contains("/databreach/reports/")
            host.endsWith("crt.sh") -> query.contains("id=")
            path == "/" || path.isEmpty() -> false
            else -> true // article / report page path
        }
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
        if ("password" in labels || "credentials" in labels) {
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

    /**
     * Critical = personal-data breach where scammers can target people.
     * Decided from metadata only: exposed data-type labels, affected count
     * and how recent the report is. Actual personal values are never used.
     *
     * Score: card/financial +3, government ID/SSN/passport/driver +3,
     * passwords +2, contact/personal details +1 each (max +3),
     * 1M+ affected +2 (100k+ +1), reported within 7 days +2 (30 days +1).
     * Critical when score >= 4.
     */
    fun criticalReasons(
        alert: BreachAlert,
        today: LocalDate = LocalDate.now()
    ): List<String> {
        val labels = dataTypeLabels(alert).joinToString(" ").lowercase()
        val reasons = mutableListOf<String>()
        var score = 0
        if (listOf("card", "bank", "payment", "financial").any { it in labels }) {
            score += 3; reasons += "Card / financial data exposed"
        }
        if (listOf("ssn", "government id", "passport", "driver").any { it in labels }) {
            score += 3; reasons += "Government ID / SSN exposed"
        }
        // v3.0: canonical label is "Credentials exposed"; the
        // password score must not vanish with the rename.
        if ("password" in labels || "credentials" in labels) {
            score += 2; reasons += "Passwords exposed"
        }
        // v2.6: "Email Addresses exposed" is one kind, not email +
        // address, and the friendly label is "Dates of birth exposed"
        // (plural), which "date of birth" never matched.
        val contactText = labels.replace("email addresses", "email")
        val contactKinds = listOf("email", "phone", "address", "name", "birth")
            .count { it in contactText }
        if (contactKinds > 0) {
            score += minOf(contactKinds, 3)
            reasons += "Personal contact details exposed"
        }
        val affected = affectedCount(alert) ?: 0
        // v2.7: same source unit as affectedLabel — until v2.6 the
        // "Why critical" line still said "1M+ accounts affected" for
        // HHS filings counting individuals and Texas AG filings
        // counting Texans, in the detail sheet and the report pack.
        when {
            affected >= 1_000_000 -> {
                score += 2; reasons += "1M+ " + affectedUnit(alert)
            }
            affected >= 100_000 -> {
                score += 1; reasons += "100k+ " + affectedUnit(alert)
            }
        }
        val days = daysSincePublished(alert, today)
        when {
            days != null && days <= 7 -> { score += 2; reasons += "Reported in the last 7 days" }
            days != null && days <= 30 -> { score += 1; reasons += "Reported in the last 30 days" }
        }
        return if (score >= 4) reasons else emptyList()
    }

    fun isCritical(
        alert: BreachAlert,
        today: LocalDate = LocalDate.now()
    ): Boolean = criticalReasons(alert, today).isNotEmpty()

    /**
     * True when the source has not confirmed a breach of the named
     * company (v2.9): a ransomware-group claim, an HIBP breach HIBP
     * has not verified, a news/advisory report, or HIBP
     * malware/stealer-log data (real credential risk, but not one
     * company's breach). Every share text, the severity cap and the
     * victim-warning wording key off this one helper so the status
     * wording can only change in one place.
     */
    fun isUnconfirmed(alert: BreachAlert): Boolean =
        verificationLabel(alert) in setOf(
            "Ransomware Claim", "Unverified (HIBP)", "Advisory"
        ) || alert.hibpKind == "malware" || alert.hibpKind == "stealer-log"

    /**
     * The one display severity (v2.9). Until v2.8 the app carried
     * two CRITICAL definitions at once — feed severity (6 of 250)
     * and the app critical score (20 of 250) — shown together as
     * "CRITICAL · HIGH" badges and "Severity: HIGH (CRITICAL)" in
     * the report pack, while filters, KPIs and notifications each
     * picked a different one. Now every badge, filter, KPI, share
     * text and notification uses this: an unconfirmed record is
     * capped at HIGH (what is not confirmed never takes the top
     * rank, including a saved record whose stored severity was
     * CRITICAL); a confirmed record is CRITICAL when the feed says
     * so or the personal-data score does; otherwise the feed
     * severity stands.
     */
    fun displaySeverity(
        alert: BreachAlert,
        today: LocalDate = LocalDate.now()
    ): String {
        val feed = alert.severity.trim().uppercase().ifBlank { "INFO" }
        if (isUnconfirmed(alert)) return if (feed == "CRITICAL") "HIGH" else feed
        return if (feed == "CRITICAL" || isCritical(alert, today)) {
            "CRITICAL"
        } else feed
    }

    /** Plain caution for an unconfirmed alert, shared by share texts. */
    fun cautionLine(alert: BreachAlert): String? =
        when (verificationLabel(alert)) {
            "Ransomware Claim" ->
                "Caution: this is an unverified ransomware-group claim " +
                    "reported by Ransomware.live; the company has not " +
                    "confirmed a breach in this report. Treat it as a " +
                    "claim to verify, not a confirmed breach."
            "Unverified (HIBP)" ->
                "Caution: Have I Been Pwned lists this breach but has " +
                    "not verified it; treat it with caution."
            "Advisory" ->
                "Caution: this is a news/advisory report, not an " +
                    "official filing; verify it at the public source link."
            else -> null
        }

    /** HIBP malware/stealer-log type line for share texts (v2.9). */
    fun hibpKindLine(alert: BreachAlert): String? = when (alert.hibpKind) {
        "malware" ->
            "Type: malware-collected data listed by Have I Been Pwned " +
                "— not a breach of the named service."
        "stealer-log" ->
            "Type: stealer-log collection listed by Have I Been Pwned " +
                "(credentials stolen from many infected devices) — not " +
                "a breach of one company."
        else -> null
    }

    // "Why critical" only when the display label really is
    // CRITICAL; a capped claim with a high score says why it is
    // high risk without claiming critical (v2.9).
    private fun whyRiskLine(alert: BreachAlert): String? {
        val reasons = criticalReasons(alert)
        if (reasons.isEmpty()) return null
        val label = if (displaySeverity(alert) == "CRITICAL") {
            "Why critical"
        } else {
            "Why this is high risk"
        }
        return "$label: " + reasons.joinToString("; ")
    }

    private fun daysSincePublished(
        alert: BreachAlert,
        today: LocalDate = LocalDate.now()
    ): Long? {
        return try {
            val date = LocalDate.parse(alert.publishedAt.take(10))
            maxOf(0, ChronoUnit.DAYS.between(date, today))
        } catch (_: Exception) {
            null
        }
    }

    /** True for HHS OCR filings (published_at = submission date). */
    fun isHhs(alert: BreachAlert): Boolean =
        alert.source.contains("HHS", ignoreCase = true)

    /**
     * HHS submission-age truth (v3.2): the portal posts filings
     * weeks after submission, so a CRITICAL badge alone reads as
     * a fresh event. The label states the submission age; it
     * never calls the submission date the breach date, and
     * severity/count/eligibility are untouched. Null for every
     * other source (no portal-lag claim without evidence).
     */
    fun hhsSubmissionAgeLabel(
        alert: BreachAlert,
        today: LocalDate = LocalDate.now()
    ): String? {
        if (!isHhs(alert)) return null
        val days = daysSincePublished(alert, today) ?: return null
        val age = when (days) {
            0L -> "submitted today"
            1L -> "submitted 1d ago"
            else -> "submitted ${days}d ago"
        }
        return "HHS filing · $age (portal lag)"
    }

    /** Detail/report submission line for HHS, else null. */
    fun hhsSubmissionLine(
        alert: BreachAlert,
        today: LocalDate = LocalDate.now()
    ): String? {
        if (!isHhs(alert)) return null
        val days = daysSincePublished(alert, today) ?: return null
        val age = when (days) {
            0L -> "today"
            1L -> "1 day ago"
            else -> "$days days ago"
        }
        return "${publishedDate(alert)} · $age"
    }

    /**
     * RSS headline count line (v3.2 display/parse; backend parse
     * lands with retention). Shown only when the feed carries
     * the additive fields, always labelled unverified, never
     * merged into the affected count/severity/KPI.
     */
    fun headlineCountLabel(alert: BreachAlert): String? {
        if (alert.headlineCount <= 0 ||
            alert.headlineCountScope.isBlank()
        ) return null
        val count = NumberFormat.getNumberInstance(Locale.US)
            .format(alert.headlineCount)
        val approx = if (alert.headlineCountApprox) "~" else ""
        return "Headline reports $approx$count " +
            "${alert.headlineCountScope} affected " +
            "(reported in headline, unverified — not an " +
            "official filing count)"
    }

    /** Threat actor name only when the public report itself names it. */
    fun threatActor(alert: BreachAlert): String? {
        if (alert.source != "Ransomware.live") return null
        val actor = alert.title.substringAfterLast("—", "").trim()
        return actor.takeIf { it.isNotEmpty() && !it.equals("Unknown", ignoreCase = true) }
    }

    /**
     * Breach date only when the source report itself states one (v2.6).
     * Until v2.5 this fell back to the reported/published date, so the
     * detail sheet and the report pack labelled e.g. a Texas AG
     * publication date, an HHS submission date or a CISA date-added as
     * the "Breach date" — a claim the source never made, in a pack
     * meant for a bank or authority. HIBP summaries state an ISO breach
     * date and California AG summaries state "Breach date(s):
     * MM/DD/YYYY"; every other source here does not state one in the
     * feed, and now says so plainly instead of guessing.
     */
    fun breachDate(alert: BreachAlert): String {
        // v3.1: structured CA list dates first; the summary-regex
        // path stays for older feeds/saved records.
        if (alert.caBreachDates.isNotEmpty()) {
            return alert.caBreachDates.joinToString(", ")
        }
        val iso = Regex("""Breach date:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})""")
            .find(alert.summary)?.groupValues?.get(1)
        if (iso != null) return iso
        val listed = Regex("""Breach date\(s\):\s*([^.]+)\.""")
            .find(alert.summary)?.groupValues?.get(1) ?: return "Not stated in source report"
        val dates = Regex("""([0-9]{1,2})/([0-9]{1,2})/([0-9]{4})""")
            .findAll(listed).mapNotNull { m ->
                try {
                    LocalDate.of(
                        m.groupValues[3].toInt(),
                        m.groupValues[1].toInt(),
                        m.groupValues[2].toInt()
                    ).toString()
                } catch (_: Exception) {
                    null
                }
            }.toList()
        return if (dates.isEmpty()) "Not stated in source report"
        else dates.joinToString(", ")
    }

    /**
     * Metadata-only report pack for a bank or authority such as NCCIA.
     * Contains the exact public source link verbatim so the bank/authority
     * can open it and verify the report is real, plus when this information
     * was retrieved. Links to stolen data, leak downloads or onion/dark-web
     * addresses are never included; then only the source name and the reason
     * are stated. No personal data values are included.
     */
    fun shareReportText(
        alert: BreachAlert,
        related: List<BreachAlert> = emptyList()
    ): String {
        val labels = dataTypeLabels(alert)
        val retrievedAt = ZonedDateTime.now()
            .format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss XXX"))
        val lines = mutableListOf(
            "Breach Watch report pack",
            "Alert title: ${alert.title}",
            "Severity: ${displaySeverity(alert)}",
            "Country: ${countryLabel(countryCode(alert))}",
            "Breach date: ${breachDate(alert)}",
            // v3.2: HHS published_at is the portal submission
            // date; calling it "Reported date" beside a breach
            // date overstated what the source stated.
            if (isHhs(alert)) {
                "Submission date (HHS portal): " +
                    (hhsSubmissionLine(alert) ?: publishedDate(alert))
            } else {
                "Reported date: ${publishedDate(alert)}"
            },
            "Source name: ${alert.source}",
            // v2.8: the report pack never stated the verification
            // status, so an unverified ransomware-group claim (147 of
            // 250 live feed alerts) or an HIBP breach HIBP has not
            // verified read in the pack exactly like a confirmed
            // official filing — in the document meant for a bank or
            // authority. The status and, where the source has not
            // confirmed the breach, a plain caution now travel with
            // the pack, like the copy advisory's Status line.
            "Verification status: ${verificationLabel(alert)}"
        )
        sectorReportLine(alert)?.let { lines += it }
        cautionLine(alert)?.let { lines += it }
        hibpKindLine(alert)?.let { lines += it }
        val sourceUrl = safeSourceUrl(alert)
        if (sourceUrl != null && isExactSourceLink(alert)) {
            lines += "Exact public source link (verbatim): $sourceUrl"
            lines += "Open the link above to verify this report at the original public source."
        } else if (sourceUrl != null) {
            lines += "Public source link (verbatim): $sourceUrl"
            lines += "Note: this opens the source homepage/listing page; an exact " +
                "per-report public page is not available for this alert. Search the " +
                "alert title there to verify the report."
        } else {
            lines += "Exact public source link: not included."
            lines += "Reason: the available link was not a verified public report " +
                "(it may point to a leak site, a data download or an onion/dark-web " +
                "address), so only the source name is given: ${alert.source}."
        }
        lines += "Threat actor (as named in public report): " +
            (threatActor(alert) ?: "Not named in the public report")
        affectedLabel(alert)?.let { lines += "Affected: $it" }
        headlineCountLabel(alert)?.let { lines += it }
        lines += when (verificationLabel(alert)) {
            "Ransomware Claim" ->
                "Exposed data types (claimed by the ransomware group, " +
                    "not confirmed; labels only): " +
                    if (labels.isEmpty()) "Not confirmed in source report"
                    else labels.joinToString(", ")
            "Advisory" ->
                "Exposed data types (as reported; labels only): " +
                    if (labels.isEmpty()) "Not confirmed in source report"
                    else labels.joinToString(", ")
            else ->
                "Exposed data types (labels only): " +
                    if (labels.isEmpty()) "Not confirmed in source report"
                    else labels.joinToString(", ")
        }
        whyRiskLine(alert)?.let { lines += it }
        // v3.1: CISA due/action and CA checked truth travel with
        // the pack; related notices are an appendix of separate
        // lines, counts never added together.
        if (alert.cisaDueDate.isNotBlank()) {
            lines += "CISA due date: ${alert.cisaDueDate}" +
                (cisaDueLabel(alert)?.let { " ($it)" } ?: "")
        }
        if (alert.cisaRequiredAction.isNotBlank()) {
            lines += "CISA required action: ${alert.cisaRequiredAction}" +
                if (alert.cisaRequiredAction.endsWith("…")) {
                    " (full text at the exact source link)"
                } else ""
        }
        if (alert.caDetailStatus == "checked") {
            lines += if (alert.caNoticeCount != null) {
                "CA notice detail: checked — count/categories as " +
                    "stated in the sample notice."
            } else {
                "CA notice detail: checked — the sample notice " +
                    "does not state an affected count or categories."
            }
        }
        if (related.isNotEmpty()) {
            lines += ""
            lines += "Related official notices (same entity; each " +
                "notice stands on its own, counts use different " +
                "scopes and are not added together):"
            related.forEach { other ->
                lines += "- ${other.source} · " +
                    "${displaySeverity(other)} · " +
                    (affectedLabel(other) ?: "count not stated") +
                    " · ${publishedDate(other)}"
                safeSourceUrl(other)?.let { url ->
                    lines += "  " + if (isExactSourceLink(other)) {
                        "Exact public source link (verbatim): $url"
                    } else {
                        "Public source link (verbatim): $url " +
                            "(homepage/listing)"
                    }
                }
            }
        }
        lines += "Safety advice: ${safetyAdvice(alert)}"
        lines += "Information retrieved: $retrievedAt"
        lines += "Note: This report pack contains breach metadata only. No personal data values are included. " +
            "A direct link to stolen data, a leak file download or an onion/dark-web address is " +
            "intentionally never included, even for an authority; verification is through the " +
            "exact public source link above."
        return lines.joinToString("\n")
    }

    /** Language choices for the victim warning share (v1.7). */
    enum class WarningLanguage(val label: String) {
        ENGLISH("English"),
        ROMAN_URDU("Roman Urdu"),
        URDU("اردو (Urdu)")
    }

    private fun urduCountryLabel(code: String): String = when (code) {
        "PK" -> "پاکستان (PK)"
        "US" -> "امریکا (US)"
        "GB" -> "برطانیہ (GB)"
        "CA" -> "کینیڈا (CA)"
        "IN" -> "بھارت (IN)"
        "AE" -> "متحدہ عرب امارات (AE)"
        "SA" -> "سعودی عرب (SA)"
        "BD" -> "بنگلہ دیش (BD)"
        "Unknown" -> "ملک درج نہیں"
        else -> countryLabel(code)
    }

    private fun warningSourceLines(
        alert: BreachAlert, exactLabel: String, homepageLabel: String
    ): List<String> {
        val url = safeSourceUrl(alert) ?: return emptyList()
        val label = if (isExactSourceLink(alert)) exactLabel else homepageLabel
        return listOf("", "$label: $url")
    }

    /**
     * Ready public warning message for potential victims, in English,
     * Roman Urdu or Urdu script (v1.7). Company/source, country, date and
     * data-type labels only, plus words to say to the bank and the exact
     * public source link when one exists. No victim name, mobile, email,
     * card number, CVV, SSN or address.
     */
    fun victimWarningText(
        alert: BreachAlert,
        language: WarningLanguage = WarningLanguage.ENGLISH
    ): String {
        val labels = dataTypeLabels(alert)
        val country = countryLabel(countryCode(alert))
        val date = publishedDate(alert)
        // v2.8: the warning asserted a confirmed breach ("My data
        // has been breached") even for an unverified ransomware-group
        // claim or an HIBP breach HIBP has not verified. The safety
        // advice stays, but the message now says plainly that the
        // breach is not confirmed yet, in the chosen language.
        // v2.9: the headline and the words to say to the bank are
        // softened the same way (a victim must not tell their bank
        // "my data has been breached" on a mere claim), Advisory
        // reports get their note too, and HIBP malware/stealer-log
        // data says it is not one company's breach. Safety advice
        // is unchanged in every case.
        val unconfirmed = isUnconfirmed(alert)
        val kindNote = when (alert.hibpKind) {
            "malware" -> when (language) {
                WarningLanguage.ENGLISH ->
                    "NOTE: This data was collected by malware and listed " +
                        "by Have I Been Pwned; it is not a breach of this " +
                        "company. If you used this password anywhere, " +
                        "change it and turn on two-factor authentication."
                WarningLanguage.ROMAN_URDU ->
                    "NOTE: Ye data malware ke zariye chori hua aur Have " +
                        "I Been Pwned ne list kiya hai; ye is company ka " +
                        "breach nahi hai. Agar ye password kahin istemal " +
                        "kiya hai to badal dein aur two-factor " +
                        "authentication on kar dein."
                WarningLanguage.URDU ->
                    "نوٹ: یہ ڈیٹا میل ویئر کے ذریعے چوری ہوا اور Have I " +
                        "Been Pwned نے درج کیا ہے؛ یہ اس کمپنی کی بریچ نہیں " +
                        "ہے۔ اگر یہ پاس ورڈ کہیں استعمال کیا ہے تو بدل دیں " +
                        "اور ٹو فیکٹر تصدیق آن کر دیں۔"
            }
            "stealer-log" -> when (language) {
                WarningLanguage.ENGLISH ->
                    "NOTE: This is a stealer-log collection listed by " +
                        "Have I Been Pwned — passwords stolen from many " +
                        "infected phones and computers, not a breach of " +
                        "one company. Change reused passwords and turn " +
                        "on two-factor authentication."
                WarningLanguage.ROMAN_URDU ->
                    "NOTE: Ye Have I Been Pwned ki stealer-log " +
                        "collection hai — bohat se mutasira " +
                        "phone/computer se chori shuda passwords, kisi ek " +
                        "company ka breach nahi. Dobara istemal shuda " +
                        "passwords badal dein aur two-factor " +
                        "authentication on kar dein."
                WarningLanguage.URDU ->
                    "نوٹ: یہ Have I Been Pwned کی اسٹیلر لاگ کلیکشن ہے — " +
                        "بہت سے متاثرہ فون/کمپیوٹر سے چوری شدہ پاس ورڈز، کسی " +
                        "ایک کمپنی کی بریچ نہیں۔ دوبارہ استعمال شدہ پاس ورڈز " +
                        "بدل دیں اور ٹو فیکٹر تصدیق آن کر دیں۔"
            }
            else -> null
        }
        val unverifiedNote = when (verificationLabel(alert)) {
            "Ransomware Claim" -> when (language) {
                WarningLanguage.ENGLISH ->
                    "NOTE: This is an unverified ransomware-group claim; " +
                        "the company has not confirmed a breach yet. Stay " +
                        "alert as a precaution, but verify before assuming " +
                        "your data was taken."
                WarningLanguage.ROMAN_URDU ->
                    "NOTE: Ye ek ghair-tasdeeq-shuda ransomware group ka " +
                        "dawa hai; company ne abhi breach ki tasdeeq nahi " +
                        "ki. Ehtiyat ke tor par hoshiyar rahen, lekin ye " +
                        "na samjhen ke aap ka data chori ho gaya hai jab " +
                        "tak tasdeeq na ho."
                WarningLanguage.URDU ->
                    "نوٹ: یہ ایک غیر تصدیق شدہ رینسم ویئر گروپ کا دعویٰ ہے؛ " +
                        "کمپنی نے ابھی بریچ کی تصدیق نہیں کی۔ احتیاط کے طور پر " +
                        "ہوشیار رہیں، لیکن تصدیق سے پہلے یہ نہ سمجھیں کہ آپ " +
                        "کا ڈیٹا چوری ہو گیا ہے۔"
            }
            "Unverified (HIBP)" -> when (language) {
                WarningLanguage.ENGLISH ->
                    "NOTE: Have I Been Pwned lists this breach but has " +
                        "not verified it yet. Stay alert as a precaution."
                WarningLanguage.ROMAN_URDU ->
                    "NOTE: Have I Been Pwned ne ye breach list kiya hai " +
                        "lekin abhi is ki tasdeeq nahi ki. Ehtiyat ke tor " +
                        "par hoshiyar rahen."
                WarningLanguage.URDU ->
                    "نوٹ: Have I Been Pwned نے یہ بریچ درج کیا ہے لیکن " +
                        "ابھی اس کی تصدیق نہیں کی۔ احتیاط کے طور پر ہوشیار رہیں۔"
            }
            "Advisory" -> when (language) {
                WarningLanguage.ENGLISH ->
                    "NOTE: This is a news/advisory report, not an " +
                        "official filing. Verify it at the public source " +
                        "link before assuming your data was taken."
                WarningLanguage.ROMAN_URDU ->
                    "NOTE: Ye ek khabar/advisory report hai, koi sarkari " +
                        "filing nahi. Ye samajhnay se pehle ke aap ka data " +
                        "chori hua hai, public source link par tasdeeq " +
                        "kar lein."
                WarningLanguage.URDU ->
                    "نوٹ: یہ ایک خبر/ایڈوائزری رپورٹ ہے، کوئی سرکاری " +
                        "فائلنگ نہیں۔ یہ سمجھنے سے پہلے کہ آپ کا ڈیٹا چوری " +
                        "ہوا ہے، عوامی ماخذ کے لنک پر تصدیق کر لیں۔"
            }
            else -> null
        }
        val lines = when (language) {
            WarningLanguage.ENGLISH -> mutableListOf(
                if (unconfirmed) {
                    "WARNING: Possible data breach — not confirmed yet"
                } else {
                    "WARNING: Data breach alert"
                },
                "Company / source: ${alert.title} (${alert.source})",
                "Country: $country",
                "Date reported: $date",
                "Data that may be exposed: " +
                    if (labels.isEmpty()) "Not confirmed in the source report"
                    else labels.joinToString(", "),
                "",
                "If you are a customer of this company, scammers may call, SMS or email you pretending to be the bank or the company. Never share your OTP, PIN, CVV or full card number with anyone — your bank will never ask for them.",
                "",
                "Call your bank yourself on the number printed on your card and say:",
                if (unconfirmed) {
                    "\"A possible data breach involving my details has " +
                        "been reported but not confirmed yet. Please check " +
                        "my recent transactions for any unknown charge, " +
                        "and tell me if my card should be blocked and " +
                        "reissued.\""
                } else {
                    "\"My data has been breached. Please block my card, " +
                        "issue a new one, and check my recent transactions " +
                        "for any unknown charge.\""
                },
                "",
                "Also change reused passwords and turn on two-factor authentication."
            ).apply {
                addAll(warningSourceLines(
                    alert,
                    "Exact public source link (verbatim)",
                    "Public source link (source homepage; exact report page not available)"
                ))
                add("Shared via Breach Watch. This warning contains breach metadata only, no personal data.")
            }
            WarningLanguage.ROMAN_URDU -> mutableListOf(
                if (unconfirmed) {
                    "KHABARDAR: Mumkina data breach — abhi tasdeeq nahi hui"
                } else {
                    "KHABARDAR: Data breach alert"
                },
                "Company / source: ${alert.title} (${alert.source})",
                if (isCountryNotStated(alert)) "Mulk: darj nahi"
                else "Mulk: $country",
                "Report ki tareekh: $date",
                "Jo data leak ho sakta hai: " +
                    if (labels.isEmpty()) "Source report mein tasdeeq nahi"
                    else labels.joinToString(", "),
                "",
                "Agar aap is company ke customer hain to thag (scammer) bank ya company ban kar call, SMS ya email kar sakte hain. Apna OTP, PIN, CVV ya poora card number kisi ko kabhi na dein — bank bhi ye kabhi nahi mangta.",
                "",
                "Apne card par chhape number par khud bank ko call karke ye kahen:",
                if (unconfirmed) {
                    "\"Meri tafseel se mutaliq ek mumkina data breach ki " +
                        "report aayi hai lekin abhi tasdeeq nahi hui. " +
                        "Barah-e-karam meri recent transactions check karke " +
                        "batayein ke koi unknown charge to nahi, aur " +
                        "batayein ke kya mera card block karke naya dena " +
                        "chahiye.\""
                } else {
                    "\"Mera data breach ho gaya hai. Mera card block " +
                        "karke naya card dein, aur recent transactions " +
                        "check karke batayein ke koi unknown charge to " +
                        "nahi.\""
                },
                "",
                "Jo password dobara istemal kiya hai wo badal dein aur two-factor authentication on kar dein."
            ).apply {
                addAll(warningSourceLines(
                    alert,
                    "Exact public source link (verbatim)",
                    "Public source link (source homepage; exact report page mojood nahi)"
                ))
                add("Breach Watch ke zariye bheja gaya. Is paighaam mein sirf breach ki maloomat (metadata) hain, kisi ka zaati data nahi.")
            }
            WarningLanguage.URDU -> mutableListOf(
                if (unconfirmed) {
                    "خبردار: ممکنہ ڈیٹا بریچ — ابھی تصدیق نہیں ہوئی"
                } else {
                    "خبردار: ڈیٹا بریچ الرٹ"
                },
                "کمپنی / ماخذ: ${alert.title} (${alert.source})",
                "ملک: ${urduCountryLabel(countryCode(alert))}",
                "رپورٹ کی تاریخ: $date",
                "جو ڈیٹا لیک ہو سکتا ہے: " +
                    if (labels.isEmpty()) "ماخذ رپورٹ میں تصدیق نہیں"
                    else labels.joinToString(", "),
                "",
                "اگر آپ اس کمپنی کے گاہک ہیں تو دھوکے باز بینک یا کمپنی بن کر کال، ایس ایم ایس یا ای میل کر سکتے ہیں۔ اپنا OTP، PIN، CVV یا مکمل کارڈ نمبر کسی کو کبھی نہ دیں — بینک بھی یہ کبھی نہیں مانگتا۔",
                "",
                "اپنے کارڈ پر چھپے نمبر پر خود بینک کو کال کر کے یہ کہیں:",
                if (unconfirmed) {
                    "\"میری تفصیل سے متعلق ایک ممکنہ ڈیٹا بریچ کی رپورٹ " +
                        "آئی ہے لیکن ابھی تصدیق نہیں ہوئی۔ براہ کرم میری " +
                        "حالیہ لین دین چیک کر کے بتائیں کہ کوئی نامعلوم " +
                        "چارج تو نہیں، اور بتائیں کہ کیا میرا کارڈ بلاک کر " +
                        "کے نیا دینا چاہیے۔\""
                } else {
                    "\"میرا ڈیٹا بریچ ہو گیا ہے۔ میرا کارڈ بلاک کر کے نیا " +
                        "کارڈ دیں، اور حالیہ لین دین چیک کر کے بتائیں کہ " +
                        "کوئی نامعلوم چارج تو نہیں۔\""
                },
                "",
                "جو پاس ورڈ دوبارہ استعمال کیا ہے وہ بدل دیں اور ٹو فیکٹر تصدیق (2FA) آن کر دیں۔"
            ).apply {
                addAll(warningSourceLines(
                    alert,
                    "اصل عوامی ماخذ کا لنک (Exact public source link)",
                    "عوامی ماخذ کا لنک (ماخذ کا ہوم پیج؛ اصل رپورٹ صفحہ موجود نہیں)"
                ))
                add("بریچ واچ کے ذریعے بھیجا گیا۔ اس پیغام میں صرف بریچ کی معلومات ہیں، کسی کا ذاتی ڈیٹا نہیں۔")
            }
        }
        // Kind note first, then the unverified/advisory note; both
        // travel when both apply, neither cancels the other.
        if (unverifiedNote != null) lines.add(1, unverifiedNote)
        if (kindNote != null) lines.add(1, kindNote)
        return lines.joinToString("\n")
    }

    /** True when the alert was published/detected within the last 24 hours. */
    fun isNew24h(
        alert: BreachAlert,
        nowMs: Long = System.currentTimeMillis()
    ): Boolean {
        val published = parseInstant(alert.publishedAt) ?: return false
        val ageMs = nowMs - published.toEpochMilli()
        return ageMs in 0..(24L * 60L * 60L * 1000L)
    }

    private fun parseInstant(raw: String): Instant? {
        val text = raw.trim()
        if (text.isEmpty()) return null
        try { return Instant.parse(text) } catch (_: Exception) { }
        try { return OffsetDateTime.parse(text).toInstant() } catch (_: Exception) { }
        return try {
            LocalDate.parse(text.take(10))
                .atStartOfDay(java.time.ZoneOffset.UTC).toInstant()
        } catch (_: Exception) { null }
    }

    /**
     * Verification status derived from the feed source only:
     * HIBP-verified / official sources are Verified, an HIBP breach
     * HIBP itself has not verified says so (v2.7 — until v2.6 every
     * HIBP alert was labelled Verified), Ransomware.live entries are
     * unverified Ransomware Claims, everything else is an Advisory.
     * Older feeds without hibp_verified keep the previous label; the
     * backend repairs the field from the HIBP catalog each run.
     */
    fun verificationLabel(alert: BreachAlert): String {
        val source = alert.source.lowercase()
        val host = try { URI(alert.url).host?.lowercase() ?: "" } catch (_: Exception) { "" }
        return when {
            // v3.1 share-truth: a future SEC company disclosure
            // must never become "Verified" via the .gov host rule —
            // it is the company's own filing, not regulator proof.
            alert.verificationTier.equals("SEC Company Disclosure", true) ->
                "SEC Company Disclosure"
            alert.verificationTier.equals("CISA KEV", true) -> "CISA KEV"
            alert.verificationTier.equals("Official US Filing", true) ->
                "Official US Filing"
            alert.hibpVerified == false ||
                alert.verificationTier.equals("Unverified (HIBP)", true) ->
                "Unverified (HIBP)"
            "have i been pwned" in source || host.endsWith("haveibeenpwned.com") ||
                host.endsWith(".gov.pk") || host.endsWith(".gov") ||
                host.endsWith("oag.my.site.com") -> "Verified"
            "ransomware" in source || host.endsWith("ransomware.live") ->
                "Ransomware Claim"
            else -> "Advisory"
        }
    }

    fun isRansomware(alert: BreachAlert): Boolean =
        verificationLabel(alert) == "Ransomware Claim"

    fun isCredentialsOrPii(alert: BreachAlert): Boolean {
        val labels = dataTypeLabels(alert).joinToString(" ").lowercase()
        return listOf(
            "password", "credentials", "email", "phone", "address", "name", "ssn",
            // v2.7: friendly label is "Dates of birth exposed"
            // (plural); "date of birth" never matched it.
            "government id", "passport", "driver", "birth"
        ).any { it in labels }
    }

    /**
     * Deterministic local Immediate Actions playbook, mapped from exposed
     * data classes / alert category. No external API calls, metadata only.
     */
    fun immediateActions(alert: BreachAlert): List<String> {
        val labels = dataTypeLabels(alert).joinToString(" ").lowercase()
        val actions = mutableListOf<String>()
        if (isUs(alert)) {
            if (isCisaKev(alert)) {
                actions += "Patch the affected vendor/product before the CISA due date in the alert."
                actions += "Isolate exposed services until patched; check for signs of exploitation."
                actions += "Follow CISA required action and vendor mitigation guidance."
            }
            if (isPaymentCard(alert)) {
                actions += "Freeze or replace the compromised card and audit recent statements."
                actions += "Dispute unknown charges promptly; check bank zero-liability / Reg E dispute window."
            }
            if (isSsnIdentity(alert)) {
                actions += "Place free credit freezes at Equifax, Experian and TransUnion."
                actions += "Set a fraud alert and follow FTC guidance at IdentityTheft.gov."
            }
            if (isHipaaMedical(alert)) {
                actions += "Review Explanation of Benefits (EOB) statements for medical identity fraud."
                actions += "Monitor your insurer portal and dispute services you did not receive."
            }
            if (actions.isNotEmpty()) return actions.distinct().take(4)
        }
        if (listOf("card", "bank", "payment", "financial").any { it in labels }) {
            actions += "Call your bank on the number printed on your card: block and reissue the card."
            actions += "Check recent transactions and dispute any unknown charge immediately."
            actions += "Turn on transaction alerts and lower online/card-not-present limits."
        }
        if ("password" in labels || "credentials" in labels) {
            actions += "Change this password everywhere it was reused, starting with email and banking."
            actions += "Turn on two-factor authentication / passkeys on important accounts."
            actions += "Sign out other sessions and review account recovery settings."
        }
        if (listOf("ssn", "government id", "passport", "driver", "address", "phone", "email", "name")
                .any { it in labels }
        ) {
            actions += "Expect phishing calls/SMS/emails impersonating this company or your bank."
            actions += "Never share OTPs, PINs, CNIC or full card details with any caller."
            actions += "Watch for accounts opened in your name; report misuse to your bank and NCCIA."
        }
        if (isRansomware(alert)) {
            actions += "Treat this as an unverified claim until the vendor confirms it publicly."
            actions += "If you are a customer/vendor, ask the company what data was affected."
            actions += "Preserve the public source link and report pack for the authority."
        }
        if (actions.isEmpty()) {
            actions += "Treat unexpected calls, SMS and emails with caution; never share OTPs."
            actions += "Monitor bank statements and important accounts for unusual activity."
            actions += "Open the public source report to confirm which data was exposed."
        }
        return actions.distinct().take(4)
    }

    /**
     * Clean plain-text security brief for clipboard sharing. Metadata
     * labels only; the only link included is the exact public reporting
     * source link, never a leak-file or dark-web link.
     */
    fun copyAdvisoryText(
        alert: BreachAlert,
        related: List<BreachAlert> = emptyList()
    ): String {
        val labels = dataTypeLabels(alert)
        val lines = mutableListOf(
            "SECURITY ADVISORY — Breach Watch",
            "Title: ${alert.title}",
            "Severity: ${displaySeverity(alert)}",
            "Status: ${verificationLabel(alert)}"
        )
        // v2.9: the copy advisory carried a Status line but no
        // caution and labelled every link "Source link:", so a
        // homepage/listing link and an unverified claim read like
        // an exact confirmed report — the share-text truth the
        // report pack got in v2.8, now in every share text.
        sectorReportLine(alert)?.let { lines += it }
        cautionLine(alert)?.let { lines += it }
        hibpKindLine(alert)?.let { lines += it }
        lines += "Country: ${usStateLabel(alert)}"
        lines += when (verificationLabel(alert)) {
            "Ransomware Claim" ->
                "Exposed data (claimed, not confirmed): " +
                    if (labels.isEmpty()) "Not confirmed in source report"
                    else labels.joinToString(", ")
            "Advisory" ->
                "Exposed data (as reported): " +
                    if (labels.isEmpty()) "Not confirmed in source report"
                    else labels.joinToString(", ")
            else ->
                "Exposed data: " +
                    if (labels.isEmpty()) "Not confirmed in source report"
                    else labels.joinToString(", ")
        }
        lines += if (isHhs(alert)) {
            "Submission date (HHS portal): " +
                (hhsSubmissionLine(alert) ?: publishedDate(alert))
        } else {
            "Date: ${publishedDate(alert)}"
        }
        headlineCountLabel(alert)?.let { lines += it }
        lines += "Source: ${alert.source}"
        val sourceUrl = safeSourceUrl(alert)
        when {
            sourceUrl != null && isExactSourceLink(alert) ->
                lines += "Exact public source link (verbatim): $sourceUrl"
            sourceUrl != null -> {
                lines += "Public source link (verbatim): $sourceUrl"
                lines += "Note: this opens the source homepage/listing " +
                    "page; an exact per-report public page is not " +
                    "available for this alert."
            }
            else ->
                lines += "Exact public source link: not included (the " +
                    "available link was not a verified public report). " +
                    "Source: ${alert.source}."
        }
        affectedLabel(alert)?.let { lines += "Affected: $it" }
        lines += ""
        lines += "Recommended Immediate Actions:"
        immediateActions(alert).forEachIndexed { i, action ->
            lines += "${i + 1}. $action"
        }
        lines += ""
        if (related.isNotEmpty()) {
            lines += ""
            lines += "Related official notices: ${related.size} " +
                "(counts use different scopes and are not added together)"
            related.forEach { other ->
                lines += "- ${other.source} · " +
                    "${displaySeverity(other)} · " +
                    (affectedLabel(other) ?: "count not stated")
            }
        }
        lines += "Shared via Breach Watch. Metadata only, no personal data values."
        return lines.joinToString("\n")
    }

    // ---- v3.1 CISA due date / feed age / share caption ----

    /** Days until CISA due date (negative = overdue), or null. */
    fun cisaDueDays(
        alert: BreachAlert,
        today: LocalDate = LocalDate.now()
    ): Long? {
        if (alert.cisaDueDate.isBlank()) return null
        return try {
            ChronoUnit.DAYS.between(today, LocalDate.parse(alert.cisaDueDate))
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Card badge (v3.1): overdue red, due today, amber 1-3 days,
     * nothing beyond — most KEV entries are due within a week and
     * a badge on every card would mean nothing. Severity never
     * changes with the due date.
     */
    fun cisaDueBadge(
        alert: BreachAlert,
        today: LocalDate = LocalDate.now()
    ): String? {
        val days = cisaDueDays(alert, today) ?: return null
        return when {
            days < 0 -> "OVERDUE ${-days}d"
            days == 0L -> "Due today"
            days <= 3 -> "Due in ${days}d"
            else -> null
        }
    }

    fun cisaDueLabel(
        alert: BreachAlert,
        today: LocalDate = LocalDate.now()
    ): String? {
        val days = cisaDueDays(alert, today) ?: return null
        return when {
            days < 0 -> "overdue by ${-days} day${if (days == -1L) "" else "s"}"
            days == 0L -> "due today"
            days == 1L -> "in 1 day"
            else -> "in $days days"
        }
    }

    fun isCisaDueSoonOrOverdue(
        alert: BreachAlert,
        today: LocalDate = LocalDate.now()
    ): Boolean = cisaDueDays(alert, today)?.let { it <= 3 } == true

    enum class FeedAgeLevel { FRESH, AMBER, RED, UNKNOWN }

    /**
     * Feed-age line (v3.1): amber past 3h, red past 12h. The
     * hourly GitHub schedule can run late; the line says so
     * plainly instead of letting old data look fresh.
     */
    fun feedAge(
        updatedAt: String,
        nowMs: Long = System.currentTimeMillis()
    ): Pair<FeedAgeLevel, String?> {
        val published = parseInstant(updatedAt)
            ?: return FeedAgeLevel.UNKNOWN to null
        val ageMs = nowMs - published.toEpochMilli()
        if (ageMs < 0) return FeedAgeLevel.FRESH to null
        val hours = ageMs / (60L * 60L * 1000L)
        val ageText = when {
            hours < 1 -> "under 1h ago"
            hours < 48 -> "${hours}h ago"
            else -> "${hours / 24}d ${hours % 24}h ago"
        }
        return when {
            ageMs > 12L * 60 * 60 * 1000 -> FeedAgeLevel.RED to
                "Feed updated $ageText — this data may be stale. " +
                "GitHub schedule kabhi late hota hai."
            ageMs > 3L * 60 * 60 * 1000 -> FeedAgeLevel.AMBER to
                "Feed updated $ageText — GitHub schedule kabhi " +
                "late hota hai."
            else -> FeedAgeLevel.FRESH to "Feed updated $ageText."
        }
    }

    enum class HealthLevel { RED, AMBER, MUTED }

    /**
     * Stale-source warning (v2.1, pure since v3.2.3 wave tests):
     * skipped/offline never warn; blank last success is red;
     * unreadable time amber; amber past 48h, red past 7 days.
     * Exactly 48h is still fresh.
     */
    fun staleWarning(
        h: SourceHealth, nowMs: Long
    ): Pair<String, HealthLevel>? {
        if (h.status == "skipped" || h.status == "offline") {
            return null
        }
        if (h.lastSuccessAt.isBlank()) {
            return "⚠ STALE · no successful run recorded yet" to
                HealthLevel.RED
        }
        val successMs = try {
            Instant.parse(h.lastSuccessAt).toEpochMilli()
        } catch (_: Exception) {
            return "⚠ STALE · last success time unreadable: " +
                h.lastSuccessAt to HealthLevel.AMBER
        }
        val ageMs = nowMs - successMs
        val staleAfterMs = 48L * 60 * 60 * 1000
        if (ageMs <= staleAfterMs) return null
        val ageHours = ageMs / (60 * 60 * 1000)
        val ageText = if (ageHours >= 48) {
            "${ageHours / 24}d ${ageHours % 24}h ago"
        } else {
            "${ageHours}h ago"
        }
        val level = if (ageMs > 7L * 24 * 60 * 60 * 1000) {
            HealthLevel.RED
        } else {
            HealthLevel.AMBER
        }
        return "⚠ STALE · last success $ageText (over 48h)" to level
    }

    /**
     * Newest-record line (v2.9, pure since v3.2.3): amber only,
     * fast sources past 14d, slow official filings past 60d, and
     * only while the source itself reports ok — an error status
     * never paints the newest line amber.
     */
    fun newestRecordLine(
        h: SourceHealth, nowMs: Long
    ): Pair<String, HealthLevel>? {
        if (h.newestRecordAt.isBlank()) return null
        val ms = try {
            Instant.parse(h.newestRecordAt).toEpochMilli()
        } catch (_: Exception) {
            return null
        }
        val ageDays = maxOf(
            0L, (nowMs - ms) / (24L * 60 * 60 * 1000)
        )
        val slow = h.source in setOf(
            "HHS OCR HIPAA Breach Portal", "Texas Attorney General",
            "California Attorney General", "Maine Attorney General"
        )
        val limitDays = if (slow) 60L else 14L
        val date = h.newestRecordAt.take(10)
        return if (ageDays > limitDays && h.status == "ok") {
            "⚠ Newest record: $date (${ageDays}d old) — no new " +
                "records in ${ageDays}d" to HealthLevel.AMBER
        } else {
            "Newest record: $date (${ageDays}d old)" to
                HealthLevel.MUTED
        }
    }

    /** Short caution strip for the share-card image (v3.1). */
    fun cautionStrip(alert: BreachAlert): String? = when {
        alert.hibpKind == "malware" || alert.hibpKind == "stealer-log" ->
            "Not a breach of one company"
        verificationLabel(alert) == "Ransomware Claim" ->
            "Unverified claim — not confirmed by the company"
        verificationLabel(alert) == "Unverified (HIBP)" ->
            "Listed by HIBP — not verified yet"
        verificationLabel(alert) == "Advisory" ->
            "News/advisory report — not an official filing"
        verificationLabel(alert) == "SEC Company Disclosure" ->
            "Company-disclosed incident — not regulator-verified"
        else -> null
    }

    /**
     * Share-card caption (v3.1 share-truth batch): full caution
     * line, scoped affected pill, exact-vs-listing link truth —
     * the caption used to say only "Source: <url>" so a homepage
     * link read exactly like an exact report link.
     */
    fun shareCaption(
        alert: BreachAlert,
        relatedCount: Int = 0
    ): String {
        val labels = dataTypeLabels(alert)
        val displaySeverity = displaySeverity(alert)
        return buildString {
            append(
                when (verificationLabel(alert)) {
                    "Ransomware Claim" ->
                        "⚠️ $displaySeverity unverified claim: ${alert.title}"
                    "SEC Company Disclosure" ->
                        "⚠️ $displaySeverity company-disclosed " +
                            "incident (SEC 8-K): ${alert.title}"
                    else -> if (isUnconfirmed(alert)) {
                        "⚠️ $displaySeverity possible breach " +
                            "(not confirmed): ${alert.title}"
                    } else {
                        "⚠️ $displaySeverity data breach: ${alert.title}"
                    }
                }
            )
            append("\n${usStateLabel(alert)}")
            affectedPill(alert)?.let { append(" · $it") }
            append(" · ${verificationLabel(alert)}")
            append(" · ${publishedDate(alert)}")
            // Caption sector (v3.2.3): stated only, caption stays
            // short; not-stated lives in report pack + detail.
            sectorValue(alert).takeIf { it.isNotEmpty() }
                ?.let { append(" · Sector: $it") }
            cautionLine(alert)?.let { append("\n$it") }
            hibpKindLine(alert)?.let { append("\n$it") }
            if (labels.isNotEmpty()) {
                val exposedLabel = when {
                    verificationLabel(alert) == "Ransomware Claim" ->
                        "Claimed exposed"
                    isUnconfirmed(alert) -> "Reported exposed"
                    else -> "Exposed"
                }
                append("\n$exposedLabel: ${labels.joinToString(", ")}")
            }
            if (alert.cisaDueDate.isNotBlank()) {
                append("\nCISA due date: ${alert.cisaDueDate} — " +
                    "required action at the exact source link.")
            }
            if (alert.source.contains("California", true) &&
                affectedCount(alert) == null
            ) {
                append(
                    if (alert.caDetailStatus == "checked") {
                        "\nCount not stated in notice " +
                            "(sample notice checked)."
                    } else {
                        "\nCount not stated in public list."
                    }
                )
            }
            if (relatedCount > 0) {
                append("\nRelated official notices: $relatedCount " +
                    "(counts use different scopes and are not " +
                    "added together)")
            }
            append("\nNever share your OTP, PIN, CVV or full card number.")
            safeSourceUrl(alert)?.let { url ->
                if (isExactSourceLink(alert)) {
                    append("\nExact public source link (verbatim): $url")
                } else {
                    append("\nPublic source link (verbatim): $url")
                    append("\nNote: this opens the source " +
                        "homepage/listing page; an exact per-report " +
                        "public page is not available for this alert.")
                }
            }
            append("\nShared via Breach Watch")
        }
    }
}
