package com.breachwatch.app.tools

import java.net.IDN
import java.net.URI

/**
 * Pure Link Scan logic (v3.2 tools safety batch).
 *
 * The old scanner could call a link "SAFE" when it could not
 * even parse it, and when the RDAP domain-age lookup failed —
 * "we do not know" was reported as "it is safe". That word is
 * gone. A result is now HIGH RISK / CAUTION / NO RISK SIGN
 * FOUND, plus a separate incomplete flag (parse failure, RDAP
 * failure, hidden shortener destination, ambiguous shape) that
 * is never shown green. The link itself is never fetched; the
 * caller supplies a domain-age lookup that receives only the
 * registrable domain.
 */
data class LinkCheck(
    val label: String,
    val flagged: Boolean,
    val detail: String,
    /** True when this check could not be completed. */
    val unknown: Boolean = false
)

data class LinkScanResult(
    val verdict: String,
    val domain: String,
    val protocol: String,
    val domainAgeDays: Long?,
    val checks: List<LinkCheck>,
    /** Jaanch adhuri: some part could not be verified. */
    val incomplete: Boolean = false,
    /** Registrable domain (the part that decides the site). */
    val registrableDomain: String = "",
    /** Decoded punycode host, when the host used xn-- labels. */
    val decodedDomain: String = "",
    /** How many links the pasted text contained. */
    val linkCount: Int = 1
)

object LinkScanLogic {

    const val VERDICT_HIGH = "HIGH RISK"
    const val VERDICT_CAUTION = "CAUTION"
    const val VERDICT_NONE = "NO RISK SIGN FOUND"
    const val VERDICT_INCOMPLETE = "CHECK INCOMPLETE"

    private val SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy",
        "is.gd", "tiny.cc", "ow.ly", "buff.ly", "rebrand.ly",
        "s.id", "shorturl.at", "goo.gl", "bit.do", "migre.me",
        "short.io", "trib.al", "lnkd.in", "qr.ae", "v.gd"
    )
    private val RISKY_TLDS = setOf(
        "xyz", "top", "click", "tk", "zip", "mov", "gq", "ml",
        "cf", "ga", "work", "live", "buzz", "rest", "quest"
    )
    private val BAIT_WORDS = setOf(
        "bank", "login", "verify", "easypaisa", "jazzcash",
        "nadra", "update", "wallet", "otp", "prize", "claim",
        "secure", "account", "support", "password", "signin",
        "refund", "bonus", "free", "gift", "confirm"
    )
    private val DANGEROUS_SCHEMES = setOf(
        "javascript", "data", "intent", "file", "vbscript",
        "blob", "about"
    )
    // Small built-in public-suffix list (no online fetch): the
    // registrable domain is one label left of these, so RDAP
    // age is never the hosting suffix's age.
    private val PUBLIC_SUFFIXES = setOf(
        "co.uk", "org.uk", "com.pk", "org.pk", "net.pk",
        "github.io", "blogspot.com", "workers.dev",
        "netlify.app", "vercel.app", "pages.dev", "web.app",
        "firebaseapp.com", "appspot.com", "co.in", "com.au",
        "com.br", "com.cn", "co.jp", "co.kr", "com.mx",
        "com.tr", "com.sa", "com.ae", "co.za", "com.ng"
    )
    private val URL_REGEX =
        Regex("""https?://[^\s<>"']+""", RegexOption.IGNORE_CASE)
    private val BARE_DOMAIN_REGEX = Regex(
        """(?<![\w@.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>"']*)?""",
        RegexOption.IGNORE_CASE
    )

    fun extractUrls(text: String?): List<String> {
        if (text.isNullOrBlank()) return emptyList()
        val withScheme = URL_REGEX.findAll(text)
            .map { trimTrailingPunctuation(it.value) }
            .filter { it.isNotBlank() }.toList()
        if (withScheme.isNotEmpty()) return withScheme
        return BARE_DOMAIN_REGEX.findAll(text)
            .map { trimTrailingPunctuation(it.value) }
            .filter { it.isNotBlank() }.toList()
    }

    fun extractFirstUrl(text: String?): String? =
        extractUrls(text).firstOrNull()

    private fun trimTrailingPunctuation(url: String): String =
        url.trimEnd('.', ',', ')', ']', '!', '?', ';', ':', '"', '\'')

    /** Registrable domain using the built-in suffix list. */
    fun registrableDomain(host: String): String {
        val clean = host.trim().lowercase().trimEnd('.')
        val parts = clean.split(".").filter { it.isNotEmpty() }
        if (parts.size <= 2) return clean
        val lastTwo = parts.takeLast(2).joinToString(".")
        return if (lastTwo in PUBLIC_SUFFIXES) {
            parts.takeLast(3).joinToString(".")
        } else {
            lastTwo
        }
    }

    /**
     * Analyse one pasted text. [ageDays] is called at most once,
     * with the registrable domain only, and only for a parsed
     * named host; null means the age could not be verified.
     */
    fun analyze(
        rawInput: String,
        ageDays: (String) -> Long?
    ): LinkScanResult {
        val urls = extractUrls(rawInput)
        val trimmed = rawInput.trim()
        val input = if (trimmed.startsWith("//") ||
            Regex("""^[a-zA-Z][a-zA-Z0-9+.-]*://""")
                .containsMatchIn(trimmed)
        ) {
            // A written scheme (ftp:, http:, ...) is scanned
            // as written, never upgraded to assumed https.
            trimmed.substringBefore(' ').substringBefore('\n')
        } else {
            urls.firstOrNull() ?: trimmed
        }
        val linkCount = maxOf(urls.size, 1)
        val checks = mutableListOf<LinkCheck>()
        var score = 0
        var incomplete = false

        fun add(
            label: String, flagged: Boolean, detail: String,
            weight: Int, unknown: Boolean = false
        ) {
            checks.add(LinkCheck(label, flagged, detail, unknown))
            if (flagged) score += weight
            if (unknown) incomplete = true
        }

        if (urls.size > 1) {
            add(
                "More than one link", true,
                "The text contains ${urls.size} links. Only the " +
                    "first was checked; check the others separately.",
                0, unknown = true
            )
        }

        // Dangerous schemes are never scanned as ordinary links.
        val schemeMatch = Regex("""^([a-zA-Z][a-zA-Z0-9+.-]*):""")
            .find(input.trim())
        val rawScheme = schemeMatch?.groupValues?.get(1)?.lowercase()
        if (rawScheme != null && rawScheme in DANGEROUS_SCHEMES) {
            add(
                "Dangerous link type", true,
                "This is a $rawScheme: link, not a normal website " +
                    "link. Do not open it.",
                3
            )
            return LinkScanResult(
                verdict = VERDICT_HIGH, domain = "", protocol = rawScheme,
                domainAgeDays = null, checks = checks,
                incomplete = true, linkCount = linkCount
            )
        }

        val schemeRelative = input.startsWith("//")
        val assumedHttps = !input.contains("://")
        val withScheme = when {
            schemeRelative -> "https:$input"
            assumedHttps -> "https://$input"
            else -> input
        }
        val ambiguous = withScheme.any {
            it == '\\' || it.code < 0x20 || it == ' '
        }
        val uri = try { URI(withScheme) } catch (_: Exception) { null }
        val host = (uri?.host ?: "").lowercase().trimEnd('.')
        val protocol = (uri?.scheme ?: "").lowercase()

        if (uri == null || host.isEmpty() || ambiguous ||
            host.contains('_')
        ) {
            // The old scanner scored this 0 = SAFE. A link we
            // cannot read is never safe; there is no score.
            add(
                "Link could not be read", true,
                "This link's shape could not be understood, so " +
                    "it was not verified. Do not open it.",
                0, unknown = true
            )
            return LinkScanResult(
                verdict = VERDICT_INCOMPLETE, domain = host,
                protocol = protocol.ifEmpty { "unknown" },
                domainAgeDays = null, checks = checks,
                incomplete = true, linkCount = linkCount
            )
        }

        if (assumedHttps) {
            add(
                "No scheme in link", false,
                if (schemeRelative) {
                    "The link had no scheme; it was checked as " +
                        "https, which is an assumption."
                } else {
                    "No https:// was written; https was assumed " +
                        "for the check."
                },
                0, unknown = schemeRelative
            )
        }

        // IP hosts in every common shape.
        val ipKind = ipHostKind(host)
        val invalidIpShape = host.matches(
            Regex("""\d{1,3}(\.\d{1,3}){3}""")
        ) && ipKind == null
        if (invalidIpShape) {
            add(
                "Link shape is not valid", true,
                "The host looks like an IP address but is not a " +
                    "valid one, so the link was not verified.",
                0, unknown = true
            )
            return LinkScanResult(
                verdict = VERDICT_INCOMPLETE, domain = host,
                protocol = protocol, domainAgeDays = null,
                checks = checks, incomplete = true,
                registrableDomain = host, linkCount = linkCount
            )
        }
        val isIp = ipKind != null
        add(
            "Raw IP address host", isIp,
            when {
                ipKind == "private" ->
                    "Link goes to a private/local IP address " +
                        "($host) — your own network, not a named site."
                isIp -> "Link goes to a bare IP address, not a named site."
                else -> "Host is a domain name."
            },
            3
        )
        add(
            "Not HTTPS", protocol != "https",
            if (protocol != "https") {
                "Protocol is $protocol, traffic is not encrypted. " +
                    "Never enter a password or OTP on this link."
            } else {
                "Link is encrypted (HTTPS). That does not mean " +
                    "the site is genuine."
            },
            2
        )

        val puny = host.contains("xn--")
        val decoded = if (puny) {
            try { IDN.toUnicode(host) } catch (_: Exception) { host }
        } else ""
        add(
            "Punycode lookalike domain", puny,
            if (puny) {
                "Domain uses xn-- encoding. Decoded it reads: " +
                    "$decoded — compare it letter by letter with " +
                    "the real site before trusting it."
            } else "No punycode in domain.",
            1
        )

        val registrable = if (isIp) host else registrableDomain(host)
        val subdomain = host.removeSuffix(registrable)
            .trimEnd('.')
        val subdomainTokens = subdomain.split('.', '-')
            .filter { it.isNotEmpty() }
        val brandInSubdomain = subdomainTokens.any { token ->
            token in BAIT_WORDS || token in setOf(
                "paypal", "google", "microsoft", "apple", "amazon",
                "facebook", "whatsapp", "instagram", "netflix"
            )
        } || subdomain.contains(".com") || subdomain.contains(".net")
        add(
            "Real domain", brandInSubdomain,
            if (brandInSubdomain) {
                "The real site is $registrable. Words before it " +
                    "($subdomain) are decoration and can be faked."
            } else {
                "The real site is $registrable."
            },
            2
        )

        val authority = withScheme.substringAfter("://")
            .substringBefore("/").substringBefore("?").substringBefore("#")
        val atTrick = authority.contains("@")
        val hasCredentials = atTrick &&
            authority.substringBeforeLast("@").contains(":")
        add(
            "@ redirection trick", atTrick,
            when {
                hasCredentials ->
                    "The link carries a username/password before " +
                        "@. The real host is $host, after the @."
                atTrick ->
                    "Everything before @ is ignored by browsers; " +
                        "the real host is $host."
                else -> "No @ trick in host."
            },
            3
        )

        val shortener = SHORTENERS.any {
            host == it || host.endsWith(".$it")
        }
        add(
            "URL shortener", shortener,
            if (shortener) {
                "Short links hide the real destination. The app " +
                    "did not open the destination to check it."
            } else {
                "Not a known shortener. A custom short domain " +
                    "cannot be recognised from the link alone."
            },
            1, unknown = shortener
        )

        // Bait words count only as whole host tokens, never as
        // part of a longer word and never from the path alone.
        val hostTokens = host.split('.', '-').filter { it.isNotEmpty() }
        val bait = hostTokens.filter { it in BAIT_WORDS }.distinct()
        val tld = host.substringAfterLast('.', "")
        val baitOnRiskyTld = bait.isNotEmpty() && tld in RISKY_TLDS
        add(
            "Brand bait words in domain", bait.isNotEmpty(),
            when {
                baitOnRiskyTld ->
                    "Uses ${bait.joinToString()} on .$tld, a " +
                        "common scam pattern."
                bait.isNotEmpty() ->
                    "Domain uses ${bait.joinToString()}. Real " +
                        "services rarely put these words in a " +
                        "separate domain."
                else -> "No brand-bait words in the domain."
            },
            if (baitOnRiskyTld) 3 else 1
        )

        val port = uri.port
        val oddPort = port != -1 &&
            !((protocol == "https" && port == 443) ||
                (protocol == "http" && port == 80))
        if (oddPort) {
            add(
                "Unusual port", true,
                "The link uses port $port, which ordinary " +
                    "websites do not need.",
                1
            )
        }

        val age = if (!isIp) {
            try { ageDays(registrable) } catch (_: Exception) { null }
        } else null
        when {
            isIp -> add(
                "Domain age (RDAP)", false,
                "An IP address has no domain registration age.",
                0, unknown = true
            )
            age == null || age < 0 -> add(
                "Domain age (RDAP)", false,
                "Domain age could not be verified — this check " +
                    "is incomplete, not a pass.",
                0, unknown = true
            )
            age < 30 -> add(
                "Very new domain", true,
                "Domain was registered about $age days ago. " +
                    "New domains need extra care before any " +
                    "payment or OTP.",
                2
            )
            age < 180 -> add(
                "Young domain", true,
                "Domain was registered about $age days ago.",
                1
            )
            else -> add(
                "Domain age", false,
                "Domain was registered about $age days ago. " +
                    "Registration age is not proof the site is genuine.",
                0
            )
        }

        val verdict = when {
            score >= 3 -> VERDICT_HIGH
            score >= 1 -> VERDICT_CAUTION
            else -> VERDICT_NONE
        }
        return LinkScanResult(
            verdict = verdict, domain = host, protocol = protocol,
            domainAgeDays = age?.takeIf { it >= 0 },
            checks = checks, incomplete = incomplete,
            registrableDomain = registrable,
            decodedDomain = decoded, linkCount = linkCount
        )
    }

    /**
     * "public" / "private" for IP-shaped hosts (dotted IPv4,
     * IPv6, single-number, hex/octal and short forms), else null.
     */
    fun ipHostKind(host: String): String? {
        val clean = host.trim().removePrefix("[")
            .removeSuffix("]").lowercase()
        if (clean.contains(':')) {
            // IPv6 literal (URI host may keep the brackets off).
            val private = clean == "::1" || clean.startsWith("fe80:") ||
                clean.startsWith("fc") || clean.startsWith("fd")
            return if (private) "private" else "public"
        }
        val parts = clean.split(".")
        fun partValue(part: String): Long? = when {
            part.startsWith("0x") ->
                part.drop(2).toLongOrNull(16)
            part.length > 1 && part.startsWith("0") &&
                part.all { it.isDigit() } -> part.toLongOrNull(8)
            part.all { it.isDigit() } && part.isNotEmpty() ->
                part.toLongOrNull()
            else -> null
        }
        if (parts.size == 1) {
            val value = partValue(parts[0]) ?: return null
            if (parts[0].all { it.isDigit() } && value < 1000) {
                return null // a bare small number is not an IP claim
            }
            return if (value in 0..0xFFFFFFFFL) "public" else null
        }
        if (parts.size in 2..4 && parts.all { partValue(it) != null }) {
            val values = parts.map { partValue(it)!! }
            val valid = when (parts.size) {
                4 -> values.all { it in 0..255 }
                3 -> values[0] in 0..255 && values[1] in 0..255 &&
                    values[2] in 0..65535
                else -> values[0] in 0..255 && values[1] in 0..16777215
            }
            if (!valid) return null
            val first = values[0]
            val second = values.getOrElse(1) { 0L }
            val private = first == 10L || first == 127L ||
                (first == 192L && second == 168L) ||
                (first == 172L && second in 16..31) ||
                (first == 169L && second == 254L)
            return if (private) "private" else "public"
        }
        return null
    }
}
