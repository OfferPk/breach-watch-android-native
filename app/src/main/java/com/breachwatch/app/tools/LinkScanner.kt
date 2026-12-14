package com.breachwatch.app.tools

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.time.Instant

data class LinkCheck(val label: String, val flagged: Boolean, val detail: String)

data class LinkScanResult(
    val verdict: String,
    val domain: String,
    val protocol: String,
    val domainAgeDays: Long?,
    val checks: List<LinkCheck>
)

object LinkScanner {
    private val SHORTENERS = setOf("bit.ly", "tinyurl.com", "t.co", "cutt.ly")
    private val RISKY_TLDS = setOf("xyz", "top", "click", "tk", "zip")
    private val BAIT_WORDS = listOf("bank", "login", "verify", "easypaisa", "jazzcash", "nadra", "update")
    private val URL_REGEX = Regex("""https?://[^\s<>"']+""", RegexOption.IGNORE_CASE)

    fun extractFirstUrl(text: String?): String? =
        text?.let { URL_REGEX.find(it)?.value?.trimEnd('.', ',', ')', ']') }

    fun scan(rawInput: String): LinkScanResult {
        val input = extractFirstUrl(rawInput) ?: rawInput.trim()
        val withScheme = if (input.contains("://")) input else "https://$input"
        val uri = try { URI(withScheme) } catch (_: Exception) { null }
        val host = (uri?.host ?: "").lowercase()
        val protocol = (uri?.scheme ?: "https").lowercase()
        val checks = mutableListOf<LinkCheck>()
        var score = 0

        fun add(label: String, flagged: Boolean, detail: String, weight: Int) {
            checks.add(LinkCheck(label, flagged, detail))
            if (flagged) score += weight
        }

        val isIp = host.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))
        add("Raw IP address host", isIp, if (isIp) "Link goes to a bare IP, not a named site." else "Host is a domain name.", 3)
        add("Not HTTPS", protocol != "https", if (protocol != "https") "Protocol is $protocol, traffic is not encrypted." else "Protocol is HTTPS.", 2)
        val puny = host.contains("xn--")
        add("Punycode lookalike domain", puny, if (puny) "Domain uses xn-- encoding, often used to fake real brands." else "No punycode in domain.", 3)
        val dots = host.count { it == '.' }
        add("Too many subdomains", dots > 3, "Domain has $dots dots.", 1)
        val atTrick = withScheme.substringBefore("://", "") .isNotEmpty() &&
            withScheme.substringAfter("://").substringBefore("/").contains("@")
        add("@ redirection trick", atTrick, if (atTrick) "Everything before @ is ignored by browsers; real host is after it." else "No @ trick in host.", 3)
        val shortener = SHORTENERS.any { host == it || host.endsWith(".$it") }
        add("URL shortener", shortener, if (shortener) "Short links hide the real destination." else "Not a known shortener.", 1)

        val tld = host.substringAfterLast('.', "")
        val bait = BAIT_WORDS.filter { withScheme.lowercase().contains(it) }
        val baitFlag = bait.isNotEmpty() && tld in RISKY_TLDS
        add(
            "Brand bait on risky TLD", baitFlag,
            if (baitFlag) "Uses ${bait.joinToString()} on .$tld, a common scam pattern."
            else "No brand-bait words on a risky TLD.", 3
        )

        val registrable = registrableDomain(host)
        val ageDays = if (host.isNotEmpty() && !isIp) rdapAgeDays(registrable) else null
        if (ageDays != null) {
            when {
                ageDays < 30 -> add("Very new domain", true, "Domain registered about $ageDays days ago.", 3)
                ageDays < 180 -> add("Young domain", true, "Domain registered about $ageDays days ago.", 1)
                else -> add("Domain age", false, "Domain registered about $ageDays days ago.", 0)
            }
        } else {
            checks.add(LinkCheck("Domain age (RDAP)", false, "Could not fetch registration date; treated as unknown."))
        }

        val verdict = when {
            score >= 3 -> "HIGH RISK"
            score >= 1 -> "CAUTION"
            else -> "SAFE"
        }
        return LinkScanResult(verdict, host.ifEmpty { registrable }, protocol, ageDays, checks)
    }

    private fun registrableDomain(host: String): String {
        val parts = host.split(".").filter { it.isNotEmpty() }
        return if (parts.size <= 2) host else parts.takeLast(2).joinToString(".")
    }

    private fun rdapAgeDays(domain: String): Long? {
        return try {
            val conn = (URL("https://rdap.org/domain/$domain").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 8000
                readTimeout = 8000
                setRequestProperty("Accept", "application/rdap+json")
                setRequestProperty("User-Agent", "BreachWatchAndroid/1.3")
            }
            if (conn.responseCode != 200) return null
            val obj = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
            val events = obj.optJSONArray("events") ?: return null
            for (i in 0 until events.length()) {
                val e = events.getJSONObject(i)
                if (e.optString("eventAction") == "registration") {
                    val ms = Instant.parse(e.getString("eventDate")).toEpochMilli()
                    return (System.currentTimeMillis() - ms) / 86_400_000L
                }
            }
            null
        } catch (_: Exception) {
            null
        }
    }
}

@Composable
fun LinkScannerScreen(sharedUrl: String?, onSharedConsumed: () -> Unit) {
    var input by remember { mutableStateOf("") }
    var scanning by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<LinkScanResult?>(null) }
    val scope = rememberCoroutineScope()

    fun runScan(text: String) {
        if (text.isBlank()) return
        scanning = true
        scope.launch {
            result = withContext(Dispatchers.IO) { LinkScanner.scan(text) }
            scanning = false
        }
    }

    LaunchedEffect(sharedUrl) {
        if (!sharedUrl.isNullOrBlank()) {
            input = sharedUrl
            runScan(sharedUrl)
            onSharedConsumed()
        }
    }

    Column(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Link Scanner", style = MaterialTheme.typography.titleLarge)
        Text(
            "Paste a suspicious link, or share one from WhatsApp/SMS/Chrome to Breach Watch.",
            color = Color(0xFF94A3B8)
        )
        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            label = { Text("Link to check") },
            singleLine = false,
            modifier = Modifier.fillMaxWidth()
        )
        Button(enabled = input.isNotBlank() && !scanning, onClick = { runScan(input) }) {
            Text(if (scanning) "Scanning..." else "Scan link")
        }
        if (scanning) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        result?.let { r ->
            val color = when (r.verdict) {
                "HIGH RISK" -> Color(0xFFEF4444)
                "CAUTION" -> Color(0xFFF59E0B)
                else -> Color(0xFF22C55E)
            }
            Surface(color = Color(0xFF111827), shape = MaterialTheme.shapes.medium) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(r.verdict, color = color, style = MaterialTheme.typography.titleMedium)
                    Text("Domain: ${r.domain}", color = Color.White)
                    Text("Protocol: ${r.protocol}", color = Color(0xFFCBD5E1))
                    Text(
                        "Domain age: " + (r.domainAgeDays?.let { "$it days" } ?: "unknown"),
                        color = Color(0xFFCBD5E1)
                    )
                }
            }
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(r.checks) { check ->
                    Surface(color = Color(0xFF111827), shape = MaterialTheme.shapes.medium) {
                        Column(Modifier.padding(12.dp)) {
                            Text(
                                (if (check.flagged) "⚠ " else "✓ ") + check.label,
                                color = if (check.flagged) Color(0xFFF59E0B) else Color(0xFF22C55E)
                            )
                            Text(check.detail, color = Color(0xFFCBD5E1))
                        }
                    }
                }
                item {
                    Text(
                        "Never enter OTP, CNIC, or card details on a link someone sent you. " +
                            "Open the official app or type the official website yourself.",
                        color = Color(0xFFF59E0B)
                    )
                }
            }
        }
    }
}
