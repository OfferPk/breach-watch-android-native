package com.breachwatch.app.tools

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.time.Instant
import com.breachwatch.app.ui.theme.BreachWatchTokens
import com.breachwatch.app.ui.theme.LocalBreachColors

/**
 * Link Scanner screen + RDAP age lookup (v3.2 safety batch).
 * Pure verdict logic lives in [LinkScanLogic]; this file only
 * fetches domain age. The suspicious link itself is never
 * fetched and RDAP receives only the registrable domain —
 * never the full URL, path or query.
 */
object LinkScanner {

    fun extractFirstUrl(text: String?): String? =
        LinkScanLogic.extractFirstUrl(text)

    fun scan(rawInput: String): LinkScanResult =
        LinkScanLogic.analyze(rawInput) { domain ->
            rdapAgeDays(domain)
        }

    private fun rdapAgeDays(domain: String): Long? {
        return try {
            val conn = (URL("https://rdap.org/domain/$domain")
                .openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 8000
                readTimeout = 8000
                setRequestProperty("Accept", "application/rdap+json")
                setRequestProperty("User-Agent", "BreachWatchAndroid/3.2")
            }
            if (conn.responseCode != 200) return null
            val obj = JSONObject(
                conn.inputStream.bufferedReader().use { it.readText() }
            )
            val events = obj.optJSONArray("events") ?: return null
            for (i in 0 until events.length()) {
                val e = events.getJSONObject(i)
                if (e.optString("eventAction") == "registration") {
                    val ms = Instant.parse(e.getString("eventDate"))
                        .toEpochMilli()
                    // A future registration date (clock/registry
                    // oddity) is unknown age, never negative days.
                    val days =
                        (System.currentTimeMillis() - ms) / 86_400_000L
                    return days.takeIf { it >= 0 }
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
    // Race guard (v3.2): every scan/input change bumps the
    // generation; a late answer for an old link is dropped
    // instead of landing on the new input.
    var generation by remember { mutableStateOf(0) }
    val scope = rememberCoroutineScope()

    fun runScan(text: String) {
        if (text.isBlank()) return
        val mine = ++generation
        scanning = true
        result = null
        scope.launch {
            val scanned = withContext(Dispatchers.IO) {
                LinkScanner.scan(text)
            }
            if (mine == generation) {
                result = scanned
                scanning = false
            }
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
        Text(
            "Link Scanner · لنک جانچ",
            style = MaterialTheme.typography.titleLarge
        )
        Text(
            "Paste a suspicious link, or share one from " +
                "WhatsApp/SMS/Chrome to Breach Watch. The link " +
                "itself is never opened; only the domain name " +
                "is sent to RDAP to check its age.",
            color = BreachWatchTokens.Muted
        )
        OutlinedTextField(
            value = input,
            onValueChange = {
                input = it
                generation++
                scanning = false
                result = null
            },
            label = { Text("Link to check") },
            singleLine = false,
            modifier = Modifier.fillMaxWidth()
        )
        Button(
            enabled = input.isNotBlank() && !scanning,
            onClick = { runScan(input) },
            modifier = Modifier.heightIn(min = 48.dp)
        ) {
            Text(if (scanning) "Scanning..." else "Scan link")
        }
        if (scanning) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }
        result?.let { r ->
            val color = when {
                r.verdict == LinkScanLogic.VERDICT_HIGH ->
                    LocalBreachColors.current.linkRiskText
                r.verdict == LinkScanLogic.VERDICT_CAUTION ||
                    r.incomplete ->
                    LocalBreachColors.current.linkCautionText
                else -> BreachWatchTokens.Muted
            }
            val urduLine = when {
                r.verdict == LinkScanLogic.VERDICT_HIGH ->
                    "اس لنک میں خطرے کے نشان ملے ہیں۔ اسے مت کھولیں۔"
                r.verdict == LinkScanLogic.VERDICT_INCOMPLETE ->
                    "یہ لنک درست نہیں لگتا۔ اسے مت کھولیں۔"
                r.verdict == LinkScanLogic.VERDICT_CAUTION ->
                    "احتیاط کریں۔ اس لنک پر پاس ورڈ، او ٹی پی یا " +
                        "کارڈ کی تفصیل کبھی نہ دیں۔"
                else ->
                    "کوئی خطرے کا نشان نہیں ملا۔ یہ حفاظت کی " +
                        "ضمانت نہیں ہے۔"
            }
            Surface(
                color = BreachWatchTokens.Surface,
                shape = MaterialTheme.shapes.medium,
                modifier = Modifier.semantics {
                    liveRegion = LiveRegionMode.Polite
                }
            ) {
                Column(
                    Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        r.verdict, color = color,
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(urduLine, color = BreachWatchTokens.OnSurface)
                    if (r.incomplete) {
                        Text(
                            "CHECK INCOMPLETE · جانچ ادھوری ہے۔ " +
                                "Some part could not be verified, " +
                                "so this is not a clean pass.",
                            color = BreachWatchTokens.Warning
                        )
                    }
                    if (r.registrableDomain.isNotEmpty()) {
                        Text(
                            "Real domain: ${r.registrableDomain}",
                            color = BreachWatchTokens.OnSurface,
                            style = MaterialTheme.typography.titleSmall
                        )
                    }
                    if (r.domain.isNotEmpty() &&
                        r.domain != r.registrableDomain
                    ) {
                        Text(
                            "Full host: ${r.domain}",
                            color = BreachWatchTokens.OnSurfaceVariant
                        )
                    }
                    if (r.decodedDomain.isNotEmpty()) {
                        Text(
                            "Decoded domain: ${r.decodedDomain}",
                            color = BreachWatchTokens.OnSurfaceVariant
                        )
                    }
                    Text(
                        "Protocol: ${r.protocol}",
                        color = BreachWatchTokens.OnSurfaceVariant
                    )
                    Text(
                        "Domain age: " + (r.domainAgeDays?.let {
                            "about $it days"
                        } ?: "could not be verified"),
                        color = BreachWatchTokens.OnSurfaceVariant
                    )
                }
            }
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(r.checks) { check ->
                    Surface(
                        color = BreachWatchTokens.Surface,
                        shape = MaterialTheme.shapes.medium
                    ) {
                        Column(Modifier.padding(12.dp)) {
                            // Neutral marks, never a green tick:
                            // "no sign found" is not a guarantee.
                            val mark = when {
                                check.unknown -> "? "
                                check.flagged -> "⚠ "
                                else -> "— "
                            }
                            Text(
                                mark + check.label,
                                color = if (check.flagged ||
                                    check.unknown
                                ) {
                                    BreachWatchTokens.Warning
                                } else {
                                    BreachWatchTokens.Muted
                                }
                            )
                            Text(check.detail, color = BreachWatchTokens.OnSurfaceVariant)
                        }
                    }
                }
                item {
                    Text(
                        "Never enter OTP, CNIC, or card details on " +
                            "a link someone sent you. Open the " +
                            "official app or type the official " +
                            "website yourself.\n" +
                            "کسی کے بھیجے ہوئے لنک پر او ٹی پی، " +
                            "شناختی کارڈ نمبر یا کارڈ کی تفصیل " +
                            "کبھی نہ دیں۔ اصل ایپ خود کھولیں یا " +
                            "اصل ویب سائٹ خود لکھیں۔",
                        color = BreachWatchTokens.Warning
                    )
                }
            }
        }
    }
}
