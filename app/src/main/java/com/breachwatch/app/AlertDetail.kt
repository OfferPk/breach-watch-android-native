package com.breachwatch.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bookmark
import androidx.compose.material.icons.filled.BookmarkBorder
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
import com.breachwatch.app.data.ReportHistoryStore
import com.breachwatch.app.share.AlertCardSharer

/**
 * Alert detail sheet (v1.9): tapping any alert card — Feed, Card Breach
 * or Saved — opens everything about that alert in one place: severity and
 * why it is critical, country/state, dates, affected count, data-type
 * labels, source name with its exact public link (or an honest
 * homepage/listing label), verification badge, the Immediate Actions
 * playbook, and every action together (Open Source, Victim Warning with
 * language picker, Report Pack, Share Card, Copy Advisory,
 * Bookmark/Save, Reviewed). Metadata labels only, as everywhere in the
 * app; card actions keep working exactly as before.
 */

// ---- Shared alert actions (used by the cards and the detail sheet) ----

fun openAlertSource(context: Context, alert: BreachAlert) {
    BreachMetadata.safeSourceUrl(alert)?.let { safeUrl ->
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(safeUrl)))
    }
}

fun shareVictimWarning(
    context: Context,
    alert: BreachAlert,
    language: BreachMetadata.WarningLanguage
) {
    val share = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, "Warning: data breach at ${alert.title}")
        putExtra(Intent.EXTRA_TEXT, BreachMetadata.victimWarningText(alert, language))
    }
    context.startActivity(Intent.createChooser(share, "Share victim warning"))
}

fun shareReportPack(context: Context, alert: BreachAlert) {
    // Keep an on-device record of this report-pack share; add who it was
    // sent to later in Watchlist > Report History, or delete it there.
    ReportHistoryStore.recordReportPack(context, alert)
    val share = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, "Breach Watch report pack: ${alert.title}")
        putExtra(Intent.EXTRA_TEXT, BreachMetadata.shareReportText(alert))
    }
    context.startActivity(Intent.createChooser(share, "Share report pack"))
}

fun copyAdvisory(context: Context, alert: BreachAlert) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE)
        as ClipboardManager
    clipboard.setPrimaryClip(
        ClipData.newPlainText("Breach Watch advisory", BreachMetadata.copyAdvisoryText(alert))
    )
    Toast.makeText(context, "Advisory copied", Toast.LENGTH_SHORT).show()
}

/** Language picker for the victim warning (English / Roman Urdu / Urdu). */
@Composable
fun VictimWarningLanguagePicker(alert: BreachAlert, onDismiss: () -> Unit) {
    val context = LocalContext.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Victim warning language") },
        text = {
            Column {
                Text(
                    "Choose the language for the warning message:",
                    color = Color(0xFF94A3B8), fontSize = 13.sp
                )
                BreachMetadata.WarningLanguage.values().forEach { language ->
                    TextButton(onClick = {
                        onDismiss()
                        shareVictimWarning(context, alert, language)
                    }) {
                        Text(language.label, fontSize = 16.sp)
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun DetailBadge(text: String, color: Color) {
    Box(
        Modifier.background(color.copy(alpha = 0.2f), RoundedCornerShape(20.dp))
            .padding(horizontal = 8.dp, vertical = 2.dp)
    ) {
        Text(text, color = color, fontSize = 11.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth()) {
        Text(
            label, color = Color(0xFF94A3B8), fontSize = 13.sp,
            modifier = Modifier.width(130.dp)
        )
        Text(value, color = Color.White, fontSize = 13.sp, modifier = Modifier.weight(1f))
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AlertDetailSheet(
    alert: BreachAlert,
    reviewed: Boolean,
    onReviewedChange: (Boolean) -> Unit,
    saved: Boolean,
    onSavedChange: (Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var showLanguagePicker by remember(alert.id) { mutableStateOf(false) }
    val displaySeverity = BreachMetadata.displaySeverity(alert)
    val badgeColor = when (displaySeverity) {
        "CRITICAL", "HIGH" -> Color(0xFFEF4444)
        "MEDIUM" -> Color(0xFFF59E0B)
        else -> Color(0xFF22C55E)
    }
    val verification = BreachMetadata.verificationLabel(alert)
    val verificationColor = when (verification) {
        "Verified", "Official US Filing" -> Color(0xFF22C55E)
        "CISA KEV" -> Color(0xFF7DD3FC)
        "Ransomware Claim", "Unverified (HIBP)" -> Color(0xFFF59E0B)
        else -> Color(0xFF38BDF8)
    }
    val labels = BreachMetadata.dataTypeLabels(alert)
    val sourceUrl = BreachMetadata.safeSourceUrl(alert)
    val criticalReasons = BreachMetadata.criticalReasons(alert)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = Color(0xFF111827)
    ) {
        Column(
            Modifier.fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                DetailBadge(displaySeverity, badgeColor)
                Spacer(Modifier.width(8.dp))
                DetailBadge(verification, verificationColor)
                if (BreachMetadata.isNew24h(alert)) {
                    Spacer(Modifier.width(8.dp))
                    Box(
                        Modifier.background(Color(0xFFEF4444), RoundedCornerShape(20.dp))
                            .padding(horizontal = 8.dp, vertical = 2.dp)
                    ) {
                        Text(
                            "NEW", color = Color.White,
                            fontSize = 11.sp, fontWeight = FontWeight.Bold
                        )
                    }
                }
                Spacer(Modifier.weight(1f))
                IconButton(onClick = onDismiss) {
                    Icon(
                        Icons.Default.Close, contentDescription = "Close details",
                        tint = Color(0xFF94A3B8)
                    )
                }
            }
            Text(
                alert.title, color = Color.White,
                fontWeight = FontWeight.Bold, fontSize = 19.sp
            )
            if (alert.summary.isNotBlank()) {
                Text(alert.summary, color = Color(0xFFCBD5E1), fontSize = 14.sp)
            }
            if (criticalReasons.isNotEmpty()) {
                Text(
                    (if (displaySeverity == "CRITICAL") "Why critical: "
                    else "Why this is high risk: ") +
                        criticalReasons.joinToString("; "),
                    color = Color(0xFFFCA5A5), fontSize = 13.sp
                )
            }
            HorizontalDivider(color = Color(0xFF1E293B))
            DetailRow(
                "Country / state",
                if (BreachMetadata.isUs(alert)) {
                    "${BreachMetadata.countryLabel(BreachMetadata.countryCode(alert))} · " +
                        BreachMetadata.usStateLabel(alert)
                } else {
                    BreachMetadata.countryLabel(BreachMetadata.countryCode(alert))
                }
            )
            DetailRow("Reported", BreachMetadata.publishedDate(alert))
            DetailRow("Breach date", BreachMetadata.breachDate(alert))
            DetailRow(
                "Affected",
                BreachMetadata.affectedLabel(alert) ?: "Not listed in the source report"
            )
            DetailRow("Source", alert.source)
            if (alert.sourceType.isNotBlank()) {
                DetailRow("Source type", alert.sourceType)
            }
            DetailRow("Verification", verification)
            if (alert.ransomwareKnown != null) {
                DetailRow(
                    "Ransomware use",
                    if (alert.ransomwareKnown) {
                        "Known ransomware campaign use (stated by CISA)"
                    } else {
                        "Not stated as known by CISA"
                    }
                )
            }
            if (alert.hibpVerified != null) {
                DetailRow(
                    "HIBP verification",
                    if (alert.hibpVerified) {
                        "Verified by Have I Been Pwned"
                    } else {
                        "Not verified by Have I Been Pwned — treat with caution"
                    }
                )
            }
            when (alert.hibpKind) {
                "malware" -> DetailRow(
                    "HIBP type",
                    "Malware-collected data (not a company breach)"
                )
                "stealer-log" -> DetailRow(
                    "HIBP type",
                    "Stealer-log collection (not one company's breach)"
                )
            }
            if (sourceUrl != null) {
                DetailRow(
                    "Source link",
                    if (BreachMetadata.isExactSourceLink(alert)) {
                        "Exact public report"
                    } else {
                        "Source homepage / listing (exact report page not available)"
                    }
                )
                Text(sourceUrl, color = Color(0xFF7DD3FC), fontSize = 12.sp)
            } else {
                DetailRow(
                    "Source link",
                    "Not shown: not a verified public report"
                )
            }
            Text(
                "Exposed data types (labels only)",
                color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 14.sp
            )
            if (labels.isEmpty()) {
                Text(
                    if (BreachMetadata.isRansomware(alert)) {
                        "Ransomware claim — exposed data types are not " +
                            "confirmed by an official filing."
                    } else {
                        "Data types not confirmed in the source report."
                    },
                    color = Color(0xFF94A3B8), fontSize = 13.sp
                )
            } else {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    labels.forEach { label ->
                        Box(
                            Modifier.background(Color(0xFF1E293B), RoundedCornerShape(20.dp))
                                .padding(horizontal = 8.dp, vertical = 3.dp)
                        ) {
                            Text(label, color = Color(0xFFE2E8F0), fontSize = 12.sp)
                        }
                    }
                }
            }
            Text(BreachMetadata.safetyAdvice(alert), color = Color(0xFFCBD5E1), fontSize = 13.sp)
            HorizontalDivider(color = Color(0xFF1E293B))
            Text(
                "Immediate Actions",
                color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 15.sp
            )
            BreachMetadata.immediateActions(alert).forEach { action ->
                Text(
                    "• $action", color = Color(0xFFCBD5E1), fontSize = 13.sp,
                    modifier = Modifier.padding(start = 8.dp)
                )
            }
            HorizontalDivider(color = Color(0xFF1E293B))
            Text(
                "Actions", color = Color.White,
                fontWeight = FontWeight.SemiBold, fontSize = 15.sp
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (sourceUrl != null) {
                    Button(onClick = { openAlertSource(context, alert) }) {
                        Text(
                            if (BreachMetadata.isExactSourceLink(alert)) {
                                "Open Source (exact report)"
                            } else {
                                "Open Source (homepage)"
                            }
                        )
                    }
                }
                Button(onClick = { showLanguagePicker = true }) {
                    Text("Victim Warning")
                }
                OutlinedButton(onClick = { shareReportPack(context, alert) }) {
                    Text("Report Pack")
                }
                OutlinedButton(onClick = { AlertCardSharer.shareAlertCard(context, alert) }) {
                    Text("Share Card")
                }
                OutlinedButton(onClick = { copyAdvisory(context, alert) }) {
                    Text("Copy Advisory")
                }
                OutlinedButton(onClick = { onSavedChange(!saved) }) {
                    Icon(
                        if (saved) Icons.Default.Bookmark else Icons.Default.BookmarkBorder,
                        contentDescription = null,
                        tint = Color(0xFFFBBF24),
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(if (saved) "Saved ✓ (tap to remove)" else "Bookmark / Save")
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = reviewed, onCheckedChange = onReviewedChange)
                Text(
                    if (reviewed) "Reviewed ✓" else "Mark reviewed",
                    color = if (reviewed) Color(0xFF94A3B8) else Color.White,
                    fontSize = 14.sp
                )
            }
            Text(
                "Victim warning is a ready public message with words to say to " +
                    "the bank, in English, Roman Urdu or Urdu. Report pack is " +
                    "metadata, source link and safety advice for NCCIA or the " +
                    "bank/company; sharing it adds a record in Watchlist > " +
                    "Report History. Neither contains personal data values — " +
                    "labels and counts only.",
                color = Color.Gray, fontSize = 12.sp
            )
        }
    }
    if (showLanguagePicker) {
        VictimWarningLanguagePicker(alert) { showLanguagePicker = false }
    }
}
