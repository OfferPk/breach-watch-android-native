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
import com.breachwatch.app.ui.theme.BreachWatchTokens
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
import com.breachwatch.app.data.IncidentGrouping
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

fun shareReportPack(
    context: Context,
    alert: BreachAlert,
    related: List<BreachAlert> = emptyList()
) {
    // Keep an on-device record of this report-pack share; add who it was
    // sent to later in Watchlist > Report History, or delete it there.
    ReportHistoryStore.recordReportPack(context, alert)
    val share = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, "Breach Watch report pack: ${alert.title}")
        putExtra(Intent.EXTRA_TEXT, BreachMetadata.shareReportText(alert, related))
    }
    context.startActivity(Intent.createChooser(share, "Share report pack"))
}

fun copyAdvisory(
    context: Context,
    alert: BreachAlert,
    related: List<BreachAlert> = emptyList()
) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE)
        as ClipboardManager
    clipboard.setPrimaryClip(
        ClipData.newPlainText("Breach Watch advisory", BreachMetadata.copyAdvisoryText(alert, related))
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
                    color = BreachWatchTokens.Muted, fontSize = 13.sp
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
            label, color = BreachWatchTokens.Muted, fontSize = 13.sp,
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
    onDismiss: () -> Unit,
    related: List<BreachAlert> = emptyList(),
    possibleReports: List<BreachAlert> = emptyList(),
    possibleFilings: List<BreachAlert> = emptyList()
) {
    val context = LocalContext.current
    var showLanguagePicker by remember(alert.id) { mutableStateOf(false) }
    val displaySeverity = BreachMetadata.displaySeverity(alert)
    val badgeColor = when (displaySeverity) {
        "CRITICAL", "HIGH" -> BreachWatchTokens.Critical
        "MEDIUM" -> BreachWatchTokens.Warning
        else -> BreachWatchTokens.Ok
    }
    val verification = BreachMetadata.verificationLabel(alert)
    val verificationColor = when (verification) {
        "Verified", "Official US Filing" -> BreachWatchTokens.Ok
        "CISA KEV" -> BreachWatchTokens.InfoSoft
        "Ransomware Claim", "Unverified (HIBP)" -> BreachWatchTokens.Warning
        else -> BreachWatchTokens.Primary
    }
    val labels = BreachMetadata.dataTypeLabels(alert)
    val sourceUrl = BreachMetadata.safeSourceUrl(alert)
    val criticalReasons = BreachMetadata.criticalReasons(alert)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = BreachWatchTokens.Surface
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
                        Modifier.background(BreachWatchTokens.Critical, RoundedCornerShape(20.dp))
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
                        tint = BreachWatchTokens.Muted
                    )
                }
            }
            Text(
                alert.title, color = Color.White,
                fontWeight = FontWeight.Bold, fontSize = 19.sp
            )
            if (alert.summary.isNotBlank()) {
                Text(alert.summary, color = BreachWatchTokens.OnSurfaceVariant, fontSize = 14.sp)
            }
            if (criticalReasons.isNotEmpty()) {
                Text(
                    (if (displaySeverity == "CRITICAL") "Why critical: "
                    else "Why this is high risk: ") +
                        criticalReasons.joinToString("; "),
                    color = BreachWatchTokens.CriticalSoft, fontSize = 13.sp
                )
            }
            HorizontalDivider(color = BreachWatchTokens.SurfaceVariant)
            DetailRow(
                "Country / state",
                if (BreachMetadata.isUs(alert)) {
                    "${BreachMetadata.countryLabel(BreachMetadata.countryCode(alert))} · " +
                        BreachMetadata.usStateLabel(alert)
                } else {
                    BreachMetadata.countryLabel(BreachMetadata.countryCode(alert))
                }
            )
            // v3.2: HHS date is the portal submission date, with
            // its age; breach date stays "not stated" for HHS.
            if (BreachMetadata.isHhs(alert)) {
                DetailRow(
                    "Submission date (HHS portal)",
                    BreachMetadata.hhsSubmissionLine(alert)
                        ?: BreachMetadata.publishedDate(alert)
                )
            } else {
                DetailRow("Reported", BreachMetadata.publishedDate(alert))
            }
            DetailRow("Breach date", BreachMetadata.breachDate(alert))
            DetailRow(
                "Affected",
                BreachMetadata.affectedLabel(alert) ?: "Not listed in the source report"
            )
            BreachMetadata.headlineCountLabel(alert)?.let { headline ->
                DetailRow("Headline count", headline)
            }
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
            if (alert.cisaDueDate.isNotBlank()) {
                DetailRow(
                    "CISA due date",
                    alert.cisaDueDate +
                        (BreachMetadata.cisaDueLabel(alert)
                            ?.let { " ($it)" } ?: "")
                )
            }
            BreachMetadata.cisaDueBadge(alert)?.let { badge ->
                DetailRow("Due badge", badge)
            }
            if (alert.cisaRequiredAction.isNotBlank()) {
                DetailRow(
                    "Required action",
                    alert.cisaRequiredAction +
                        if (alert.cisaRequiredAction.endsWith("…")) {
                            " (full text at the exact source link)"
                        } else ""
                )
            }
            if (alert.cisaVendor.isNotBlank() ||
                alert.cisaProduct.isNotBlank()
            ) {
                DetailRow(
                    "Vendor / product",
                    listOf(alert.cisaVendor, alert.cisaProduct)
                        .filter { it.isNotBlank() }.joinToString(" · ")
                )
            }
            if (alert.caDetailStatus == "checked") {
                DetailRow(
                    "CA notice detail",
                    if (alert.caNoticeCount != null) {
                        "Checked — count/types as stated in the sample notice"
                    } else {
                        "Checked — sample notice does not state count/categories"
                    }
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
                Text(sourceUrl, color = BreachWatchTokens.InfoSoft, fontSize = 12.sp)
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
                    color = BreachWatchTokens.Muted, fontSize = 13.sp
                )
            } else {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    labels.forEach { label ->
                        Box(
                            Modifier.background(BreachWatchTokens.SurfaceVariant, RoundedCornerShape(20.dp))
                                .padding(horizontal = 8.dp, vertical = 3.dp)
                        ) {
                            Text(label, color = BreachWatchTokens.Heading, fontSize = 12.sp)
                        }
                    }
                }
            }
            Text(BreachMetadata.safetyAdvice(alert), color = BreachWatchTokens.OnSurfaceVariant, fontSize = 13.sp)
            HorizontalDivider(color = BreachWatchTokens.SurfaceVariant)
            Text(
                "Immediate Actions",
                color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 15.sp
            )
            BreachMetadata.immediateActions(alert).forEach { action ->
                Text(
                    "• $action", color = BreachWatchTokens.OnSurfaceVariant, fontSize = 13.sp,
                    modifier = Modifier.padding(start = 8.dp)
                )
            }
            if (related.isNotEmpty()) {
                HorizontalDivider(color = BreachWatchTokens.SurfaceVariant)
                Text(
                    "Related official notices",
                    color = Color.White, fontWeight = FontWeight.SemiBold,
                    fontSize = 15.sp
                )
                Text(
                    "Grouped by entity name from the official notices; " +
                        "the sources do not state a shared incident ID. " +
                        "Each notice stands on its own — counts use " +
                        "different scopes and are not added together.",
                    color = BreachWatchTokens.Muted, fontSize = 12.sp
                )
                related.forEach { other ->
                    Text(
                        IncidentGrouping.noticeLine(other),
                        color = BreachWatchTokens.Heading, fontSize = 13.sp
                    )
                    BreachMetadata.safeSourceUrl(other)?.let { url ->
                        Text(
                            (if (BreachMetadata.isExactSourceLink(other)) {
                                "Exact public source link: "
                            } else {
                                "Public source link (listing): "
                            }) + url,
                            color = BreachWatchTokens.InfoSoft, fontSize = 12.sp
                        )
                    }
                }
            }
            if (possibleReports.isNotEmpty() || possibleFilings.isNotEmpty()) {
                HorizontalDivider(color = BreachWatchTokens.SurfaceVariant)
                possibleReports.forEach { other ->
                    Text(
                        "Possible related report (not confirmed same " +
                            "incident): ${other.title} — ${other.source}, " +
                            BreachMetadata.publishedDate(other),
                        color = BreachWatchTokens.WarningSoft, fontSize = 13.sp
                    )
                    BreachMetadata.safeSourceUrl(other)?.let { url ->
                        Text(url, color = BreachWatchTokens.InfoSoft, fontSize = 12.sp)
                    }
                }
                possibleFilings.forEach { other ->
                    Text(
                        "Possible related official filing: ${other.title} " +
                            "— ${other.source}",
                        color = BreachWatchTokens.WarningSoft, fontSize = 13.sp
                    )
                    BreachMetadata.safeSourceUrl(other)?.let { url ->
                        Text(url, color = BreachWatchTokens.InfoSoft, fontSize = 12.sp)
                    }
                }
            }
            HorizontalDivider(color = BreachWatchTokens.SurfaceVariant)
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
                OutlinedButton(onClick = { shareReportPack(context, alert, related) }) {
                    Text("Report Pack")
                }
                OutlinedButton(onClick = { AlertCardSharer.shareAlertCard(context, alert, related.size) }) {
                    Text("Share Card")
                }
                OutlinedButton(onClick = { copyAdvisory(context, alert, related) }) {
                    Text("Copy Advisory")
                }
                OutlinedButton(onClick = { onSavedChange(!saved) }) {
                    Icon(
                        if (saved) Icons.Default.Bookmark else Icons.Default.BookmarkBorder,
                        contentDescription = null,
                        tint = BreachWatchTokens.WarningSoft,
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
                    color = if (reviewed) BreachWatchTokens.Muted else Color.White,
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

/**
 * Group detail sheet (v3.1): every notice of one incident in its
 * own section; tapping a notice opens that notice's full detail
 * (per-notice actions). No merged group share/report pack.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GroupDetailSheet(
    group: IncidentGrouping.Group,
    reviewedIds: Set<String>,
    onReviewedChange: (BreachAlert, Boolean) -> Unit,
    savedIds: Set<String>,
    onSavedChange: (BreachAlert, Boolean) -> Unit,
    onDismiss: () -> Unit,
    possibleReports: List<BreachAlert> = emptyList()
) {
    var selected by remember(group.key) { mutableStateOf<BreachAlert?>(null) }
    val current = selected
    if (current != null) {
        AlertDetailSheet(
            alert = current,
            reviewed = current.id in reviewedIds,
            onReviewedChange = { onReviewedChange(current, it) },
            saved = current.id in savedIds,
            onSavedChange = { onSavedChange(current, it) },
            onDismiss = { selected = null },
            related = group.notices.filter { it.id != current.id },
            possibleReports = possibleReports
        )
        return
    }
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = BreachWatchTokens.Surface
    ) {
        Column(
            Modifier.fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                DetailBadge(
                    group.severity,
                    when (group.severity) {
                        "CRITICAL", "HIGH" -> BreachWatchTokens.Critical
                        "MEDIUM" -> BreachWatchTokens.Warning
                        else -> BreachWatchTokens.Ok
                    }
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    "Highest notice severity · ${group.notices.size} official notices",
                    color = BreachWatchTokens.Muted, fontSize = 12.sp
                )
                Spacer(Modifier.weight(1f))
                IconButton(onClick = onDismiss) {
                    Icon(
                        Icons.Default.Close,
                        contentDescription = "Close details",
                        tint = BreachWatchTokens.Muted
                    )
                }
            }
            Text(
                group.displayName, color = Color.White,
                fontWeight = FontWeight.Bold, fontSize = 19.sp
            )
            if (group.disagrees) {
                Text(
                    "Notices differ in severity/count — each official notice below stands on its own.",
                    color = BreachWatchTokens.WarningSoft, fontSize = 13.sp
                )
            }
            Text(
                "Grouped by entity name from the official notices; the sources do not state a shared incident ID. Counts use different scopes and are not added together.",
                color = BreachWatchTokens.Muted, fontSize = 12.sp
            )
            group.notices.forEach { notice ->
                HorizontalDivider(color = BreachWatchTokens.SurfaceVariant)
                Text(
                    IncidentGrouping.noticeLine(notice),
                    color = Color.White, fontWeight = FontWeight.SemiBold,
                    fontSize = 14.sp
                )
                BreachMetadata.cautionLine(notice)?.let {
                    Text(it, color = BreachWatchTokens.WarningSoft, fontSize = 12.sp)
                }
                Text(
                    "Data types: " + BreachMetadata.dataTypeLabels(notice)
                        .ifEmpty { listOf("not confirmed") }
                        .joinToString(", "),
                    color = BreachWatchTokens.OnSurfaceVariant, fontSize = 13.sp
                )
                BreachMetadata.safeSourceUrl(notice)?.let { url ->
                    Text(
                        (if (BreachMetadata.isExactSourceLink(notice)) {
                            "Exact public source link: "
                        } else {
                            "Public source link (listing): "
                        }) + url,
                        color = BreachWatchTokens.InfoSoft, fontSize = 12.sp
                    )
                }
                OutlinedButton(onClick = { selected = notice }) {
                    Text("Open this notice and actions")
                }
            }
            if (possibleReports.isNotEmpty()) {
                HorizontalDivider(color = BreachWatchTokens.SurfaceVariant)
                possibleReports.forEach { other ->
                    Text(
                        "Possible related report (not confirmed same incident): ${other.title} — ${other.source}, " +
                            BreachMetadata.publishedDate(other),
                        color = BreachWatchTokens.WarningSoft, fontSize = 13.sp
                    )
                }
            }
            val top = group.notices.first()
            HorizontalDivider(color = BreachWatchTokens.SurfaceVariant)
            Text(
                "Immediate Actions (from the ${IncidentGrouping.shortSource(top)} notice)",
                color = Color.White, fontWeight = FontWeight.SemiBold,
                fontSize = 15.sp
            )
            BreachMetadata.immediateActions(top).forEach { action ->
                Text(
                    "• $action", color = BreachWatchTokens.OnSurfaceVariant, fontSize = 13.sp,
                    modifier = Modifier.padding(start = 8.dp)
                )
            }
        }
    }
}

/** CISA same-product cluster sheet (v3.1): each CVE separate. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CisaClusterSheet(
    cluster: IncidentGrouping.CisaCluster,
    reviewedIds: Set<String>,
    onReviewedChange: (BreachAlert, Boolean) -> Unit,
    savedIds: Set<String>,
    onSavedChange: (BreachAlert, Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    var selected by remember(cluster.name) { mutableStateOf<BreachAlert?>(null) }
    val current = selected
    if (current != null) {
        AlertDetailSheet(
            alert = current,
            reviewed = current.id in reviewedIds,
            onReviewedChange = { onReviewedChange(current, it) },
            saved = current.id in savedIds,
            onSavedChange = { onSavedChange(current, it) },
            onDismiss = { selected = null }
        )
        return
    }
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = BreachWatchTokens.Surface
    ) {
        Column(
            Modifier.fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                cluster.name, color = Color.White,
                fontWeight = FontWeight.Bold, fontSize = 19.sp
            )
            Text(
                "${cluster.entries.size} KEV entries" +
                    (cluster.earliestDue?.let { " · earliest due $it" } ?: "") +
                    " · ${cluster.overdueCount(java.time.LocalDate.now())} overdue",
                color = BreachWatchTokens.Muted, fontSize = 13.sp
            )
            cluster.entries.forEach { entry ->
                HorizontalDivider(color = BreachWatchTokens.SurfaceVariant)
                Text(
                    entry.title, color = Color.White,
                    fontWeight = FontWeight.SemiBold, fontSize = 14.sp
                )
                Text(
                    "Added ${BreachMetadata.publishedDate(entry)}" +
                        (if (entry.cisaDueDate.isNotBlank()) {
                            " · Due ${entry.cisaDueDate}"
                        } else "") +
                        (BreachMetadata.cisaDueBadge(entry)?.let { " · $it" } ?: "") +
                        " · Ransomware use: " +
                        if (entry.ransomwareKnown == true) {
                            "Known (stated by CISA)"
                        } else {
                            "Not stated as known by CISA"
                        },
                    color = BreachWatchTokens.OnSurfaceVariant, fontSize = 13.sp
                )
                BreachMetadata.safeSourceUrl(entry)?.let { url ->
                    Text(
                        "Exact public source link: $url",
                        color = BreachWatchTokens.InfoSoft, fontSize = 12.sp
                    )
                }
                OutlinedButton(onClick = { selected = entry }) {
                    Text("Open this CVE and actions")
                }
            }
        }
    }
}
