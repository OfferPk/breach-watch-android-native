package com.breachwatch.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Bookmark
import androidx.compose.material.icons.filled.BookmarkBorder
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.breachwatch.app.data.AlertRepository
import com.breachwatch.app.data.BackupManager
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
import com.breachwatch.app.data.CriticalNotificationStore
import com.breachwatch.app.data.FeedQuality
import com.breachwatch.app.data.IncidentGrouping
import com.breachwatch.app.data.ReportHistoryEntry
import com.breachwatch.app.data.ReportHistoryStore
import com.breachwatch.app.data.ReviewedStore
import com.breachwatch.app.data.StaleSourceStore
import com.breachwatch.app.share.AlertCardSharer
import com.breachwatch.app.data.WatchlistStore
import com.breachwatch.app.tools.LinkScanner
import com.breachwatch.app.tools.LinkScannerScreen
import com.breachwatch.app.tools.PasswordCheckScreen
import com.breachwatch.app.update.AppUpdateInfo
import com.breachwatch.app.update.UpdateChecker
import com.breachwatch.app.worker.AlertSyncWorker
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {

    private val requestNotificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    // Set when the app is opened from a critical-breach notification.
    private var openTabRequest by mutableStateOf<Int?>(null)
    private var criticalFilterRequest by mutableStateOf(false)
    private var highlightAlertId by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestNotificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        AlertSyncWorker.schedule(this)
        applyNotificationIntent(intent)

        val sharedUrl = if (intent?.action == Intent.ACTION_SEND) {
            LinkScanner.extractFirstUrl(intent.getStringExtra(Intent.EXTRA_TEXT))
        } else null

        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    background = Color(0xFF0B1120),
                    surface = Color(0xFF111827),
                    primary = Color(0xFF38BDF8)
                )
            ) {
                BreachWatchApp(
                    sharedUrl = sharedUrl,
                    openTabRequest = openTabRequest,
                    criticalFilterRequest = criticalFilterRequest,
                    highlightAlertId = highlightAlertId,
                    onOpenTabHandled = { openTabRequest = null }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        applyNotificationIntent(intent)
    }

    private fun applyNotificationIntent(intent: Intent?) {
        if (intent == null) return
        if (intent.hasExtra(EXTRA_OPEN_TAB)) {
            openTabRequest = intent.getIntExtra(EXTRA_OPEN_TAB, TAB_CARD_BREACH)
            criticalFilterRequest = intent.getBooleanExtra(EXTRA_CRITICAL_FILTER, false)
            highlightAlertId = intent.getStringExtra(EXTRA_ALERT_ID)
        }
    }

    companion object {
        const val EXTRA_OPEN_TAB = "open_tab"
        const val EXTRA_CRITICAL_FILTER = "critical_filter"
        const val EXTRA_ALERT_ID = "alert_id"
        const val TAB_CARD_BREACH = 1
        const val TAB_WATCHLIST = 4
    }
}

private data class Tab(val label: String, val icon: ImageVector)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun BreachWatchApp(
    sharedUrl: String?,
    openTabRequest: Int? = null,
    criticalFilterRequest: Boolean = false,
    highlightAlertId: String? = null,
    onOpenTabHandled: () -> Unit = {}
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val tabs = listOf(
        Tab("Feed", Icons.Default.Notifications),
        Tab("Card Breach", Icons.Default.CreditCard),
        Tab("Link Scan", Icons.Default.Security),
        Tab("Pass Check", Icons.Default.Password),
        Tab("Watchlist", Icons.Default.Tune)
    )
    var selectedTab by remember {
        mutableStateOf(openTabRequest ?: if (sharedUrl != null) 2 else 0)
    }
    LaunchedEffect(openTabRequest) {
        if (openTabRequest != null) {
            selectedTab = openTabRequest
            onOpenTabHandled()
        }
    }
    var pendingSharedUrl by remember { mutableStateOf(sharedUrl) }
    var keywords by remember { mutableStateOf(WatchlistStore.keywords(context)) }
    var availableUpdate by remember { mutableStateOf<AppUpdateInfo?>(null) }
    var refreshSignal by remember { mutableStateOf(0) }

    LaunchedEffect(Unit) {
        if (UpdateChecker.shouldAutoCheck(context)) {
            availableUpdate = withContext(Dispatchers.IO) { UpdateChecker.checkForUpdate(context) }
        }
    }

    // Dismissible update banner state. The check itself runs on launch at
    // most once every 6 hours (UpdateChecker.shouldAutoCheck) and never
    // blocks the UI.
    var dismissedUpdateCode by remember { mutableStateOf<Long?>(null) }

    Scaffold(
        containerColor = Color(0xFF0B1120),
        topBar = {
            TopAppBar(
                title = { Text("Breach Watch", fontWeight = FontWeight.Bold) },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = Color(0xFF111827)),
                actions = {
                    if (selectedTab == 0) {
                        IconButton(onClick = {
                            scope.launch {
                                availableUpdate = withContext(Dispatchers.IO) { UpdateChecker.checkForUpdate(context) }
                            }
                        }) { Icon(Icons.Default.SystemUpdate, contentDescription = "Check Updates") }
                        IconButton(onClick = { refreshSignal++ }) {
                            Icon(Icons.Default.Refresh, contentDescription = "Refresh")
                        }
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar(containerColor = Color(0xFF111827)) {
                tabs.forEachIndexed { index, tab ->
                    NavigationBarItem(
                        selected = selectedTab == index,
                        onClick = { selectedTab = index },
                        icon = { Icon(tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label, fontSize = 10.sp, maxLines = 1) }
                    )
                }
            }
        }
    ) { padding ->
      Column(Modifier.fillMaxSize().padding(padding)) {
        availableUpdate?.takeIf { it.versionCode != dismissedUpdateCode }?.let { upd ->
            Surface(color = Color(0xFF0C4A6E), modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            "Update v${upd.versionName} available" +
                                if (upd.changelog.isNotBlank()) " — ${upd.changelog}" else "",
                            color = Color.White, fontSize = 13.sp
                        )
                    }
                    TextButton(onClick = {
                        // Open the release APK download in the browser/downloader.
                        try {
                            context.startActivity(
                                Intent(Intent.ACTION_VIEW, Uri.parse(upd.apkUrl))
                            )
                        } catch (_: Exception) {
                            UpdateChecker.startApkDownload(context, upd.apkUrl)
                        }
                    }) { Text("Update", color = Color(0xFF7DD3FC)) }
                    TextButton(onClick = { dismissedUpdateCode = upd.versionCode }) {
                        Text("Dismiss", color = Color(0xFFCBD5E1))
                    }
                }
            }
        }
        Box(Modifier.fillMaxSize()) {
            when (selectedTab) {
                0 -> AlertsFeedScreen(keywords, refreshSignal)
                1 -> CardBreachScreen(
                    initialCriticalFilter = criticalFilterRequest,
                    highlightAlertId = highlightAlertId
                )
                2 -> LinkScannerScreen(pendingSharedUrl) { pendingSharedUrl = null }
                3 -> PasswordCheckScreen()
                else -> WatchlistScreen(keywords) { keywords = it }
            }
        }
      }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AlertsFeedScreen(keywords: List<String>, refreshSignal: Int) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var alerts by remember { mutableStateOf<List<BreachAlert>>(emptyList()) }
    var updatedAt by remember { mutableStateOf("Syncing...") }
    var query by remember { mutableStateOf("") }
    var severityFilter by remember { mutableStateOf("ALL") }
    var stateFilter by remember { mutableStateOf("ALL") }
    var sourceHealth by remember {
        mutableStateOf<List<com.breachwatch.app.data.SourceHealth>>(emptyList())
    }
    var feedQuality by remember { mutableStateOf<FeedQuality?>(null) }
    var loading by remember { mutableStateOf(true) }

    fun refreshFeed() {
        scope.launch {
            loading = true
            val feed = withContext(Dispatchers.IO) {
                AlertRepository.fetchRemoteFeed(context) ?: AlertRepository.loadCachedFeed(context)
            }
            alerts = feed.alerts
            updatedAt = feed.updatedAt
            sourceHealth = feed.sourceHealth
            feedQuality = feed.feedQuality
            loading = false
        }
    }

    LaunchedEffect(Unit) {
        val cached = withContext(Dispatchers.IO) { AlertRepository.loadCachedFeed(context) }
        alerts = cached.alerts
        updatedAt = cached.updatedAt
        sourceHealth = cached.sourceHealth
        feedQuality = cached.feedQuality
        refreshFeed()
    }
    LaunchedEffect(refreshSignal) {
        if (refreshSignal > 0) refreshFeed()
    }

    val appCountedQuality = remember(alerts) {
        FeedQuality(
            total = alerts.size,
            us = alerts.count { BreachMetadata.isUs(it) },
            countryNotStated = alerts.count {
                BreachMetadata.isCountryNotStated(it)
            },
            knownNonUs = alerts.count {
                !BreachMetadata.isUs(it) &&
                    !BreachMetadata.isCountryNotStated(it)
            },
            exactLinks = alerts.count {
                BreachMetadata.isExactSourceLink(it)
            },
            listingLinks = alerts.count {
                !BreachMetadata.isExactSourceLink(it)
            }
        )
    }
    val groups = remember(alerts, query, severityFilter, stateFilter, keywords) {
        IncidentGrouping.groupFiltered(alerts) { a ->
            // One display severity (v2.9) for every chip, CRITICAL
            // included — no second definition behind the filter.
            val sevOk = when (severityFilter) {
                "ALL" -> true
                "WATCHLIST" -> WatchlistStore.matchesText(
                    keywords, "${a.title} ${a.summary} ${a.source}"
                )
                else -> BreachMetadata.displaySeverity(a) == severityFilter
            }
            // Company, source, country, state and data-type labels (v1.8);
            // every word must match, combined with the severity chips.
            val qOk = BreachMetadata.matchesSearch(a, query)
            val stateOk = stateFilter == "ALL" ||
                BreachMetadata.usStateKey(a) == stateFilter
            sevOk && qOk && stateOk
        }
    }
    val filtered = groups.flatMap { it.notices }
    val filteredNoticeCount = groups.sumOf { it.matchingCount }
    val stateBase = remember(alerts, query, severityFilter, keywords) {
        alerts.filter { a ->
            val sevOk = when (severityFilter) {
                "ALL" -> true
                "WATCHLIST" -> WatchlistStore.matchesText(
                    keywords, "${a.title} ${a.summary} ${a.source}"
                )
                else -> BreachMetadata.displaySeverity(a) == severityFilter
            }
            sevOk && BreachMetadata.matchesSearch(a, query)
        }
    }

    Column(modifier = Modifier.fillMaxSize().padding(12.dp)) {
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            placeholder = { Text("Search company, source, country, state, data type...") },
            leadingIcon = { Icon(Icons.Default.Search, contentDescription = "Search") },
            trailingIcon = {
                if (query.isNotEmpty()) {
                    IconButton(onClick = { query = "" }) {
                        Icon(Icons.Default.Close, contentDescription = "Clear search")
                    }
                }
            },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("ALL", "CRITICAL", "HIGH", "MEDIUM", "INFO", "WATCHLIST").forEach { sev ->
                FilterChip(
                    selected = severityFilter == sev,
                    onClick = { severityFilter = sev },
                    label = { Text(when (sev) { "WATCHLIST" -> "Watchlist"; "CRITICAL" -> "Critical"; else -> sev }) }
                )
            }
        }
        // US state filter with counts (v2.0), combines with the
        // severity chips and search above.
        UsStateFilterRow(stateBase, stateFilter) { stateFilter = it }
        Spacer(Modifier.height(8.dp))
        // Source health (v2.0): collapsed summary, tap to see which
        // backend sources ran and which failed.
        SourceHealthSection(sourceHealth)
        Spacer(Modifier.height(8.dp))
        FeedQualitySection(feedQuality, updatedAt, appCountedQuality)
        Text(
            text = "${groups.size} incidents · $filteredNoticeCount notices · Last sync: $updatedAt",
            color = Color.Gray,
            fontSize = 12.sp,
            modifier = Modifier.padding(vertical = 6.dp)
        )
        FeedAgeLine(updatedAt)
        if (loading && filtered.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator()
            }
        } else if (filtered.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    if (query.isNotBlank()) {
                        "No alerts match \"$query\" with this filter. " +
                            "Tap the ✕ in the search box to clear it."
                    } else {
                        "No alerts yet. Pull Refresh or wait for the next feed update."
                    },
                    color = Color.Gray
                )
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(groups, key = { it.key }) { group ->
                    if (group.isGroup) {
                        var reviewedIds by remember(group.key) {
                            mutableStateOf(ReviewedStore.reviewedIds(context))
                        }
                        var savedIds by remember(group.key) {
                            mutableStateOf(
                                BackupManager.savedAlerts(context)
                                    .map { it.id }.toSet()
                            )
                        }
                        IncidentGroupCard(
                            group = group,
                            reviewedIds = reviewedIds,
                            savedIds = savedIds,
                            onReviewedChange = { alert, value ->
                                ReviewedStore.setReviewed(context, alert.id, value)
                                reviewedIds = if (value) {
                                    reviewedIds + alert.id
                                } else {
                                    reviewedIds - alert.id
                                }
                            },
                            onSavedChange = { alert, value ->
                                BackupManager.setSaved(context, alert, value)
                                savedIds = BackupManager.savedAlerts(context)
                                    .map { it.id }.toSet()
                            },
                            allAlerts = alerts
                        )
                    } else {
                        val alert = group.notices.first()
                        val isMatch = WatchlistStore.matchesText(
                            keywords, "${alert.title} ${alert.summary} ${alert.source}"
                        )
                        AlertCard(alert, isMatch, alerts)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WatchlistScreen(keywords: List<String>, onKeywordsChanged: (List<String>) -> Unit) {
    val context = LocalContext.current
    var newKeyword by remember { mutableStateOf("") }
    var onlyMatches by remember { mutableStateOf(WatchlistStore.notifyOnlyMatches(context)) }
    var criticalNotify by remember { mutableStateOf(CriticalNotificationStore.enabled(context)) }
    var priorityCountry by remember { mutableStateOf(WatchlistStore.priorityCountry(context)) }
    var quietHours by remember { mutableStateOf(WatchlistStore.quietHoursEnabled(context)) }
    var staleNotify by remember { mutableStateOf(StaleSourceStore.enabled(context)) }
    var testAlertSent by remember { mutableStateOf(false) }
    var staleTestSent by remember { mutableStateOf(false) }
    var notificationsAllowed by remember {
        mutableStateOf(AlertSyncWorker.notificationsAllowed(context))
    }
    // Source health (v2.0): from the cached feed first, then refreshed.
    var sourceHealth by remember {
        mutableStateOf<List<com.breachwatch.app.data.SourceHealth>>(emptyList())
    }
    var feedQuality by remember { mutableStateOf<FeedQuality?>(null) }
    var feedUpdatedAt by remember { mutableStateOf("") }
    LaunchedEffect(Unit) {
        val cached = withContext(Dispatchers.IO) {
            AlertRepository.loadCachedFeed(context)
        }
        sourceHealth = cached.sourceHealth
        feedQuality = cached.feedQuality
        feedUpdatedAt = cached.updatedAt
        val fresh = withContext(Dispatchers.IO) {
            AlertRepository.fetchRemoteFeed(context)
        }
        if (fresh != null && fresh.sourceHealth.isNotEmpty()) {
            sourceHealth = fresh.sourceHealth
            feedQuality = fresh.feedQuality
            feedUpdatedAt = fresh.updatedAt
        }
    }
    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        notificationsAllowed = AlertSyncWorker.notificationsAllowed(context)
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Personal Watchlist", style = MaterialTheme.typography.titleLarge)
        Text(
            "Alerts matching these keywords get a WATCHLIST MATCH badge and a high-priority notification.",
            color = Color(0xFF94A3B8)
        )
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            keywords.forEach { kw ->
                InputChip(
                    selected = true,
                    onClick = { onKeywordsChanged(WatchlistStore.removeKeyword(context, kw)) },
                    label = { Text("$kw ✕") }
                )
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = newKeyword,
                onValueChange = { newKeyword = it },
                label = { Text("Add keyword or domain") },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            Button(
                enabled = newKeyword.isNotBlank(),
                onClick = {
                    onKeywordsChanged(WatchlistStore.addKeyword(context, newKeyword))
                    newKeyword = ""
                }
            ) { Text("Add") }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(
                checked = onlyMatches,
                onCheckedChange = {
                    onlyMatches = it
                    WatchlistStore.setNotifyOnlyMatches(context, it)
                }
            )
            Spacer(Modifier.width(8.dp))
            Text("Notify only for watchlist matches", color = Color.White)
        }
        Text("Priority Country", style = MaterialTheme.typography.titleMedium, color = Color.White)
        Text(
            "VIP alerts: High or Critical alerts matching your watchlist " +
                "keywords get a high-priority notification, even in quiet " +
                "hours. Priority Country is a saved preference; it does not filter or notify yet.",
            color = Color(0xFF94A3B8), fontSize = 13.sp
        )
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf(
                "US" to "United States", "PK" to "Pakistan", "GB" to "United Kingdom",
                "CA" to "Canada", "IN" to "India", "AE" to "UAE",
                "SA" to "Saudi Arabia", "BD" to "Bangladesh"
            ).forEach { (code, name) ->
                FilterChip(
                    selected = priorityCountry == code,
                    onClick = {
                        priorityCountry = code
                        WatchlistStore.setPriorityCountry(context, code)
                    },
                    label = { Text("$name ($code)") }
                )
            }
        }
        HorizontalDivider(color = Color(0xFF1E293B))
        Text("Critical breach notifications", style = MaterialTheme.typography.titleMedium, color = Color.White)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(
                checked = criticalNotify,
                onCheckedChange = {
                    criticalNotify = it
                    CriticalNotificationStore.setEnabled(context, it)
                }
            )
            Spacer(Modifier.width(8.dp))
            Text("Immediate notification for new critical breaches", color = Color.White)
        }
        Button(onClick = {
            AlertSyncWorker.sendTestAlert(context)
            testAlertSent = true
        }) { Text("Send test alert") }
        if (testAlertSent) {
            Text(
                "Test alert sent. Tap the notification: it should open the " +
                    "Card Breach tab with the Critical filter.",
                color = Color(0xFF94A3B8), fontSize = 13.sp
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(
                checked = quietHours,
                onCheckedChange = {
                    quietHours = it
                    WatchlistStore.setQuietHoursEnabled(context, it)
                }
            )
            Spacer(Modifier.width(8.dp))
            Text("Quiet hours (23:00–07:00)", color = Color.White)
        }
        Text(
            "During quiet hours notifications post silently, except " +
                "watchlist keyword matches, which still sound.",
            color = Color(0xFF94A3B8), fontSize = 13.sp
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(
                checked = staleNotify,
                onCheckedChange = {
                    staleNotify = it
                    StaleSourceStore.setEnabled(context, it)
                }
            )
            Spacer(Modifier.width(8.dp))
            Text("Stale source notification (48h)", color = Color.White)
        }
        Text(
            "If a feed source has no successful run for over 48 hours " +
                "(or none recorded yet), one local notification names it. " +
                "It repeats only after the source recovers and goes stale " +
                "again — never spam. Quiet hours silence it like other " +
                "non-watchlist alerts. Tap opens this Watchlist tab's " +
                "Feed Sources health list.",
            color = Color(0xFF94A3B8), fontSize = 13.sp
        )
        Button(onClick = {
            AlertSyncWorker.sendTestStaleAlert(context)
            staleTestSent = true
        }) { Text("Send test stale-source notification") }
        if (staleTestSent) {
            Text(
                "TEST stale notification sent. Tap it: it should open " +
                    "this Watchlist tab. It does not mark any real source " +
                    "as notified, so a genuine stale alert will still come.",
                color = Color(0xFF94A3B8), fontSize = 13.sp
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Battery unrestricted", color = Color.White)
                Text(
                    "Allow Breach Watch to run in the background so 15-minute " +
                        "checks are not delayed by Doze mode.",
                    color = Color(0xFF94A3B8), fontSize = 13.sp
                )
            }
            OutlinedButton(onClick = {
                try {
                    context.startActivity(
                        Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                    )
                } catch (_: Exception) {
                    context.startActivity(Intent(Settings.ACTION_SETTINGS))
                }
            }) { Text("Open") }
        }
        Text(
            "The app checks the feed in the background about every 15 minutes " +
                "(the shortest interval Android allows; Android may delay checks to " +
                "save battery). A new critical breach then gets a high-priority " +
                "notification with vibration. Tapping it opens Card Breach with " +
                "the Critical filter. The same alert is never notified twice, and " +
                "alerts already in the feed do not flood you when this is first turned on.",
            color = Color(0xFF94A3B8), fontSize = 13.sp
        )
        if (!notificationsAllowed) {
            Text(
                "Notification permission is off, so critical alerts cannot notify you. " +
                    "Allow notifications to receive them.",
                color = Color(0xFFFCA5A5), fontSize = 13.sp
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        permissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                    }
                }) { Text("Allow notifications") }
                OutlinedButton(onClick = {
                    val settingsIntent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                        putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                    }
                    context.startActivity(settingsIntent)
                }) { Text("Open settings") }
            }
        }

        HorizontalDivider(color = Color(0xFF1E293B))
        var historyReloadSignal by remember { mutableStateOf(0) }
        BackupRestoreSection(onStateReloaded = {
            onKeywordsChanged(WatchlistStore.keywords(context))
            onlyMatches = WatchlistStore.notifyOnlyMatches(context)
            criticalNotify = CriticalNotificationStore.enabled(context)
            priorityCountry = WatchlistStore.priorityCountry(context)
            quietHours = WatchlistStore.quietHoursEnabled(context)
            staleNotify = StaleSourceStore.enabled(context)
            historyReloadSignal++
        })
        HorizontalDivider(color = Color(0xFF1E293B))
        key(historyReloadSignal) { ReportHistorySection() }
        HorizontalDivider(color = Color(0xFF1E293B))
        key("saved-$historyReloadSignal") { SavedAlertsSection() }
        HorizontalDivider(color = Color(0xFF1E293B))
        Text("Feed Sources", style = MaterialTheme.typography.titleMedium, color = Color.White)
        FeedAgeLine(feedUpdatedAt)
        FeedQualitySection(feedQuality, feedUpdatedAt, null)
        SourceHealthSection(sourceHealth, initiallyExpanded = true)
        Text(
            "Tap a chip to remove it. Changes apply to the Feed immediately and survive restart.",
            color = Color.Gray, fontSize = 12.sp
        )
    }
}

@Composable
fun AlertCard(
    alert: BreachAlert,
    isWatchlistMatch: Boolean,
    allAlerts: List<BreachAlert> = listOf(alert)
) {
    val context = LocalContext.current
    var reviewed by remember(alert.id) {
        mutableStateOf(ReviewedStore.isReviewed(context, alert.id))
    }
    var saved by remember(alert.id) {
        mutableStateOf(BackupManager.isSaved(context, alert.id))
    }
    // v1.9: tapping the card opens the detail sheet (all info + actions);
    // Open Source lives inside it. Reviewed/bookmark/share still work here.
    var showDetail by remember(alert.id) { mutableStateOf(false) }
    val displaySeverity = BreachMetadata.displaySeverity(alert)
    val badgeColor = when (displaySeverity) {
        "CRITICAL", "HIGH" -> Color(0xFFEF4444)
        "MEDIUM" -> Color(0xFFF59E0B)
        else -> Color(0xFF22C55E)
    }
    Surface(
        color = Color(0xFF111827),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
            .alpha(if (reviewed) 0.55f else 1f)
            .clickable { showDetail = true }
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier
                        .background(badgeColor.copy(alpha = 0.2f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(displaySeverity, color = badgeColor, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.width(8.dp))
                Text(alert.source, color = Color.Gray, fontSize = 12.sp)
            }
            if (isWatchlistMatch) {
                Spacer(Modifier.height(6.dp))
                Box(
                    Modifier
                        .background(Color(0xFF38BDF8).copy(alpha = 0.2f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text("WATCHLIST MATCH", color = Color(0xFFFBBF24), fontSize = 11.sp, fontWeight = FontWeight.Bold)
                }
            }
            Spacer(Modifier.height(6.dp))
            Text(alert.title, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
            Spacer(Modifier.height(4.dp))
            Text(alert.summary, color = Color(0xFFCBD5E1), fontSize = 13.sp)
            Spacer(Modifier.height(6.dp))
            BreachMetadata.cisaDueBadge(alert)?.let { dueBadge ->
                Spacer(Modifier.height(4.dp))
                Text(
                    dueBadge,
                    color = if (dueBadge.startsWith("OVERDUE")) {
                        Color(0xFFEF4444)
                    } else {
                        Color(0xFFF59E0B)
                    },
                    fontSize = 12.sp, fontWeight = FontWeight.Bold
                )
            }
            Text(
                "${BreachMetadata.countryLabel(BreachMetadata.countryCode(alert))} · " +
                    "${BreachMetadata.publishedDate(alert)} · Source: ${alert.source}" +
                    " · Tap for details and all actions",
                color = Color.Gray, fontSize = 12.sp
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = reviewed,
                    onCheckedChange = {
                        reviewed = it
                        ReviewedStore.setReviewed(context, alert.id, it)
                    }
                )
                Text(
                    if (reviewed) "Reviewed ✓" else "Mark reviewed",
                    color = if (reviewed) Color(0xFF94A3B8) else Color.White,
                    fontSize = 13.sp
                )
                Spacer(Modifier.weight(1f))
                IconButton(onClick = {
                    saved = !saved
                    BackupManager.setSaved(context, alert, saved)
                }) {
                    Icon(
                        if (saved) Icons.Default.Bookmark else Icons.Default.BookmarkBorder,
                        contentDescription = if (saved) "Remove bookmark" else "Save/Bookmark",
                        tint = Color(0xFFFBBF24)
                    )
                }
                IconButton(onClick = { AlertCardSharer.shareAlertCard(context, alert, IncidentGrouping.related(alert, allAlerts).size) }) {
                    Icon(
                        Icons.Default.Share,
                        contentDescription = "Share Card",
                        tint = Color(0xFF38BDF8)
                    )
                }
            }
        }
    }
    if (showDetail) {
        AlertDetailSheet(
            alert = alert,
            reviewed = reviewed,
            onReviewedChange = {
                reviewed = it
                ReviewedStore.setReviewed(context, alert.id, it)
            },
            saved = saved,
            onSavedChange = {
                saved = it
                BackupManager.setSaved(context, alert, it)
            },
            onDismiss = { showDetail = false },
            related = IncidentGrouping.related(alert, allAlerts),
            possibleReports = IncidentGrouping.possibleRelatedReports(
                alert, allAlerts
            ),
            possibleFilings = IncidentGrouping.possibleRelatedFilings(
                alert, allAlerts
            )
        )
    }
}

/**
 * Backup & Restore (zero-Firebase, Android Storage Access Framework).
 * Export/restore a versioned JSON backup and optionally keep an
 * auto-backup file in a user-chosen folder that survives uninstall.
 * No legacy storage permission is needed.
 */
@Composable
fun BackupRestoreSection(onStateReloaded: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var lastBackupAt by remember { mutableStateOf(BackupManager.lastBackupAt(context)) }
    var autoFolderName by remember { mutableStateOf(BackupManager.autoBackupFolderName(context)) }
    var lastAutoAt by remember { mutableStateOf(BackupManager.lastAutoBackupAt(context)) }
    var pendingRestoreJson by remember { mutableStateOf<String?>(null) }

    fun appVersion(): String = try {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: ""
    } catch (_: Exception) {
        ""
    }

    val exportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                try {
                    context.contentResolver.openOutputStream(uri, "wt")?.use { out ->
                        out.write(
                            BackupManager.buildBackupJson(context, appVersion())
                                .toByteArray(Charsets.UTF_8)
                        )
                    }
                    true
                } catch (_: Exception) {
                    false
                }
            }
            if (ok) {
                BackupManager.markBackupExported(context)
                lastBackupAt = BackupManager.lastBackupAt(context)
                Toast.makeText(context, "Backup exported", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(context, "Backup export failed", Toast.LENGTH_SHORT).show()
            }
        }
    }

    val restoreLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val raw = withContext(Dispatchers.IO) {
                try {
                    context.contentResolver.openInputStream(uri)?.bufferedReader()
                        ?.use { it.readText() }
                } catch (_: Exception) {
                    null
                }
            }
            if (raw.isNullOrBlank()) {
                Toast.makeText(
                    context, "Could not read that backup file", Toast.LENGTH_SHORT
                ).show()
            } else {
                pendingRestoreJson = raw
            }
        }
    }

    val folderLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        BackupManager.setAutoBackupFolder(context, uri)
        autoFolderName = BackupManager.autoBackupFolderName(context)
        Toast.makeText(
            context,
            "Auto-backup folder set. ${BackupManager.AUTO_BACKUP_FILENAME} will stay updated.",
            Toast.LENGTH_SHORT
        ).show()
        scope.launch {
            kotlinx.coroutines.delay(4000)
            lastAutoAt = BackupManager.lastAutoBackupAt(context)
        }
    }

    fun applyRestore(merge: Boolean) {
        val raw = pendingRestoreJson ?: return
        pendingRestoreJson = null
        scope.launch {
            try {
                val summary = withContext(Dispatchers.IO) {
                    BackupManager.restoreFromJson(context, raw, merge)
                }
                onStateReloaded()
                Toast.makeText(
                    context,
                    "Restored ${summary.watchlistCount} watchlist items, " +
                        "${summary.reviewedCount} reviewed alerts, " +
                        "${summary.savedCount} saved alerts, " +
                        "${summary.historyCount} report history records, settings",
                    Toast.LENGTH_LONG
                ).show()
            } catch (e: IllegalArgumentException) {
                Toast.makeText(
                    context, e.message ?: "Invalid backup file", Toast.LENGTH_LONG
                ).show()
            } catch (_: Exception) {
                Toast.makeText(context, "Restore failed", Toast.LENGTH_SHORT).show()
            }
        }
    }

    Text("Backup & Restore", style = MaterialTheme.typography.titleMedium, color = Color.White)
    Text(
        "Save your watchlist, settings, reviewed alerts, bookmarked alerts and " +
            "report history " +
            "to a JSON file you control (Downloads, Documents or Google Drive). " +
            "No account, no Firebase, no storage permission needed.",
        color = Color(0xFF94A3B8), fontSize = 13.sp
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(onClick = {
            val date = java.time.LocalDate.now().toString()
            exportLauncher.launch("breach-watch-backup-$date.json")
        }) { Text("Export Backup") }
        OutlinedButton(onClick = {
            restoreLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
        }) { Text("Restore Backup") }
    }
    Text(
        "Last backup: " + (lastBackupAt?.replace("T", " ")?.take(19) ?: "Never"),
        color = Color.Gray, fontSize = 12.sp
    )
    if (autoFolderName == null) {
        OutlinedButton(onClick = { folderLauncher.launch(null) }) {
            Text("Set Auto-Backup Folder")
        }
        Text(
            "Choose a folder once and Breach Watch keeps " +
                "${BackupManager.AUTO_BACKUP_FILENAME} updated there whenever " +
                "your watchlist, settings, reviewed or saved alerts change. " +
                "It survives uninstall and reinstall.",
            color = Color(0xFF94A3B8), fontSize = 13.sp
        )
    } else {
        Text(
            "Auto-backup folder: $autoFolderName",
            color = Color.White, fontSize = 13.sp
        )
        Text(
            "Last auto-saved: " + (lastAutoAt?.replace("T", " ")?.take(19) ?: "Pending"),
            color = Color.Gray, fontSize = 12.sp
        )
        BackupManager.lastAutoBackupError(context)?.let { error ->
            Text(error, color = Color(0xFFEF4444), fontSize = 12.sp)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { folderLauncher.launch(null) }) {
                Text("Change Folder")
            }
            OutlinedButton(onClick = {
                BackupManager.disableAutoBackup(context)
                autoFolderName = null
                lastAutoAt = null
                Toast.makeText(context, "Auto-backup disabled", Toast.LENGTH_SHORT).show()
            }) { Text("Disable") }
        }
    }

    if (pendingRestoreJson != null) {
        AlertDialog(
            onDismissRequest = { pendingRestoreJson = null },
            title = { Text("Restore backup") },
            text = {
                Text(
                    "Merge keeps your current data and adds the backup. " +
                        "Replace overwrites your current data with the backup."
                )
            },
            confirmButton = {
                TextButton(onClick = { applyRestore(merge = true) }) { Text("Merge") }
            },
            dismissButton = {
                Row {
                    TextButton(onClick = { applyRestore(merge = false) }) {
                        Text("Replace")
                    }
                    TextButton(onClick = { pendingRestoreJson = null }) {
                        Text("Cancel")
                    }
                }
            }
        )
    }
}

/**
 * Report History (v1.7): on-device records of report packs the user has
 * shared, with a note field (who it was sent to) and delete. Stored only
 * on the phone and included in Backup & Restore.
 */
@Composable
fun ReportHistorySection() {
    val context = LocalContext.current
    var entries by remember { mutableStateOf(ReportHistoryStore.entries(context)) }
    Text("Report History", style = MaterialTheme.typography.titleMedium, color = Color.White)
    Text(
        "When you share a report pack, a record is kept here on this phone " +
            "with the date/time, alert title and source. Add a note for who " +
            "you sent it to, or delete a record. Included in Backup & Restore.",
        color = Color(0xFF94A3B8), fontSize = 13.sp
    )
    if (entries.isEmpty()) {
        Text("No report packs shared yet.", color = Color.Gray, fontSize = 13.sp)
    } else {
        entries.forEach { entry ->
            key(entry.id) {
                ReportHistoryEntryRow(
                    entry = entry,
                    onNoteSaved = { note ->
                        ReportHistoryStore.setNote(context, entry.id, note)
                        entries = ReportHistoryStore.entries(context)
                    },
                    onDelete = {
                        ReportHistoryStore.delete(context, entry.id)
                        entries = ReportHistoryStore.entries(context)
                    }
                )
            }
        }
        OutlinedButton(onClick = {
            ReportHistoryStore.clearAll(context)
            entries = emptyList()
        }) { Text("Clear all history") }
    }
}

@Composable
fun ReportHistoryEntryRow(
    entry: ReportHistoryEntry,
    onNoteSaved: (String) -> Unit,
    onDelete: () -> Unit
) {
    var note by remember(entry.id) { mutableStateOf(entry.note) }
    Surface(
        color = Color(0xFF111827),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(entry.alertTitle, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
            Text(
                "${entry.kind} · ${entry.sharedAt.replace("T", " ").take(19)} UTC · Source: ${entry.source}",
                color = Color.Gray, fontSize = 12.sp
            )
            OutlinedTextField(
                value = note,
                onValueChange = { note = it },
                label = { Text("Note: who did you send it to?") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    enabled = note.trim() != entry.note,
                    onClick = { onNoteSaved(note) }
                ) { Text("Save note") }
                OutlinedButton(onClick = onDelete) { Text("Delete") }
            }
        }
    }
}

/**
 * Saved Alerts (v1.8): dedicated view of bookmarked alerts in the
 * Watchlist tab. Cards render from the full on-device copies, so they
 * stay here with victim warning, report pack and share card working
 * even after the alert rotates out of the live feed. Removing the
 * bookmark removes the card from this section immediately. The same
 * saved list is also available as the "Saved" mode in Card Breach.
 */
@Composable
fun SavedAlertsSection() {
    val context = LocalContext.current
    var savedAlerts by remember { mutableStateOf(BackupManager.savedAlerts(context)) }
    var reviewedIds by remember { mutableStateOf(ReviewedStore.reviewedIds(context)) }
    Text(
        "Saved Alerts · ${savedAlerts.size}",
        style = MaterialTheme.typography.titleMedium, color = Color.White
    )
    Text(
        "Alerts you bookmarked, kept on this phone even after they leave " +
            "the live feed. Victim warning, report pack and share card " +
            "work here too. Tap the bookmark on a card to remove it from " +
            "Saved. Included in Backup & Restore.",
        color = Color(0xFF94A3B8), fontSize = 13.sp
    )
    if (savedAlerts.isEmpty()) {
        Text(
            "No saved alerts yet. Tap the bookmark icon on any alert in " +
                "Feed or Card Breach and it will appear here.",
            color = Color.Gray, fontSize = 13.sp
        )
    } else {
        IncidentGrouping.group(savedAlerts).forEach { group ->
            key(group.key) {
                if (group.isGroup) {
                    IncidentGroupCard(
                        group = group,
                        reviewedIds = reviewedIds,
                        savedIds = savedAlerts.map { it.id }.toSet(),
                        onReviewedChange = { alert, value ->
                            ReviewedStore.setReviewed(context, alert.id, value)
                            reviewedIds = if (value) reviewedIds + alert.id
                                          else reviewedIds - alert.id
                        },
                        onSavedChange = { alert, value ->
                            BackupManager.setSaved(context, alert, value)
                            savedAlerts = BackupManager.savedAlerts(context)
                        },
                        allAlerts = savedAlerts
                    )
                } else {
                    val alert = group.notices.first()
                    CardBreachCard(
                        alert = alert,
                        reviewed = alert.id in reviewedIds,
                        onReviewedChange = { value ->
                            ReviewedStore.setReviewed(context, alert.id, value)
                            reviewedIds = if (value) reviewedIds + alert.id
                                          else reviewedIds - alert.id
                        },
                        saved = true,
                        onSavedChange = { value ->
                            BackupManager.setSaved(context, alert, value)
                            savedAlerts = BackupManager.savedAlerts(context)
                        },
                        alwaysShowActions = true,
                        allAlerts = savedAlerts
                    )
                }
            }
        }
    }
}
