package com.breachwatch.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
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
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.breachwatch.app.data.AlertRepository
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
import com.breachwatch.app.data.CriticalNotificationStore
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

    availableUpdate?.let { upd ->
        AlertDialog(
            onDismissRequest = { availableUpdate = null },
            title = { Text("New version v${upd.versionName} available") },
            text = { Text("A newer release is available on GitHub. Download and install now?") },
            confirmButton = {
                TextButton(onClick = {
                    UpdateChecker.startApkDownload(context, upd.apkUrl)
                    availableUpdate = null
                }) { Text("Download") }
            },
            dismissButton = {
                TextButton(onClick = { availableUpdate = null }) { Text("Later") }
            }
        )
    }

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
        Box(Modifier.fillMaxSize().padding(padding)) {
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AlertsFeedScreen(keywords: List<String>, refreshSignal: Int) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var alerts by remember { mutableStateOf<List<BreachAlert>>(emptyList()) }
    var updatedAt by remember { mutableStateOf("Syncing...") }
    var query by remember { mutableStateOf("") }
    var severityFilter by remember { mutableStateOf("ALL") }
    var loading by remember { mutableStateOf(true) }

    fun refreshFeed() {
        scope.launch {
            loading = true
            val feed = withContext(Dispatchers.IO) {
                AlertRepository.fetchRemoteFeed(context) ?: AlertRepository.loadCachedFeed(context)
            }
            alerts = feed.alerts
            updatedAt = feed.updatedAt
            loading = false
        }
    }

    LaunchedEffect(Unit) {
        val cached = withContext(Dispatchers.IO) { AlertRepository.loadCachedFeed(context) }
        alerts = cached.alerts
        updatedAt = cached.updatedAt
        refreshFeed()
    }
    LaunchedEffect(refreshSignal) {
        if (refreshSignal > 0) refreshFeed()
    }

    val filtered = remember(alerts, query, severityFilter, keywords) {
        alerts.filter { a ->
            val sevOk = when (severityFilter) {
                "ALL" -> true
                "CRITICAL" -> BreachMetadata.isCritical(a)
                "WATCHLIST" -> WatchlistStore.matchesText(
                    keywords, "${a.title} ${a.summary} ${a.source}"
                )
                else -> a.severity == severityFilter
            }
            val qOk = query.isBlank() ||
                "${a.title} ${a.summary} ${a.source}".contains(query, ignoreCase = true)
            sevOk && qOk
        }
    }

    Column(modifier = Modifier.fillMaxSize().padding(12.dp)) {
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            placeholder = { Text("Search org, country, source...") },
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
        Text(
            text = "${filtered.size} alerts · Last sync: $updatedAt",
            color = Color.Gray,
            fontSize = 12.sp,
            modifier = Modifier.padding(vertical = 6.dp)
        )
        if (loading && filtered.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator()
            }
        } else if (filtered.isEmpty()) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("No alerts yet. Pull Refresh or wait for the next feed update.", color = Color.Gray)
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(filtered, key = { it.id }) { alert ->
                    val isMatch = WatchlistStore.matchesText(
                        keywords, "${alert.title} ${alert.summary} ${alert.source}"
                    )
                    AlertCard(alert, isMatch) {
                        BreachMetadata.safeSourceUrl(alert)?.let { safeUrl ->
                            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(safeUrl)))
                        }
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
    var notificationsAllowed by remember {
        mutableStateOf(AlertSyncWorker.notificationsAllowed(context))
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
        Text(
            "Tap a chip to remove it. Changes apply to the Feed immediately and survive restart.",
            color = Color.Gray, fontSize = 12.sp
        )
    }
}

@Composable
fun AlertCard(alert: BreachAlert, isWatchlistMatch: Boolean, onClick: () -> Unit) {
    val badgeColor = when (alert.severity) {
        "HIGH" -> Color(0xFFEF4444)
        "MEDIUM" -> Color(0xFFF59E0B)
        else -> Color(0xFF22C55E)
    }
    Surface(
        color = Color(0xFF111827),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth().clickable { onClick() }
    ) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier
                        .background(badgeColor.copy(alpha = 0.2f), RoundedCornerShape(20.dp))
                        .padding(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(alert.severity, color = badgeColor, fontSize = 11.sp, fontWeight = FontWeight.Bold)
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
            Text(
                "${BreachMetadata.countryLabel(BreachMetadata.countryCode(alert))} · " +
                    "${BreachMetadata.publishedDate(alert)} · Source: ${alert.source}" +
                    if (BreachMetadata.safeSourceUrl(alert) != null) " · Tap to open source report"
                    else " · Source link not shown (not a verified public report)",
                color = Color.Gray, fontSize = 12.sp
            )
        }
    }
}
