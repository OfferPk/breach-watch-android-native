package com.breachwatch.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.breachwatch.app.data.AlertRepository
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.update.AppUpdateInfo
import com.breachwatch.app.update.UpdateChecker
import com.breachwatch.app.worker.AlertSyncWorker
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {

    private val requestNotificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestNotificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        // Schedule zero-Firebase hourly background sync via Android WorkManager
        AlertSyncWorker.schedule(this)

        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    background = Color(0xFF0B1120),
                    surface = Color(0xFF111827),
                    primary = Color(0xFF38BDF8)
                )
            ) {
                BreachWatchScreen()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BreachWatchScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var alerts by remember { mutableStateOf<List<BreachAlert>>(emptyList()) }
    var updatedAt by remember { mutableStateOf("Syncing...") }
    var query by remember { mutableStateOf("") }
    var severityFilter by remember { mutableStateOf("ALL") }
    var loading by remember { mutableStateOf(true) }
    var availableUpdate by remember { mutableStateOf<AppUpdateInfo?>(null) }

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

        if (UpdateChecker.shouldAutoCheck(context)) {
            availableUpdate = withContext(Dispatchers.IO) { UpdateChecker.checkForUpdate(context) }
        }
    }

    val filtered = remember(alerts, query, severityFilter) {
        alerts.filter { a ->
            val sevOk = severityFilter == "ALL" || a.severity == severityFilter
            val qOk = query.isBlank() ||
                "${a.title} ${a.summary} ${a.source}".contains(query, ignoreCase = true)
            sevOk && qOk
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
                    IconButton(onClick = {
                        scope.launch {
                            availableUpdate = withContext(Dispatchers.IO) { UpdateChecker.checkForUpdate(context) }
                        }
                    }) { Icon(Icons.Default.SystemUpdate, contentDescription = "Check Updates") }
                    IconButton(onClick = { refreshFeed() }) {
                        Icon(Icons.Default.Refresh, contentDescription = "Refresh")
                    }
                }
            )
        }
    ) { padding ->
        Column(modifier = Modifier.fillMaxSize().padding(padding).padding(12.dp)) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("Search org, country, source...") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("ALL", "HIGH", "MEDIUM", "INFO").forEach { sev ->
                    FilterChip(
                        selected = severityFilter == sev,
                        onClick = { severityFilter = sev },
                        label = { Text(sev) }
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
            } else {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    items(filtered, key = { it.id }) { alert ->
                        AlertCard(alert) {
                            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(alert.url))
                            context.startActivity(intent)
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun AlertCard(alert: BreachAlert, onClick: () -> Unit) {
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
            Spacer(Modifier.height(6.dp))
            Text(alert.title, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
            Spacer(Modifier.height(4.dp))
            Text(alert.summary, color = Color(0xFFCBD5E1), fontSize = 13.sp)
        }
    }
}
