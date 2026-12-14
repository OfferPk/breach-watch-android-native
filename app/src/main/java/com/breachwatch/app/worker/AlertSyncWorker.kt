package com.breachwatch.app.worker

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.breachwatch.app.Config
import com.breachwatch.app.MainActivity
import com.breachwatch.app.data.AlertRepository
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
import com.breachwatch.app.data.CriticalNotificationStore
import com.breachwatch.app.data.WatchlistStore
import java.util.concurrent.TimeUnit

class AlertSyncWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val feed = AlertRepository.fetchRemoteFeed(applicationContext) ?: return Result.retry()
        val canNotify = notificationsAllowed(applicationContext)

        // Critical alerts first: a new critical breach gets its own
        // high-importance notification as soon as this check sees it.
        // Only metadata labels are notified, never personal data values.
        val criticalCheck = CriticalNotificationStore.checkAndMark(
            applicationContext, feed.alerts, canNotify
        )
        val criticalHandledIds = mutableSetOf<String>()
        if (criticalCheck.baselineCriticalCount > 0) {
            showCriticalSummaryNotification(criticalCheck.baselineCriticalCount)
        }
        if (criticalCheck.newCritical.isNotEmpty()) {
            criticalHandledIds.addAll(criticalCheck.newCritical.map { it.id })
            if (criticalCheck.newCritical.size == 1) {
                showCriticalNotification(criticalCheck.newCritical[0])
            } else {
                showCriticalSummaryNotification(
                    criticalCheck.newCritical.size,
                    first = criticalCheck.newCritical[0]
                )
            }
        }

        val newAlerts = AlertRepository.findNewAlertsAndMarkSeen(applicationContext, feed.alerts)
            .filter { it.id !in criticalHandledIds }
        val matching = newAlerts.filter { WatchlistStore.matches(applicationContext, it) }
        val onlyMatches = WatchlistStore.notifyOnlyMatches(applicationContext)
        if (matching.isNotEmpty()) {
            showLocalNotification(
                title = if (matching.size == 1) "[WATCHLIST MATCH] ${matching[0].source}"
                        else "[WATCHLIST MATCH] ${matching.size} alerts",
                body = if (matching.size == 1) matching[0].title
                       else "${matching[0].title} (+${matching.size - 1} more)",
                priority = true
            )
        }
        val others = newAlerts - matching.toSet()
        if (!onlyMatches && others.isNotEmpty()) {
            showLocalNotification(
                title = if (others.size == 1) "[${others[0].severity}] ${others[0].source}"
                        else "${others.size} New Security Alerts",
                body = if (others.size == 1) others[0].title
                       else "${others[0].title} (+${others.size - 1} more)",
                priority = false
            )
        }
        return Result.success()
    }

    private fun showCriticalNotification(alert: BreachAlert) {
        val labels = BreachMetadata.dataTypeLabels(alert)
        val body = buildString {
            append(alert.title)
            append("\n")
            append(BreachMetadata.countryLabel(BreachMetadata.countryCode(alert)))
            append(" · Source: ").append(alert.source)
            if (labels.isNotEmpty()) {
                append("\nExposed: ").append(labels.joinToString(", "))
            }
            BreachMetadata.affectedLabel(alert)?.let { append("\n").append(it) }
            append("\nTap to open Card Breach and share the warning/report pack.")
        }
        notify(
            channelId = CRITICAL_CHANNEL_ID,
            channelName = "Critical Breach Alerts",
            channelDescription = "Immediate alerts for critical personal-data breaches",
            title = "CRITICAL breach: ${alert.source}",
            body = body,
            priority = NotificationCompat.PRIORITY_HIGH,
            vibrationPattern = longArrayOf(0, 400, 200, 400, 200, 400),
            alertId = alert.id
        )
    }

    private fun showCriticalSummaryNotification(count: Int, first: BreachAlert? = null) {
        val body = if (first != null) {
            "${first.title} (+${count - 1} more critical). " +
                "Tap to open Card Breach with the Critical filter."
        } else {
            "$count critical breach alerts are already in the feed. " +
                "Tap to open Card Breach with the Critical filter. " +
                "From now on, new critical alerts will notify immediately."
        }
        notify(
            channelId = CRITICAL_CHANNEL_ID,
            channelName = "Critical Breach Alerts",
            channelDescription = "Immediate alerts for critical personal-data breaches",
            title = "CRITICAL: $count breach alerts",
            body = body,
            priority = NotificationCompat.PRIORITY_HIGH,
            vibrationPattern = longArrayOf(0, 400, 200, 400, 200, 400),
            alertId = first?.id
        )
    }

    private fun showLocalNotification(title: String, body: String, priority: Boolean) {
        notify(
            channelId = if (priority) "breach_watch_priority" else Config.NOTIFICATION_CHANNEL_ID,
            channelName = if (priority) "Personal Watchlist Alerts" else "Breach Watch Alerts",
            channelDescription = null,
            title = title,
            body = body,
            priority = if (priority) NotificationCompat.PRIORITY_HIGH
                       else NotificationCompat.PRIORITY_DEFAULT,
            vibrationPattern = if (priority) longArrayOf(0, 250, 150, 250) else null,
            alertId = null
        )
    }

    private fun notify(
        channelId: String,
        channelName: String,
        channelDescription: String?,
        title: String,
        body: String,
        priority: Int,
        vibrationPattern: LongArray?,
        alertId: String?
    ) {
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            channelId,
            channelName,
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            if (channelDescription != null) description = channelDescription
            if (vibrationPattern != null) {
                enableVibration(true)
                this.vibrationPattern = vibrationPattern
            }
        }
        manager.createNotificationChannel(channel)

        val intent = Intent(applicationContext, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            if (channelId == CRITICAL_CHANNEL_ID) {
                putExtra(MainActivity.EXTRA_OPEN_TAB, MainActivity.TAB_CARD_BREACH)
                putExtra(MainActivity.EXTRA_CRITICAL_FILTER, true)
                if (alertId != null) putExtra(MainActivity.EXTRA_ALERT_ID, alertId)
            }
        }
        val pendingIntent = PendingIntent.getActivity(
            applicationContext,
            (channelId + (alertId ?: title)).hashCode(),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val notification = NotificationCompat.Builder(applicationContext, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .setPriority(priority)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(pendingIntent)
            .build()

        manager.notify(
            (channelId + (alertId ?: title) + System.currentTimeMillis()).hashCode(),
            notification
        )
    }

    companion object {
        const val CRITICAL_CHANNEL_ID = "breach_watch_critical"

        fun notificationsAllowed(context: Context): Boolean {
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (!manager.areNotificationsEnabled()) return false
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                return ContextCompat.checkSelfPermission(
                    context, Manifest.permission.POST_NOTIFICATIONS
                ) == PackageManager.PERMISSION_GRANTED
            }
            return true
        }

        fun schedule(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            // 15 minutes is the shortest interval Android allows for
            // periodic background work. The fetch is one small JSON file,
            // and Android may still defer runs to save battery, so this is
            // "as soon as Android lets the check run", not a live push.
            val request = PeriodicWorkRequestBuilder<AlertSyncWorker>(15, TimeUnit.MINUTES)
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                "breach_watch_periodic_sync",
                ExistingPeriodicWorkPolicy.UPDATE,
                request
            )
        }
    }
}
