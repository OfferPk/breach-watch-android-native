package com.breachwatch.app.worker

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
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
import com.breachwatch.app.data.WatchlistStore
import java.util.concurrent.TimeUnit

class AlertSyncWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val feed = AlertRepository.fetchRemoteFeed(applicationContext) ?: return Result.retry()
        val newAlerts = AlertRepository.findNewAlertsAndMarkSeen(applicationContext, feed.alerts)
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

    private fun showLocalNotification(title: String, body: String, priority: Boolean) {
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channelId = if (priority) "breach_watch_priority" else Config.NOTIFICATION_CHANNEL_ID
        val channel = NotificationChannel(
            channelId,
            if (priority) "Personal Watchlist Alerts" else "Breach Watch Alerts",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            if (priority) {
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 250, 150, 250)
            }
        }
        manager.createNotificationChannel(channel)

        val intent = Intent(applicationContext, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            applicationContext, 0, intent, PendingIntent.FLAG_IMMUTABLE
        )

        val notification = NotificationCompat.Builder(applicationContext, channelId)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .setPriority(if (priority) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .setContentIntent(pendingIntent)
            .build()

        manager.notify(System.currentTimeMillis().toInt(), notification)
    }

    companion object {
        fun schedule(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val request = PeriodicWorkRequestBuilder<AlertSyncWorker>(1, TimeUnit.HOURS)
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                "breach_watch_periodic_sync",
                ExistingPeriodicWorkPolicy.KEEP,
                request
            )
        }
    }
}
