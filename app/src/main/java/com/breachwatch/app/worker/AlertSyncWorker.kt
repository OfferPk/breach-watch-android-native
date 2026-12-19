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
import com.breachwatch.app.data.EscalationStore
import com.breachwatch.app.data.IncidentGrouping
import com.breachwatch.app.data.RetentionRebaselineStore
import com.breachwatch.app.data.SourceHealth
import com.breachwatch.app.data.StaleSourceStore
import com.breachwatch.app.data.WatchlistStore
import java.util.concurrent.TimeUnit

class AlertSyncWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        // Conditional polling: on HTTP 304 nothing changed, so skip all
        // parsing/notification processing for this run.
        val result = AlertRepository.fetchRemoteFeedConditional(applicationContext)
        val canNotify = notificationsAllowed(applicationContext)
        val quiet = WatchlistStore.inQuietHours(applicationContext)
        if (result.notModified) {
            // Feed unchanged (HTTP 304): no new alerts to process, but a
            // source can still cross the 48h stale line purely with the
            // passage of time, so run the stale check on the cached
            // source health before finishing.
            checkStaleSources(
                AlertRepository.loadCachedFeed(applicationContext).sourceHealth,
                canNotify, quiet
            )
            return Result.success()
        }
        val feed = result.feed ?: return Result.retry()
        checkStaleSources(feed.sourceHealth, canNotify, quiet)

        // Retention re-baseline guard (v3.2, ships before the
        // backend cap/floor/slice batch): unseen alerts older
        // than 7 days (HHS/HIBP exempt) are baselined silently
        // in seen + critical + escalation state, with at most
        // one summary, so the coming retention widening cannot
        // flood old official filings as new. Without
        // notification permission nothing is marked and the
        // quiet ids are deferred/suppressed this sync only.
        val guard = RetentionRebaselineStore.prepare(
            applicationContext, feed.alerts, canNotify
        )
        if (guard.summaryCount > 0) {
            showLocalNotification(
                title = "Breach Watch retention updated",
                body = "Retention barha: ${guard.summaryCount} " +
                    "purani reports feed mein wapas " +
                    "aayen. Ye purani reports hain, naya alarm " +
                    "nahi — Card Breach mein dekh sakte hain.",
                priority = false,
                silent = quiet,
                notificationId = "retention-rebaseline-v32".hashCode()
            )
        }
        val guardDeferIds =
            if (guard.pendingPermission) guard.quietIds else emptySet()

        // Critical alerts first: a new critical breach gets its own
        // high-importance notification as soon as this check sees it.
        // Only metadata labels are notified, never personal data values.
        val criticalCheck = CriticalNotificationStore.checkAndMark(
            applicationContext, feed.alerts, canNotify
        )
        val criticalHandledIds = mutableSetOf<String>()
        if (criticalCheck.baselineCriticalCount > 0) {
            showCriticalSummaryNotification(
                criticalCheck.baselineCriticalCount, silent = quiet
            )
        }
        if (criticalCheck.newCritical.isNotEmpty()) {
            criticalHandledIds.addAll(criticalCheck.newCritical.map { it.id })
            if (criticalCheck.newCritical.size == 1) {
                showCriticalNotification(criticalCheck.newCritical[0])
            } else {
                val anyVip = criticalCheck.newCritical.any {
                    WatchlistStore.isVipMatch(applicationContext, it)
                }
                showCriticalSummaryNotification(
                    criticalCheck.newCritical.size,
                    first = criticalCheck.newCritical[0],
                    silent = quiet && !anyVip,
                    watchlistPrefix = anyVip
                )
            }
        }

        // Amended-filing escalations (v3.0): an alert already in
        // the feed whose severity rose or whose affected count
        // jumped gets one [UPDATED] notification. Runs after the
        // critical check (ids it handled are not repeated) and
        // before new-alert handling. On HTTP 304 this never runs
        // and the snapshot is untouched, so a pending escalation
        // survives until the feed next changes.
        val escalations = EscalationStore.checkAndMark(
            applicationContext, feed.alerts, canNotify, criticalHandledIds
        )
        val onlyMatchesEarly = WatchlistStore.notifyOnlyMatches(applicationContext)
        val toNotify = escalations.filter {
            !onlyMatchesEarly ||
                WatchlistStore.matches(applicationContext, it.alert)
        }
        if (toNotify.isNotEmpty()) {
            showEscalationNotification(toNotify, quiet)
        }

        val escalationHandledIds = escalations.map { it.alert.id }.toSet()
        val rawNewAlerts = AlertRepository.findNewAlertsAndMarkSeen(
            applicationContext, feed.alerts, deferIds = guardDeferIds
        )
        // [UPDATED incident] (v3.1): a new notice joining a known
        // incident, or 2+ notices of one incident in one sync, is
        // one notification instead of generic new-alert noise.
        // Critical/escalation handled ids win (one id, one
        // notification); first-sync baseline produces no new
        // alerts, so no group flood can open here.
        val incidentNotes = IncidentGrouping.incidentNotifications(
            rawNewAlerts, feed.alerts,
            criticalHandledIds + escalationHandledIds
        )
        val incidentHandledIds = incidentNotes
            .flatMap { it.noticeIds }.toSet()
        if (canNotify) {
            incidentNotes.forEach { note ->
                val vip = feed.alerts.firstOrNull { it.id == note.alertId }
                    ?.let { WatchlistStore.isVipMatch(applicationContext, it) }
                    ?: false
                if (!onlyMatchesEarly || vip ||
                    feed.alerts.firstOrNull { it.id == note.alertId }
                        ?.let { WatchlistStore.matches(applicationContext, it) }
                        == true
                ) {
                    showLocalNotification(
                        title = note.title,
                        body = note.body,
                        priority = vip,
                        silent = quiet && !vip,
                        alertId = note.alertId,
                        notificationId = ("incident:" + note.alertId).hashCode()
                    )
                }
            }
        }
        val newAlerts = rawNewAlerts
            .filter { it.id !in criticalHandledIds }
            .filter { it.id !in incidentHandledIds }
        // VIP matching (v2.9): any new High or Critical alert (the
        // one display severity) matching a watchlist keyword gets a
        // high-priority "[WATCHLIST]" notification, even in quiet
        // hours. Priority Country alone no longer makes an alert
        // VIP. Lower-severity keyword matches keep the previous
        // behaviour.
        val matching = newAlerts.filter {
            WatchlistStore.isVipMatch(applicationContext, it) ||
                WatchlistStore.matches(applicationContext, it)
        }
        val onlyMatches = WatchlistStore.notifyOnlyMatches(applicationContext)
        if (matching.isNotEmpty()) {
            showLocalNotification(
                title = if (matching.size == 1) "[WATCHLIST] ${matching[0].source}"
                        else "[WATCHLIST] ${matching.size} alerts",
                body = if (matching.size == 1) matching[0].title
                       else "${matching[0].title} (+${matching.size - 1} more)",
                priority = true,
                alertId = matching[0].id
            )
        }
        val others = newAlerts - matching.toSet()
        if (!onlyMatches && others.isNotEmpty()) {
            showLocalNotification(
                title = if (others.size == 1) {
                    "[${BreachMetadata.displaySeverity(others[0])}] " +
                        others[0].source
                } else {
                    "${others.size} New Security Alerts"
                },
                body = if (others.size == 1) others[0].title
                       else "${others[0].title} (+${others.size - 1} more)",
                priority = false,
                silent = quiet
            )
        }
        return Result.success()
    }

    /**
     * [UPDATED] escalation notification (v3.0): first escalation in
     * full, the rest as a count, so an amended-filing wave is one
     * notification, not a flood. Metadata only: source, title, and
     * the severity/count change the source itself stated. A
     * watchlist (VIP) match uses the priority channel and sounds
     * in quiet hours; otherwise quiet hours keep it silent.
     * Stable notification id per alert, so a re-post replaces.
     */
    private fun showEscalationNotification(
        escalations: List<EscalationStore.Escalation>,
        quiet: Boolean
    ) {
        val first = escalations[0]
        val vip = WatchlistStore.isVipMatch(applicationContext, first.alert)
        val changes = mutableListOf<String>()
        if (first.severityChanged) {
            changes += "Severity ${first.oldSeverity} -> ${first.newSeverity}"
        }
        if (first.countChanged) {
            changes += "Affected ${first.oldCount} -> ${first.newCount}"
        }
        val more = if (escalations.size > 1) {
            "\n(+${escalations.size - 1} more updated)"
        } else ""
        showLocalNotification(
            title = "[UPDATED] ${first.alert.source}",
            body = first.alert.title +
                (if (changes.isNotEmpty()) {
                    "\n" + changes.joinToString(" · ")
                } else "") + more,
            priority = vip,
            silent = quiet && !vip,
            alertId = first.alert.id,
            notificationId = ("updated:" + first.alert.id).hashCode()
        )
    }

    /**
     * Stale-source notification (v2.2): one local notification when a
     * source crosses 48h without a successful run (or has none
     * recorded), then silence for that source until it recovers and
     * goes stale again — see StaleSourceStore. Several sources
     * crossing together get one summary, not a flood. Respects the
     * feature toggle, notification permission and quiet hours
     * (silent channel); it is feed-health, not a watchlist match, so
     * "notify only for watchlist matches" does not suppress it — its
     * own toggle in Watchlist controls it.
     */
    private fun checkStaleSources(
        health: List<SourceHealth>,
        canNotify: Boolean,
        quiet: Boolean
    ) {
        val fresh = StaleSourceStore.checkAndMark(
            applicationContext, health,
            canNotify = canNotify && StaleSourceStore.enabled(applicationContext)
        )
        if (fresh.isEmpty()) return
        val title = if (fresh.size == 1) {
            "⚠ Feed source stale: ${fresh[0].source}"
        } else {
            "⚠ ${fresh.size} feed sources stale"
        }
        val body = fresh.joinToString("\n") { h ->
            "${h.source} — ${StaleSourceStore.staleAgeText(h)}" +
                if (h.storedCount > 0) {
                    ". Its ${h.storedCount} stored alerts are kept."
                } else {
                    "."
                }
        } + "\nTap to open Watchlist > Feed Sources for source health."
        notify(
            context = applicationContext,
            channelId = STALE_CHANNEL_ID,
            channelName = "Stale Feed Sources",
            channelDescription =
                "One notification when a feed source has no successful " +
                    "run for over 48 hours; repeats only after recovery",
            title = title,
            body = body,
            priority = NotificationCompat.PRIORITY_DEFAULT,
            vibrationPattern = null,
            alertId = null,
            silent = quiet,
            openTab = MainActivity.TAB_WATCHLIST,
            importance = NotificationManager.IMPORTANCE_DEFAULT,
            // Stable id per stale set: re-posting replaces, never stacks.
            notificationId = ("stale:" + fresh.map { it.source }.sorted()
                .joinToString(",")).hashCode(),
            category = NotificationCompat.CATEGORY_STATUS
        )
    }

    private fun showCriticalNotification(alert: BreachAlert) =
        showCriticalNotification(applicationContext, alert)

    private fun showCriticalSummaryNotification(
        count: Int,
        first: BreachAlert? = null,
        silent: Boolean = false,
        watchlistPrefix: Boolean = false
    ) {
        val body = if (first != null) {
            "${first.title} (+${count - 1} more critical). " +
                "Tap to open Card Breach with the Critical filter."
        } else {
            "$count critical breach alerts are already in the feed. " +
                "Tap to open Card Breach with the Critical filter. " +
                "From now on, new critical alerts will notify immediately."
        }
        notify(
            context = applicationContext,
            channelId = CRITICAL_CHANNEL_ID,
            channelName = "Critical Breach Alerts",
            channelDescription = "Immediate alerts for critical personal-data breaches",
            title = (if (watchlistPrefix) "[WATCHLIST] " else "") + "CRITICAL: $count breach alerts",
            body = body,
            priority = NotificationCompat.PRIORITY_HIGH,
            vibrationPattern = longArrayOf(0, 400, 200, 400, 200, 400),
            alertId = first?.id,
            silent = silent
        )
    }

    private fun showLocalNotification(
        title: String,
        body: String,
        priority: Boolean,
        silent: Boolean = false,
        alertId: String? = null,
        notificationId: Int? = null
    ) {
        notify(
            context = applicationContext,
            channelId = if (priority) "breach_watch_priority" else Config.NOTIFICATION_CHANNEL_ID,
            channelName = if (priority) "Personal Watchlist Alerts" else "Breach Watch Alerts",
            channelDescription = null,
            title = title,
            body = body,
            priority = if (priority) NotificationCompat.PRIORITY_HIGH
                       else NotificationCompat.PRIORITY_DEFAULT,
            vibrationPattern = if (priority) longArrayOf(0, 250, 150, 250) else null,
            alertId = alertId,
            silent = silent,
            openCardBreach = priority,
            notificationId = notificationId
        )
    }

    companion object {
        const val CRITICAL_CHANNEL_ID = "breach_watch_critical"
        const val STALE_CHANNEL_ID = "breach_watch_stale_sources"
        const val QUIET_CHANNEL_ID = "breach_watch_quiet"

        fun showCriticalNotification(context: Context, alert: BreachAlert) {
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
                // v3.2: HHS age travels with the alarm so an old
                // submission is never forwarded as a fresh event.
                BreachMetadata.hhsSubmissionAgeLabel(alert)?.let {
                    append("\n").append(it)
                }
                append("\nTap to open Card Breach and share the warning/report pack.")
            }
            val vip = WatchlistStore.isVipMatch(context, alert)
            notify(
                context = context,
                channelId = CRITICAL_CHANNEL_ID,
                channelName = "Critical Breach Alerts",
                channelDescription = "Immediate alerts for critical personal-data breaches",
                title = (if (vip) "[WATCHLIST] " else "") + "CRITICAL breach: ${alert.source}",
                body = body,
                priority = NotificationCompat.PRIORITY_HIGH,
                vibrationPattern = longArrayOf(0, 400, 200, 400, 200, 400),
                alertId = alert.id,
                // Quiet hours silence everything except watchlist/VIP matches.
                silent = WatchlistStore.inQuietHours(context) && !vip
            )
        }

        private fun notify(
            context: Context,
            channelId: String,
            channelName: String,
            channelDescription: String?,
            title: String,
            body: String,
            priority: Int,
            vibrationPattern: LongArray?,
            alertId: String?,
            silent: Boolean = false,
            openCardBreach: Boolean = channelId == CRITICAL_CHANNEL_ID,
            openTab: Int? = if (openCardBreach) MainActivity.TAB_CARD_BREACH else null,
            importance: Int = NotificationManager.IMPORTANCE_HIGH,
            notificationId: Int? = null,
            category: String = NotificationCompat.CATEGORY_ALARM
        ) {
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            // Quiet-hours notifications go to a separate low-importance channel
            // (channel importance cannot be changed after creation), so they
            // post silently with no vibration or heads-up.
            val effectiveChannelId = if (silent) QUIET_CHANNEL_ID else channelId
            val channel = NotificationChannel(
                effectiveChannelId,
                if (silent) "Quiet Hours Alerts" else channelName,
                if (silent) NotificationManager.IMPORTANCE_LOW else importance
            ).apply {
                if (channelDescription != null) description = channelDescription
                if (!silent && vibrationPattern != null) {
                    enableVibration(true)
                    this.vibrationPattern = vibrationPattern
                }
            }
            manager.createNotificationChannel(channel)

            val intent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                if (openTab != null) {
                    putExtra(MainActivity.EXTRA_OPEN_TAB, openTab)
                    if (openTab == MainActivity.TAB_CARD_BREACH) {
                        putExtra(MainActivity.EXTRA_CRITICAL_FILTER, true)
                        if (alertId != null) putExtra(MainActivity.EXTRA_ALERT_ID, alertId)
                    }
                }
            }
            val pendingIntent = PendingIntent.getActivity(
                context,
                (channelId + (alertId ?: title)).hashCode(),
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )

            val notification = NotificationCompat.Builder(context, effectiveChannelId)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                .setAutoCancel(true)
                .setPriority(if (silent) NotificationCompat.PRIORITY_LOW else priority)
                .setSilent(silent)
                .setCategory(category)
                .setContentIntent(pendingIntent)
                .build()

            manager.notify(
                notificationId
                    ?: (channelId + (alertId ?: title) +
                        System.currentTimeMillis()).hashCode(),
                notification
            )
        }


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

        /**
         * Fires a realistic sample critical notification so the user can
         * verify permission, channel, sound/vibration and the deep link
         * into the Card Breach tab. Sample metadata only.
         */
        fun sendTestAlert(context: Context) {
            val sample = BreachAlert(
                id = "test-alert",
                source = "Breach Watch (test)",
                severity = "HIGH",
                title = "TEST alert: Example Bank data breach (sample, not real)",
                summary = "Country: PK. Exposed: Email addresses, Phone numbers, " +
                    "Credit cards. Breach date: 2026-12-14.",
                url = "https://haveibeenpwned.com/PwnedWebsites",
                publishedAt = "2026-12-14",
                countryCode = "PK",
                dataTypes = listOf("Email addresses", "Phone numbers", "Credit cards"),
                affectedCount = 250000
            )
            showCriticalNotification(context.applicationContext, sample)
        }

        /**
         * TEST stale-source notification (v2.3): same channel, wording
         * shape and Watchlist deep link as the real stale alert, clearly
         * labelled TEST. It deliberately does NOT call
         * StaleSourceStore.checkAndMark or touch the notified-episode
         * set, so a real stale episode still notifies afterwards.
         */
        fun sendTestStaleAlert(context: Context) {
            notify(
                context = context.applicationContext,
                channelId = STALE_CHANNEL_ID,
                channelName = "Stale Feed Sources",
                channelDescription =
                    "One notification when a feed source has no successful " +
                        "run for over 48 hours; repeats only after recovery",
                title = "TEST \u2014 \u26a0 Feed source stale: Example Source",
                body = "TEST notification (sample, not real). Example Source " +
                    "\u2014 no successful run recorded yet. Its stored alerts " +
                    "are kept.\nTap to open Watchlist > Feed Sources for " +
                    "source health.",
                priority = NotificationCompat.PRIORITY_DEFAULT,
                vibrationPattern = null,
                alertId = null,
                silent = WatchlistStore.inQuietHours(context),
                openTab = MainActivity.TAB_WATCHLIST,
                importance = NotificationManager.IMPORTANCE_DEFAULT,
                notificationId = "stale:test".hashCode(),
                category = NotificationCompat.CATEGORY_STATUS
            )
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
