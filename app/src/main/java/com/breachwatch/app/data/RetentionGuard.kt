package com.breachwatch.app.data

import android.content.Context
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/**
 * One-time retention re-baseline guard (v3.2, app side first).
 *
 * The backend retention batch (cap 250 -> 300, TX/CA floors
 * 15 -> 25, source-wise fetch slices) will let official filings
 * that were fetched but dropped at the old cap enter the feed
 * for the first time. Their ids were never seen by this app, so
 * without a guard they would notify as brand-new alerts — up to
 * dozens of old filings at once. This guard ships BEFORE the
 * backend change: on the first permitted sync it silently marks
 * unseen alerts published more than 7 days ago as handled in all
 * three places (seen set, critical-notified set, escalation
 * snapshot) and the worker posts at most one summary line.
 *
 * HHS and HIBP are exempt: their lag is real (HHS portal posts
 * weeks after submission; HIBP additions are dated by the
 * breach), so an old-dated first sighting there is genuine news
 * and must still notify. This is a one-time flag, never a
 * permanent age guard — after it is set, every new id follows
 * the normal notification rules whatever its date.
 *
 * Metadata ids only; no personal data is stored.
 */
object RetentionGuard {

    data class Decision(
        /** Unseen old ids to baseline silently this sync. */
        val quietIds: Set<String> = emptySet(),
        /** Count for the one summary line (0 = no summary). */
        val summaryCount: Int = 0,
        /** Guard flag should be set after applying. */
        val markDone: Boolean = false,
        /**
         * Notification permission is missing: quiet ids must be
         * suppressed this sync but NOT marked anywhere, so the
         * guard still baselines them once permission arrives.
         */
        val pendingPermission: Boolean = false
    )

    /**
     * Pure guard decision.
     *
     * @param seenIds ids this app has already seen (empty on a
     * fresh install, where the existing first-sync baselines in
     * the critical/escalation/seen stores already stay silent —
     * the guard then just marks itself done, no second summary).
     */
    fun decide(
        alerts: List<BreachAlert>,
        seenIds: Set<String>,
        guardDone: Boolean,
        canNotify: Boolean,
        today: LocalDate = LocalDate.now()
    ): Decision {
        if (guardDone) return Decision()
        if (alerts.isEmpty()) return Decision()
        if (seenIds.isEmpty()) {
            // Fresh install / first sync: existing baselines
            // cover the whole feed silently. Mark done only
            // when notifications are permitted, mirroring the
            // critical baseline rule; until then stay pending
            // with nothing to suppress (first-sync seen marking
            // already returns no new alerts).
            return if (canNotify) Decision(markDone = true)
            else Decision(pendingPermission = true)
        }
        val quiet = alerts.filter { alert ->
            alert.id !in seenIds && isQuietCandidate(alert, today)
        }.map { it.id }.toSet()
        return if (canNotify) {
            Decision(
                quietIds = quiet,
                summaryCount = quiet.size,
                markDone = true
            )
        } else {
            Decision(quietIds = quiet, pendingPermission = true)
        }
    }

    /**
     * Old enough to baseline: published strictly more than
     * 7 days ago, HHS/HIBP exempt, unparseable or future dates
     * never silenced (unknown age must not hide an alert).
     */
    fun isQuietCandidate(
        alert: BreachAlert,
        today: LocalDate = LocalDate.now()
    ): Boolean {
        if (BreachMetadata.isHhs(alert)) return false
        if (alert.source.contains("Have I Been Pwned", true)) {
            return false
        }
        val date = try {
            LocalDate.parse(alert.publishedAt.take(10))
        } catch (_: Exception) {
            return false
        }
        return ChronoUnit.DAYS.between(date, today) > 7
    }
}

/**
 * Guard flag + applying a [RetentionGuard.Decision] to the
 * three notification stores. Kept apart from the pure decision
 * so the rule is JVM-testable without Android.
 */
object RetentionRebaselineStore {
    private const val PREFS = "breach_watch_retention_guard"
    private const val KEY_DONE = "retention_rebaseline_v32_done"

    fun guardDone(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_DONE, false)

    /**
     * Decides and, when permitted, applies the guard before any
     * critical/escalation/new-alert processing runs, so a quiet
     * id cannot notify through any of the three paths. When
     * permission is missing nothing is marked; the caller must
     * suppress [RetentionGuard.Decision.quietIds] this sync and
     * defer their seen-marking.
     */
    fun prepare(
        context: Context,
        alerts: List<BreachAlert>,
        canNotify: Boolean
    ): RetentionGuard.Decision {
        val decision = RetentionGuard.decide(
            alerts = alerts,
            seenIds = AlertRepository.seenIds(context),
            guardDone = guardDone(context),
            canNotify = canNotify
        )
        if (decision.markDone) {
            val quietAlerts = alerts.filter { it.id in decision.quietIds }
            AlertRepository.markSeenIds(context, decision.quietIds)
            CriticalNotificationStore.markQuiet(context, quietAlerts)
            EscalationStore.markQuiet(context, quietAlerts)
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putBoolean(KEY_DONE, true).apply()
        }
        return decision
    }
}
