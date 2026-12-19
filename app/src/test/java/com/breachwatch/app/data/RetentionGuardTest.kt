package com.breachwatch.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

/**
 * Retention app guard + HHS age + headline display (v3.2,
 * ships before the backend cap batch). Pattern-fake only.
 */
class RetentionGuardTest {
    private val today: LocalDate = LocalDate.of(2026, 12, 19)

    private fun oldTx(id: String, published: String) = fakeAlert(
        id = id, publishedAt = published
    )

    @Test fun guardOldUnseenTxQuietWithSummary() {
        val decision = RetentionGuard.decide(
            alerts = listOf(
                oldTx("seen1", "2026-12-18T00:00:00Z"),
                oldTx("old1", "2026-12-01T00:00:00Z")
            ),
            seenIds = setOf("seen1"),
            guardDone = false, canNotify = true, today = today
        )
        assertEquals(setOf("old1"), decision.quietIds)
        assertEquals(1, decision.summaryCount)
        assertTrue(decision.markDone)
        assertFalse(decision.pendingPermission)
    }

    @Test fun guardRecentUnseenNotQuiet() {
        val decision = RetentionGuard.decide(
            alerts = listOf(oldTx("new1", "2026-12-15T00:00:00Z")),
            seenIds = setOf("seen1"),
            guardDone = false, canNotify = true, today = today
        )
        assertTrue(decision.quietIds.isEmpty())
        assertEquals(0, decision.summaryCount)
        assertTrue(decision.markDone)
    }

    @Test fun guardExactly7DaysNotQuiet8DaysQuiet() {
        val seven = oldTx("d7", "2026-12-12T00:00:00Z")
        val eight = oldTx("d8", "2026-12-11T00:00:00Z")
        assertFalse(RetentionGuard.isQuietCandidate(seven, today))
        assertTrue(RetentionGuard.isQuietCandidate(eight, today))
    }

    @Test fun guardHhsExempt() {
        val hhs = fakeAlert(
            id = "h1", source = "HHS OCR HIPAA Breach Portal",
            publishedAt = "2026-11-13T00:00:00Z"
        )
        assertFalse(RetentionGuard.isQuietCandidate(hhs, today))
    }

    @Test fun guardHibpExempt() {
        val hibp = fakeAlert(
            id = "p1", source = "Have I Been Pwned",
            publishedAt = "2026-11-01T00:00:00Z"
        )
        assertFalse(RetentionGuard.isQuietCandidate(hibp, today))
    }

    @Test fun guardBadOrFutureDateNeverSilenced() {
        assertFalse(
            RetentionGuard.isQuietCandidate(
                oldTx("x1", "not-a-date"), today
            )
        )
        assertFalse(
            RetentionGuard.isQuietCandidate(
                oldTx("x2", "2027-01-01T00:00:00Z"), today
            )
        )
    }

    @Test fun guardAlreadyDoneNoOp() {
        val decision = RetentionGuard.decide(
            alerts = listOf(oldTx("old1", "2026-12-01T00:00:00Z")),
            seenIds = setOf("seen1"),
            guardDone = true, canNotify = true, today = today
        )
        assertTrue(decision.quietIds.isEmpty())
        assertFalse(decision.markDone)
    }

    @Test fun guardNoPermissionPendingNotMarked() {
        val decision = RetentionGuard.decide(
            alerts = listOf(oldTx("old1", "2026-12-01T00:00:00Z")),
            seenIds = setOf("seen1"),
            guardDone = false, canNotify = false, today = today
        )
        assertEquals(setOf("old1"), decision.quietIds)
        assertTrue(decision.pendingPermission)
        assertFalse(decision.markDone)
        assertEquals(0, decision.summaryCount)
    }

    @Test fun guardFreshInstallBaselineNoSecondSummary() {
        val decision = RetentionGuard.decide(
            alerts = listOf(oldTx("old1", "2026-12-01T00:00:00Z")),
            seenIds = emptySet(),
            guardDone = false, canNotify = true, today = today
        )
        assertTrue(decision.quietIds.isEmpty())
        assertEquals(0, decision.summaryCount)
        assertTrue(decision.markDone)
    }

    @Test fun guardEmptyFeedStaysPending() {
        val decision = RetentionGuard.decide(
            alerts = emptyList(), seenIds = setOf("seen1"),
            guardDone = false, canNotify = true, today = today
        )
        assertFalse(decision.markDone)
    }

    @Test fun guardSeenOldAlertNotQuietAgain() {
        val decision = RetentionGuard.decide(
            alerts = listOf(oldTx("old1", "2026-12-01T00:00:00Z")),
            seenIds = setOf("old1"),
            guardDone = false, canNotify = true, today = today
        )
        assertTrue(decision.quietIds.isEmpty())
    }

    // ---- HHS submission age ----
    private fun hhs(published: String, severity: String = "CRITICAL") =
        fakeAlert(
            source = "HHS OCR HIPAA Breach Portal",
            severity = severity, publishedAt = published,
            affectedCount = 500_000,
            summary = "Breach submission date: 11/13/2026."
        )

    @Test fun hhsAgeLabel36Days() {
        val label = BreachMetadata.hhsSubmissionAgeLabel(
            hhs("2026-11-13T00:00:00Z"), today
        )
        assertEquals(
            "HHS filing · submitted 36d ago (portal lag)", label
        )
    }

    @Test fun hhsAgeLabelToday() {
        val label = BreachMetadata.hhsSubmissionAgeLabel(
            hhs("2026-12-19T00:00:00Z"), today
        )
        assertEquals(
            "HHS filing · submitted today (portal lag)", label
        )
    }

    @Test fun hhsBreachDateStillNotStated() {
        assertEquals(
            "Not stated in source report",
            BreachMetadata.breachDate(hhs("2026-11-13T00:00:00Z"))
        )
    }

    @Test fun hhsSeverityUnchangedByAgeLabel() {
        assertEquals(
            "CRITICAL",
            BreachMetadata.displaySeverity(
                hhs("2026-11-13T00:00:00Z"), today
            )
        )
    }

    @Test fun txCaNoPortalLagLabel() {
        assertNull(
            BreachMetadata.hhsSubmissionAgeLabel(
                fakeAlert(publishedAt = "2026-11-13T00:00:00Z"),
                today
            )
        )
        assertNull(
            BreachMetadata.hhsSubmissionAgeLabel(
                fakeAlert(
                    source = "California Attorney General",
                    publishedAt = "2026-11-13T00:00:00Z"
                ), today
            )
        )
    }

    @Test fun hhsReportPackSubmissionLabel() {
        val pack = BreachMetadata.shareReportText(
            hhs("2026-11-13T00:00:00Z")
        )
        assertTrue(pack.contains("Submission date (HHS portal):"))
        assertFalse(pack.contains("Reported date:"))
        assertTrue(
            pack.contains("Breach date: Not stated in source report")
        )
    }

    // ---- Headline count display ----
    @Test fun headlineAbsentShowsNothing() {
        assertNull(BreachMetadata.headlineCountLabel(fakeAlert()))
    }

    @Test fun headlineLabelUnverifiedWithScope() {
        val label = BreachMetadata.headlineCountLabel(
            fakeAlert(
                source = "BleepingComputer",
                headlineCount = 390_000,
                headlineCountScope = "employees",
                headlineCountApprox = true
            )
        )
        assertTrue(label!!.contains("~390,000 employees"))
        assertTrue(label.contains("unverified"))
    }

    @Test fun headlineNeverChangesSeverityOrAffected() {
        val alert = fakeAlert(
            source = "BleepingComputer", severity = "HIGH",
            headlineCount = 2_450_000,
            headlineCountScope = "patients"
        )
        assertEquals(
            "HIGH", BreachMetadata.displaySeverity(alert, today)
        )
        assertNull(BreachMetadata.affectedLabel(alert))
    }

    @Test fun headlineInReportPackLabelled() {
        val pack = BreachMetadata.shareReportText(
            fakeAlert(
                source = "BleepingComputer",
                headlineCount = 390_000,
                headlineCountScope = "employees",
                headlineCountApprox = true
            )
        )
        assertTrue(pack.contains("reported in headline, unverified"))
    }
}
