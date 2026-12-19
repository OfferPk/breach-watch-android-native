package com.breachwatch.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.LocalDate

class CisaFeedAgeTest {
    private val today: LocalDate = LocalDate.parse("2026-12-19")

    @Test fun dueBadgeBoundaries() {
        fun badge(due: String) = BreachMetadata.cisaDueBadge(
            fakeAlert(cisaDueDate = due), today
        )
        assertEquals("OVERDUE 1d", badge("2026-12-18"))
        assertEquals("Due today", badge("2026-12-19"))
        assertEquals("Due in 1d", badge("2026-12-20"))
        assertEquals("Due in 3d", badge("2026-12-22"))
        assertNull(badge("2026-12-23"))
        assertNull(badge(""))
        assertNull(badge("not-a-date"))
    }

    @Test fun dueDateNeverChangesSeverity() {
        val overdue = fakeAlert(
            severity = "HIGH", source = "CISA KEV",
            cisaDueDate = "2026-01-01"
        )
        assertEquals("HIGH", BreachMetadata.displaySeverity(overdue))
    }

    @Test fun dueSoonWindow() {
        fun soon(due: String) = BreachMetadata.isCisaDueSoonOrOverdue(
            fakeAlert(cisaDueDate = due), today
        )
        assertTrue(soon("2026-12-01"))
        assertTrue(soon("2026-12-22"))
        assertFalse(soon("2026-12-23"))
        assertFalse(soon(""))
    }

    @Test fun feedAgeBoundaries() {
        val now = Instant.parse("2026-12-19T12:00:00Z").toEpochMilli()
        assertEquals(
            BreachMetadata.FeedAgeLevel.FRESH,
            BreachMetadata.feedAge("2026-12-19T09:00:00Z", now).first
        )
        assertEquals(
            BreachMetadata.FeedAgeLevel.AMBER,
            BreachMetadata.feedAge("2026-12-19T08:59:00Z", now).first
        )
        assertEquals(
            BreachMetadata.FeedAgeLevel.AMBER,
            BreachMetadata.feedAge("2026-12-19T00:00:00Z", now).first
        )
        assertEquals(
            BreachMetadata.FeedAgeLevel.RED,
            BreachMetadata.feedAge("2026-12-18T23:59:00Z", now).first
        )
        assertEquals(
            BreachMetadata.FeedAgeLevel.UNKNOWN,
            BreachMetadata.feedAge("", now).first
        )
        assertTrue(
            BreachMetadata.feedAge("2026-12-18T00:00:00Z", now)
                .second!!.contains("36h")
        )
    }
}
