package com.breachwatch.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ShareBackupTest {
    @Test fun captionExactLinkAndCaution() {
        val alert = fakeAlert(
            source = "California Attorney General", usState = "CA",
            exactSourceLink = true, affectedCount = 12_000,
            url = "https://oag.ca.gov/ecrime/databreach/reports/sb24-000000"
        )
        val caption = BreachMetadata.shareCaption(alert, 0)
        assertTrue(caption.contains("Exact public source link"))
        assertTrue(caption.contains("12K Californians affected"))
        assertTrue(caption.contains("Never share your OTP"))
    }

    @Test fun captionListingTruth() {
        val caption = BreachMetadata.shareCaption(fakeAlert(), 0)
        assertTrue(caption.contains("homepage/listing page"))
        assertFalse(caption.contains("Exact public source link"))
    }

    @Test fun captionCaCountNotStatedAndCisaDue() {
        val ca = fakeAlert(
            source = "California Attorney General", usState = "CA",
            exactSourceLink = true,
            url = "https://oag.ca.gov/ecrime/databreach/reports/sb24-000000"
        )
        assertTrue(
            BreachMetadata.shareCaption(ca, 0)
                .contains("Count not stated in public list")
        )
        val kev = fakeAlert(
            source = "CISA KEV", cisaDueDate = "2020-01-01",
            exactSourceLink = true,
            url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-0000-0000"
        )
        assertTrue(
            BreachMetadata.shareCaption(kev, 0)
                .contains("CISA due date: 2020-01-01")
        )
    }

    @Test fun captionRelatedCountsNeverAdded() {
        val tx = fakeAlert(affectedCount = 12_000, exactSourceLink = true)
        val caption = BreachMetadata.shareCaption(tx, 1)
        assertTrue(caption.contains("Related official notices: 1"))
        assertTrue(caption.contains("not"))
        assertFalse(caption.contains("17"))
    }

    @Test fun scopedAffectedPill() {
        assertEquals(
            "12K Texans affected",
            BreachMetadata.affectedPill(fakeAlert(affectedCount = 12_000))
        )
        assertEquals(
            "5K Californians affected",
            BreachMetadata.affectedPill(
                fakeAlert(
                    source = "California Attorney General", usState = "CA",
                    affectedCount = 5_000
                )
            )
        )
        assertNull(BreachMetadata.affectedPill(fakeAlert()))
    }

    @Test fun backupSchemaStaysTwo() {
        assertEquals(2, BackupValidation.SCHEMA_VERSION)
        assertTrue(BackupValidation.schemaSupported(2))
        assertTrue(BackupValidation.schemaSupported(1))
        assertFalse(BackupValidation.schemaSupported(3))
        assertEquals(
            true, BackupValidation.usaScopeAfterRestore(true, false)
        )
        assertEquals(
            false, BackupValidation.usaScopeAfterRestore(null, false)
        )
    }

    @Test fun damagedBackupRules() {
        assertTrue(
            BackupValidation.savedAlertValid(
                "a1", "Example", "Texas Attorney General"
            )
        )
        assertFalse(BackupValidation.savedAlertValid("", "Example", "Texas"))
        assertFalse(BackupValidation.savedAlertValid("a1", "", "Texas"))
    }
}
