package com.breachwatch.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class IncidentGroupingTest {
    private val tx = fakeAlert(
        id = "tx1", title = "Example Health", incidentKey = "example-health",
        severity = "HIGH", affectedCount = 12_000, exactSourceLink = true
    )
    private val ca = fakeAlert(
        id = "ca1", title = "Example Health, Inc.",
        source = "California Attorney General", usState = "CA",
        incidentKey = "example-health", severity = "MEDIUM"
    )
    private val other = fakeAlert(id = "o1", title = "Other Co")

    @Test fun groupsByIncidentKeyKeepingNoticesSeparate() {
        val groups = IncidentGrouping.group(listOf(tx, ca, other))
        val group = groups.first { it.key == "example-health" }
        assertEquals(2, group.notices.size)
        assertEquals("HIGH", group.severity)
        assertTrue(group.disagrees)
        assertEquals(1, groups.count { !it.isGroup })
    }

    @Test fun jointFilterKeepsWholeGroupWithMatchingCount() {
        val groups = IncidentGrouping.groupFiltered(listOf(tx, ca)) {
            it.usState == "TX"
        }
        assertEquals(1, groups.size)
        assertEquals(2, groups[0].notices.size)
        assertEquals(1, groups[0].matchingCount)
    }

    @Test fun groupOrderFollowsFeedOrder() {
        val groups = IncidentGrouping.group(listOf(other, tx, ca))
        assertEquals("single:o1", groups[0].key)
        assertEquals("example-health", groups[1].key)
    }

    @Test fun possibleMatchIsHintOnlyAndStrict() {
        val rss = fakeAlert(
            id = "rss1", title = "Example Health breach reported",
            source = "BleepingComputer", countryCode = "", usState = ""
        )
        assertEquals(
            listOf("rss1"),
            IncidentGrouping.possibleRelatedReports(tx, listOf(tx, rss))
                .map { it.id }
        )
        val generic = fakeAlert(
            id = "rss2", title = "Health breach reported",
            source = "BleepingComputer", countryCode = "", usState = ""
        )
        assertTrue(
            IncidentGrouping.possibleRelatedReports(tx, listOf(tx, generic))
                .isEmpty()
        )
        assertEquals(2, IncidentGrouping.group(listOf(tx, rss)).size)
    }

    @Test fun cisaClusterNeedsTwoSameProduct() {
        fun kev(id: String, due: String) = fakeAlert(
            id = id, title = "Example Product CVE-$id",
            source = "CISA KEV", cisaVendor = "Example",
            cisaProduct = "Product", cisaDueDate = due
        )
        val clusters = IncidentGrouping.cisaClusters(
            listOf(kev("1", "2026-12-25"), kev("2", "2026-12-20"))
        )
        assertEquals(1, clusters.size)
        assertTrue(clusters[0].isCluster)
        assertEquals("2026-12-20", clusters[0].earliestDue)
        val single = IncidentGrouping.cisaClusters(
            listOf(kev("1", "2026-12-25"))
        )
        assertEquals(1, single.size)
        assertEquals(false, single[0].isCluster)
    }

    @Test fun incidentNotificationRules() {
        val joined = IncidentGrouping.incidentNotifications(
            listOf(ca), listOf(tx, ca), emptySet()
        )
        assertEquals(1, joined.size)
        assertTrue(joined[0].title.startsWith("[UPDATED incident]"))
        val sameSync = IncidentGrouping.incidentNotifications(
            listOf(tx, ca), listOf(tx, ca), emptySet()
        )
        assertEquals(1, sameSync.size)
        assertEquals(2, sameSync[0].noticeIds.size)
        assertTrue(
            IncidentGrouping.incidentNotifications(
                listOf(ca), listOf(tx, ca), setOf("ca1")
            ).isEmpty()
        )
        assertTrue(
            IncidentGrouping.incidentNotifications(
                listOf(other), listOf(other), emptySet()
            ).isEmpty()
        )
    }

    @Test fun relatedExcludesSelf() {
        assertEquals(
            listOf("ca1"),
            IncidentGrouping.related(tx, listOf(tx, ca)).map { it.id }
        )
        assertTrue(
            IncidentGrouping.related(other, listOf(tx, ca)).isEmpty()
        )
    }
}
