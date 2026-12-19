package com.breachwatch.app.ui.theme

import com.breachwatch.app.data.AppearanceStore
import com.breachwatch.app.data.ThemeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v3.2.1 C-Token tests (light blueprint §7): theme preference
 * parse, backup theme decision, severity/verification style
 * mapping, and measured contrast for every text/border pair
 * group in both palettes. Pure JVM: palette values are ARGB
 * Longs and the contrast formula has no Android dependency.
 */
class ThemeTokenTest {

    // ---- Theme preference parse (6) ----

    @Test fun parseSystem() =
        assertEquals(ThemeMode.SYSTEM, ThemeMode.parseStored("system"))

    @Test fun parseLight() =
        assertEquals(ThemeMode.LIGHT, ThemeMode.parseStored("light"))

    @Test fun parseDark() =
        assertEquals(ThemeMode.DARK, ThemeMode.parseStored("dark"))

    @Test fun parseBlankIsSystem() =
        assertEquals(ThemeMode.SYSTEM, ThemeMode.parseStored("  "))

    @Test fun parseUnknownIsSystem() =
        assertEquals(ThemeMode.SYSTEM, ThemeMode.parseStored("blue"))

    @Test fun parseCaseAndSpaceTolerant() =
        assertEquals(ThemeMode.DARK, ThemeMode.parseStored(" Dark "))

    // ---- Backup theme decision (6) ----

    @Test fun backupExportValueRoundTrips() {
        ThemeMode.values().forEach { mode ->
            assertEquals(
                mode,
                AppearanceStore.themeAfterRestore(
                    mode.wireValue, ThemeMode.SYSTEM
                )
            )
        }
    }

    @Test fun backupThemeWinsOverCurrent() = assertEquals(
        ThemeMode.LIGHT,
        AppearanceStore.themeAfterRestore("light", ThemeMode.DARK)
    )

    @Test fun absentFieldKeepsCurrentTheme() = assertEquals(
        ThemeMode.DARK,
        AppearanceStore.themeAfterRestore(null, ThemeMode.DARK)
    )

    @Test fun damagedValueKeepsCurrentTheme() = assertEquals(
        ThemeMode.LIGHT,
        AppearanceStore.themeAfterRestore("blue", ThemeMode.LIGHT)
    )

    @Test fun mergeRestoreAppliesStatedTheme() = assertEquals(
        ThemeMode.DARK,
        AppearanceStore.themeAfterRestore("dark", ThemeMode.LIGHT)
    )

    @Test fun replaceRestoreKeepsThemeWhenFieldAbsent() = assertEquals(
        ThemeMode.SYSTEM,
        AppearanceStore.themeAfterRestore(null, ThemeMode.SYSTEM)
    )

    // ---- Severity / verification mapping (8) ----

    private val darkColors = BreachColors(BreachPalettes.Dark)
    private val lightColors = BreachColors(BreachPalettes.Light)

    @Test fun criticalIsFilledBothThemes() {
        assertTrue(severityStyle("CRITICAL", darkColors).filled)
        assertTrue(severityStyle("CRITICAL", lightColors).filled)
    }

    @Test fun highIsOutlinedBothThemes() {
        assertFalse(severityStyle("HIGH", darkColors).filled)
        assertFalse(severityStyle("HIGH", lightColors).filled)
    }

    @Test fun mediumIsOutlined() {
        assertFalse(severityStyle("MEDIUM", darkColors).filled)
        assertFalse(severityStyle("MEDIUM", lightColors).filled)
    }

    @Test fun infoIsOutlined() =
        assertFalse(severityStyle("INFO", lightColors).filled)

    @Test fun unknownSeverityUsesInfoShape() {
        val style = severityStyle("WHATEVER", darkColors)
        assertFalse(style.filled)
        assertEquals(
            severityStyle("INFO", darkColors).background, style.background
        )
    }

    @Test fun verifiedStyleDiffersFromClaim() {
        val verified = verificationStyle("Verified", darkColors)
        val claim = verificationStyle("Ransomware Claim", darkColors)
        assertTrue(verified.background != claim.background)
    }

    @Test fun officialFilingUsesVerifiedStyle() = assertEquals(
        verificationStyle("Verified", lightColors).background,
        verificationStyle("Official US Filing", lightColors).background
    )

    @Test fun cisaAndUnverifiedStyles() {
        assertEquals(
            verificationStyle("CISA KEV", darkColors).background,
            verificationStyle("Advisory", darkColors).background
        )
        assertEquals(
            verificationStyle("Ransomware Claim", darkColors).background,
            verificationStyle("Unverified (HIBP)", darkColors).background
        )
    }

    // ---- Contrast (24: 12 dark groups + 12 light groups) ----

    private fun assertTextPairs(
        v: BreachPaletteValues,
        pairs: List<Pair<Long, Long>>
    ) {
        pairs.forEach { (fg, bg) ->
            val ratio = contrastRatio(fg, bg)
            assertTrue("contrast $ratio below 4.5", ratio >= 4.5)
        }
        assertTrue(v.background != v.surface)
    }

    private fun assertBorderPairs(pairs: List<Pair<Long, Long>>) {
        pairs.forEach { (fg, bg) ->
            val ratio = contrastRatio(fg, bg)
            assertTrue("border contrast $ratio below 3.0", ratio >= 3.0)
        }
    }

    private fun basicPairs(v: BreachPaletteValues) = listOf(
        v.onSurface to v.surface, v.onSurface to v.background,
        v.body to v.surface, v.secondary to v.surface,
        v.secondary to v.background, v.chipText to v.chipBackground,
        v.onPrimary to v.primary, v.primaryText to v.surface,
        v.onPrimaryContainer to v.primaryContainer
    )

    private fun bannerNavPairs(v: BreachPaletteValues) = listOf(
        v.bannerText to v.bannerBackground,
        v.bannerAction to v.bannerBackground,
        v.bannerDismiss to v.bannerBackground,
        v.navSelected to v.navIndicator,
        v.navUnselected to v.surface
    )

    private fun severityPairs(v: BreachPaletteValues) = listOf(
        v.criticalText to v.criticalBackground,
        v.highText to v.highBackground,
        v.mediumText to v.mediumBackground,
        v.infoText to v.infoBackground,
        v.newText to v.newBackground
    )

    private fun verificationPairs(v: BreachPaletteValues) = listOf(
        v.verifiedText to v.verifiedBackground,
        v.cisaText to v.cisaBackground,
        v.claimText to v.claimBackground,
        v.affectedText to v.affectedBackground,
        v.whyCriticalText to v.surface
    )

    private fun statePairs(v: BreachPaletteValues) = listOf(
        v.staleRedText to v.surface, v.staleAmberText to v.surface,
        v.healthOkText to v.surface, v.healthFailedText to v.surface,
        v.healthOfflineText to v.surface,
        v.healthSkippedText to v.surface,
        v.kpiSelectedCount to v.kpiSelectedBackground,
        v.kpiSelectedLabel to v.kpiSelectedBackground,
        v.reviewedTitle to v.reviewedSurface,
        v.reviewedSecondary to v.reviewedSurface
    )

    private fun toolPairs(v: BreachPaletteValues) = listOf(
        v.passDangerText to v.passDangerBackground,
        v.passSafeText to v.passSafeBackground,
        v.passNeutralText to v.passNeutralBackground,
        v.passFailedText to v.passFailedBackground,
        v.linkRiskText to v.surface, v.linkCautionText to v.surface,
        v.linkOkText to v.surface
    )

    private fun borderPairs(v: BreachPaletteValues) = listOf(
        v.outline to v.surface, v.highBorder to v.surface,
        v.mediumBorder to v.surface, v.infoBorder to v.surface,
        v.kpiSelectedBorder to v.surface,
        v.highlightBorder to v.background
    )

    @Test fun darkBasicContrast() =
        assertTextPairs(BreachPalettes.Dark, basicPairs(BreachPalettes.Dark))

    @Test fun darkBannerNavContrast() =
        assertTextPairs(BreachPalettes.Dark, bannerNavPairs(BreachPalettes.Dark))

    @Test fun darkSeverityContrast() =
        assertTextPairs(BreachPalettes.Dark, severityPairs(BreachPalettes.Dark))

    @Test fun darkVerificationContrast() = assertTextPairs(
        BreachPalettes.Dark, verificationPairs(BreachPalettes.Dark)
    )

    @Test fun darkStateContrast() =
        assertTextPairs(BreachPalettes.Dark, statePairs(BreachPalettes.Dark))

    @Test fun darkToolContrast() =
        assertTextPairs(BreachPalettes.Dark, toolPairs(BreachPalettes.Dark))

    @Test fun darkBorderContrast() =
        assertBorderPairs(borderPairs(BreachPalettes.Dark))

    @Test fun darkShareBadgeContrast() = assertTextPairs(
        BreachPalettes.Dark, severityPairs(BreachPalettes.Dark)
    )

    @Test fun darkPrimaryOnBackground() = assertTextPairs(
        BreachPalettes.Dark,
        listOf(BreachPalettes.Dark.primaryText to BreachPalettes.Dark.background)
    )

    @Test fun darkBodyOnBackground() = assertTextPairs(
        BreachPalettes.Dark,
        listOf(BreachPalettes.Dark.body to BreachPalettes.Dark.background)
    )

    @Test fun darkChipOnSurface() = assertTextPairs(
        BreachPalettes.Dark,
        listOf(BreachPalettes.Dark.chipText to BreachPalettes.Dark.chipBackground)
    )

    @Test fun darkNewBadgeContrast() = assertTextPairs(
        BreachPalettes.Dark,
        listOf(BreachPalettes.Dark.newText to BreachPalettes.Dark.newBackground)
    )

    @Test fun lightBasicContrast() =
        assertTextPairs(BreachPalettes.Light, basicPairs(BreachPalettes.Light))

    @Test fun lightBannerNavContrast() = assertTextPairs(
        BreachPalettes.Light, bannerNavPairs(BreachPalettes.Light)
    )

    @Test fun lightSeverityContrast() = assertTextPairs(
        BreachPalettes.Light, severityPairs(BreachPalettes.Light)
    )

    @Test fun lightVerificationContrast() = assertTextPairs(
        BreachPalettes.Light, verificationPairs(BreachPalettes.Light)
    )

    @Test fun lightStateContrast() =
        assertTextPairs(BreachPalettes.Light, statePairs(BreachPalettes.Light))

    @Test fun lightToolContrast() =
        assertTextPairs(BreachPalettes.Light, toolPairs(BreachPalettes.Light))

    @Test fun lightBorderContrast() =
        assertBorderPairs(borderPairs(BreachPalettes.Light))

    @Test fun lightShareBadgeContrast() = assertTextPairs(
        BreachPalettes.Light, severityPairs(BreachPalettes.Light)
    )

    @Test fun lightPrimaryOnBackground() = assertTextPairs(
        BreachPalettes.Light,
        listOf(
            BreachPalettes.Light.primaryText to
                BreachPalettes.Light.background
        )
    )

    @Test fun lightBodyOnBackground() = assertTextPairs(
        BreachPalettes.Light,
        listOf(BreachPalettes.Light.body to BreachPalettes.Light.background)
    )

    @Test fun lightChipOnSurface() = assertTextPairs(
        BreachPalettes.Light,
        listOf(
            BreachPalettes.Light.chipText to
                BreachPalettes.Light.chipBackground
        )
    )

    @Test fun lightNewBadgeContrast() = assertTextPairs(
        BreachPalettes.Light,
        listOf(
            BreachPalettes.Light.newText to BreachPalettes.Light.newBackground
        )
    )
}
