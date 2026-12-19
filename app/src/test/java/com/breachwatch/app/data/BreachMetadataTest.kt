package com.breachwatch.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

/**
 * Batch A first wave A (displaySeverity/critical score) and
 * D (taxonomy friendly labels), v3.2. Pattern-fake only.
 * Fixed "today" via clock injection so boundaries never flake.
 */
class BreachMetadataTest {
    private val today: LocalDate = LocalDate.of(2026, 12, 19)
    private val old = "2026-01-01T00:00:00Z"
    private val recent = "2026-12-18T00:00:00Z"
    private val card = listOf("Payment Card / Financial")

    private fun sev(alert: BreachAlert) =
        BreachMetadata.displaySeverity(alert, today)
    private fun claim(
        severity: String, types: List<String> = card,
        published: String = recent, count: Long = 0
    ) = fakeAlert(
        severity = severity, source = "Ransomware.live",
        url = "https://ransomware.live/", dataTypes = types,
        publishedAt = published, affectedCount = count
    )
    private fun hibp(
        severity: String, verified: Boolean?, kind: String? = "breach"
    ) = fakeAlert(
        severity = severity, source = "Have I Been Pwned",
        url = "https://haveibeenpwned.com/PwnedWebsites#Example",
        dataTypes = card, publishedAt = old,
        hibpVerified = verified, hibpKind = kind
    )

    @Test fun a01OfficialCriticalStaysCritical() { assertEquals("CRITICAL", sev(fakeAlert(severity = "CRITICAL", publishedAt = old))) }
    @Test fun a02ConfirmedHighScore4BecomesCritical() { assertEquals("CRITICAL", sev(fakeAlert(severity = "HIGH", dataTypes = card, publishedAt = recent))) }
    @Test fun a03ConfirmedHighSmallScoreStaysHigh() { assertEquals("HIGH", sev(fakeAlert(severity = "HIGH", dataTypes = card, publishedAt = old))) }
    @Test fun a04ConfirmedMediumScore4BecomesCritical() { assertEquals("CRITICAL", sev(fakeAlert(severity = "MEDIUM", dataTypes = card, publishedAt = recent))) }
    @Test fun a05ClaimStoredCriticalCappedHigh() { assertEquals("HIGH", sev(claim("CRITICAL"))) }
    @Test fun a06ClaimHighBigScoreStaysHigh() { assertEquals("HIGH", sev(claim("HIGH", count = 5_000_000))) }
    @Test fun a07ClaimMediumNotPromoted() { assertEquals("MEDIUM", sev(claim("MEDIUM", types = emptyList(), published = old))) }
    @Test fun a08AdvisoryCriticalCappedHigh() { assertEquals("HIGH", sev(fakeAlert(severity = "CRITICAL", source = "BleepingComputer", url = "https://www.bleepingcomputer.com/news/example/", publishedAt = old))) }
    @Test fun a09UnverifiedHibpCriticalCappedHigh() { assertEquals("HIGH", sev(hibp("CRITICAL", verified = false))) }
    @Test fun a10VerifiedHibpCriticalStaysCritical() { assertEquals("CRITICAL", sev(hibp("CRITICAL", verified = true))) }
    @Test fun a11HibpMalwareCappedHigh() { assertEquals("HIGH", sev(hibp("CRITICAL", verified = true, kind = "malware"))) }
    @Test fun a12HibpStealerLogCappedHigh() { assertEquals("HIGH", sev(hibp("CRITICAL", verified = true, kind = "stealer-log"))) }
    @Test fun a13HibpBreachKindNotCapped() { assertEquals("CRITICAL", sev(hibp("CRITICAL", verified = true, kind = "breach"))) }
    @Test fun a14BlankSeverityIsInfo() { assertEquals("INFO", sev(fakeAlert(severity = " ", publishedAt = old))) }
    @Test fun a15SeverityTrimUppercase() { assertEquals("CRITICAL", sev(fakeAlert(severity = " critical ", publishedAt = old))) }
    @Test fun a16UnknownSeverityPassesThrough() { assertEquals("SEVERE", sev(fakeAlert(severity = "SEVERE", publishedAt = old))) }
    @Test fun a17CardOldSmallScore3NotCritical() { assertTrue(BreachMetadata.criticalReasons(fakeAlert(dataTypes = card, publishedAt = old), today).isEmpty()) }
    @Test fun a18CardWithin7DaysCritical() { assertTrue(BreachMetadata.isCritical(fakeAlert(dataTypes = card, publishedAt = "2026-12-12T00:00:00Z"), today)) }
    @Test fun a19CardExactly30DaysCritical() { assertTrue(BreachMetadata.isCritical(fakeAlert(dataTypes = card, publishedAt = "2026-11-19T00:00:00Z"), today)) }
    @Test fun a20Card31DaysNotCritical() { assertTrue(!BreachMetadata.isCritical(fakeAlert(dataTypes = card, publishedAt = "2026-11-18T00:00:00Z"), today)) }
    @Test fun a21PasswordContact100kCritical() { assertTrue(BreachMetadata.isCritical(fakeAlert(dataTypes = listOf("Passwords", "Email Addresses"), affectedCount = 100_000, publishedAt = old), today)) }
    @Test fun a22Password1mCritical() { assertTrue(BreachMetadata.isCritical(fakeAlert(dataTypes = listOf("Passwords"), affectedCount = 1_000_000, publishedAt = old), today)) }
    @Test fun a23ContactKindsCappedAt3() { assertTrue(!BreachMetadata.isCritical(fakeAlert(dataTypes = listOf("Email Addresses", "Phone Numbers", "Addresses", "Names", "Date of Birth"), publishedAt = old), today)) }
    @Test fun a24EmailAddressesOneKind30DaysNotCritical() { assertTrue(!BreachMetadata.isCritical(fakeAlert(dataTypes = listOf("Email Addresses", "Names"), publishedAt = "2026-11-19T00:00:00Z"), today)) }
    @Test fun a25PluralDatesOfBirthCounts() { assertTrue(BreachMetadata.isCritical(fakeAlert(dataTypes = listOf("Dates of birth", "Names", "Passwords"), publishedAt = old), today)) }
    @Test fun a26PasswordContact99999NotCritical() { assertTrue(!BreachMetadata.isCritical(fakeAlert(dataTypes = listOf("Passwords", "Email Addresses"), affectedCount = 99_999, publishedAt = old), today)) }
    @Test fun a27PasswordContact100000Critical() { assertTrue(BreachMetadata.isCritical(fakeAlert(dataTypes = listOf("Passwords", "Email Addresses"), affectedCount = 100_000, publishedAt = old), today)) }
    @Test fun a28Password999999Score3NotCritical() { assertTrue(!BreachMetadata.isCritical(fakeAlert(dataTypes = listOf("Passwords"), affectedCount = 999_999, publishedAt = old), today)) }
    @Test fun a29Password1000000Score4Critical() { assertTrue(BreachMetadata.isCritical(fakeAlert(dataTypes = listOf("Passwords"), affectedCount = 1_000_000, publishedAt = old), today)) }
    @Test fun a30FutureDateRecencyPinned() { assertTrue(BreachMetadata.isCritical(fakeAlert(dataTypes = card, publishedAt = "2027-01-01T00:00:00Z"), today)) }
    @Test fun a31BadDateNoRecencyNoCrash() { assertTrue(!BreachMetadata.isCritical(fakeAlert(dataTypes = card, publishedAt = "not-a-date"), today)) }
    @Test fun a32CisaHighSmallStaysHigh() { assertEquals("HIGH", sev(fakeAlert(severity = "HIGH", source = "CISA KEV", verificationTier = "CISA KEV", url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", dataTypes = listOf("Vulnerability"), publishedAt = old))) }
    @Test fun a33OfficialMediumSmallStaysMedium() { assertEquals("MEDIUM", sev(fakeAlert(severity = "MEDIUM", publishedAt = old))) }
    @Test fun a34InfoScore4BecomesCritical() { assertEquals("CRITICAL", sev(fakeAlert(severity = "INFO", dataTypes = card, publishedAt = recent))) }

    private fun label(raw: String): String =
        BreachMetadata.dataTypeLabels(
            fakeAlert(dataTypes = listOf(raw))
        ).first()

    @Test fun d01PartialCreditCardExact() { assertEquals("Partial credit card data exposed", label("Partial credit card data")) }
    @Test fun d02HealthInsuranceExact() { assertEquals("Health insurance information exposed", label("Health insurance information")) }
    @Test fun d03CreditCard() { assertEquals("Card numbers exposed", label("Credit cards")) }
    @Test fun d04DebitCard() { assertEquals("Card numbers exposed", label("Debit card")) }
    @Test fun d05CardsExact() { assertEquals("Card numbers exposed", label("cards")) }
    @Test fun d06Cvv() { assertEquals("Card security codes exposed", label("CVV")) }
    @Test fun d07SecurityCode() { assertEquals("Card security codes exposed", label("Security code")) }
    @Test fun d08SsnExact() { assertEquals("SSN exposed", label("ssn")) }
    @Test fun d09SocialSecurity() { assertEquals("SSN exposed", label("Social security numbers")) }
    @Test fun d10GovernmentId() { assertEquals("Government IDs exposed", label("Government issued ID")) }
    @Test fun d11Passport() { assertEquals("Passports exposed", label("Passport numbers")) }
    @Test fun d12DriversLicenses() { assertEquals("Driver's licenses exposed", label("Driver's licenses")) }
    @Test fun d13DriverLicenceBritish() { assertEquals("Driver's licenses exposed", label("Driver licence")) }
    @Test fun d14PhysicalAddresses() { assertEquals("Addresses exposed", label("Physical addresses")) }
    @Test fun d15AddressesExact() { assertEquals("Addresses exposed", label("addresses")) }
    @Test fun d16Passwords() { assertEquals("Passwords exposed", label("Passwords")) }
    @Test fun d17BankDetails() { assertEquals("Bank details exposed", label("Bank details")) }
    @Test fun d18PaymentDetails() { assertEquals("Payment details exposed", label("Payment details")) }
    @Test fun d19FinancialInformation() { assertEquals("Financial data exposed", label("Financial information")) }
    @Test fun d20MedicalRecords() { assertEquals("Medical / HIPAA data exposed", label("Medical records")) }
    @Test fun d21Hipaa() { assertEquals("Medical / HIPAA data exposed", label("HIPAA")) }
    @Test fun d22Vulnerability() { assertEquals("Vulnerability (CISA KEV)", label("Vulnerability")) }
    @Test fun d23Credentials() { assertEquals("Credentials exposed", label("Credentials")) }
    @Test fun d24DateOfBirth() { assertEquals("Dates of birth exposed", label("Date of birth")) }
    @Test fun d25Other() { assertEquals("Other personal information exposed", label("Other")) }
    @Test fun d26RansomwareNoExposed() { assertEquals("Ransomware", label("Ransomware")) }
    @Test fun d27DataBreachReportNoExposed() { assertEquals("Data Breach Report", label("Data breach report")) }
    @Test fun d28ExposedDataReportNoExposed() { assertEquals("Exposed Data Report", label("Exposed data report")) }
    @Test fun d29AlreadyExposedNotDoubled() { assertEquals("Email addresses exposed", label("Email addresses exposed")) }
    @Test fun d30UnknownLabelPinned() { assertEquals("Biometric data exposed", label("Biometric data")) }
    @Test fun d33CardBeatsCvvPrecedence() { assertEquals("Card numbers exposed", label("Credit card CVV")) }

    @Test fun d31DuplicateLabelsDistinctOnce() {
        val labels = BreachMetadata.dataTypeLabels(
            fakeAlert(dataTypes = listOf("Passwords", "passwords", " Passwords "))
        )
        assertEquals(listOf("Passwords exposed"), labels)
    }

    @Test fun d32SummaryExposedParseStopsAtBreachDate() {
        val labels = BreachMetadata.dataTypeLabels(
            fakeAlert(
                dataTypes = emptyList(),
                summary = "Exposed: Email addresses, Names. " +
                    "Breach date: 2026-01-01."
            )
        )
        assertEquals(2, labels.size)
        assertTrue(labels.none { it.contains("2026") })
    }
}

/**
 * v3.2.3 Batch B sector app tests + second-wave tests.
 * Wave planned 46; duplicate recount: captionExactLinkAndCaution,
 * captionListingTruth, scopedAffectedPill, hhsBreachDateStillNotStated,
 * countryGuessNever/searchCountryNotStatedTokens already cover 6
 * planned cases, so 40 net wave tests here, counted once.
 * Pattern-fake only.
 */
class SectorAndWaveTest {
    private fun claim(
        sector: String = "",
        summary: String = "Sector: Healthcare | Country: US.",
        country: String = "US",
        id: String = "c1"
    ) = fakeAlert(
        id = id, source = "Ransomware.live",
        url = "https://www.ransomware.live/",
        summary = summary, countryCode = country, usState = "",
        sector = sector
    )

    // ---- sector (app share) ----
    @Test fun sectorCleanAndLabel() {
        assertEquals("Healthcare", BreachMetadata.cleanSector(" Healthcare "))
        assertEquals("", BreachMetadata.cleanSector("Not Found"))
        assertEquals("", BreachMetadata.cleanSector("N/A"))
        assertEquals("", BreachMetadata.cleanSector("https://x.invalid/a"))
        assertEquals(
            "Sector not stated",
            BreachMetadata.sectorLabel(claim(sector = "Not Found"))
        )
        assertEquals(
            "Healthcare", BreachMetadata.sectorLabel(claim("Healthcare"))
        )
    }

    @Test fun sectorNonRansomwareNeverShown() {
        val hhs = fakeAlert(
            source = "HHS OCR HIPAA Breach Portal", sector = "Healthcare"
        )
        assertEquals("", BreachMetadata.sectorValue(hhs))
        assertEquals(null, BreachMetadata.sectorLabel(hhs))
        assertEquals(null, BreachMetadata.sectorDetailValue(hhs))
        assertEquals(null, BreachMetadata.sectorReportLine(hhs))
        assertEquals(
            "", BreachMetadata.cleanSectorForSource(
                "HHS OCR HIPAA Breach Portal", "Healthcare"
            )
        )
    }

    @Test fun sectorDetailCautionWording() {
        assertEquals(
            "Healthcare (as stated by Ransomware.live — " +
                "unverified claim)",
            BreachMetadata.sectorDetailValue(claim("Healthcare"))
        )
        assertEquals(
            "Not stated by Ransomware.live",
            BreachMetadata.sectorDetailValue(claim(""))
        )
    }

    @Test fun sectorFilterUsaComboAndReset() {
        val alerts = listOf(
            claim("Healthcare", id = "a"),
            claim("Technology", id = "b"),
            claim("", id = "c"),
            claim("Healthcare", country = "GB", id = "d"),
            fakeAlert(id = "e")
        )
        val state = CardBreachFilter.State(
            sub = "RANSOMWARE", sector = "Healthcare"
        )
        val got = CardBreachFilter.filter(
            alerts, state, emptySet(), emptyList()
        ).map { it.id }
        assertEquals(listOf("a"), got) // USA scope hides GB claim
        val notStated = CardBreachFilter.filter(
            alerts,
            state.copy(sector = CardBreachFilter.SECTOR_NOT_STATED),
            emptySet(), emptyList()
        ).map { it.id }
        assertEquals(listOf("c"), notStated)
        // Leaving Ransomware resets sector; staying keeps it.
        assertEquals(
            "ALL", CardBreachFilter.onSubPicked(state, "CARD").sector
        )
        assertEquals(
            "Healthcare",
            CardBreachFilter.onSubPicked(state, "RANSOMWARE").sector
        )
    }

    @Test fun sectorChipCountsSumToBase() {
        val alerts = listOf(
            claim("Healthcare", id = "a"),
            claim("Healthcare", id = "b"),
            claim("Technology", id = "c"),
            claim("", id = "d"),
            fakeAlert(id = "e")
        )
        val chips = CardBreachFilter.sectorChips(
            alerts,
            CardBreachFilter.State(sub = "RANSOMWARE"),
            emptySet(), emptyList()
        )
        assertEquals("All sectors", chips.first().label)
        assertEquals(4, chips.first().count)
        assertEquals(
            chips.first().count,
            chips.drop(1).sumOf { it.count }
        )
        assertEquals("Sector not stated", chips.last().label)
        assertEquals(1, chips.last().count)
        // Old feed: no stated sector anywhere -> no chips row.
        assertTrue(
            CardBreachFilter.sectorChips(
                listOf(claim("", id = "x")),
                CardBreachFilter.State(sub = "RANSOMWARE"),
                emptySet(), emptyList()
            ).isEmpty()
        )
    }

    @Test fun sectorSearchAndNotStatedToken() {
        assertTrue(
            BreachMetadata.matchesSearch(claim("Healthcare"), "healthcare")
        )
        assertTrue(
            BreachMetadata.matchesSearch(
                claim("", summary = "Claim summary."),
                "sector not stated"
            )
        )
        // usState stated too, so "not stated" cannot match via
        // the state-not-stated label instead of the sector token.
        assertTrue(
            !BreachMetadata.matchesSearch(
                claim("Healthcare").copy(usState = "TX"),
                "sector not stated"
            )
        )
    }

    @Test fun sectorShareReportCaptionCopy() {
        val stated = claim("Healthcare")
        assertTrue(
            BreachMetadata.shareReportText(stated).contains(
                "Sector (as stated by Ransomware.live; " +
                    "unverified claim): Healthcare"
            )
        )
        assertTrue(
            BreachMetadata.shareCaption(stated)
                .contains("· Sector: Healthcare")
        )
        assertTrue(
            BreachMetadata.copyAdvisoryText(stated).contains(
                "Sector (as stated by Ransomware.live"
            )
        )
        val blank = claim("")
        assertTrue(
            BreachMetadata.shareReportText(blank).contains(
                "Sector: not stated by Ransomware.live"
            )
        )
        assertTrue(
            !BreachMetadata.shareCaption(blank).contains("Sector:")
        )
    }

    @Test fun sectorBackupRoundTripPure() {
        assertEquals(
            "Healthcare",
            BackupValidation.sectorBackupValue(claim("Healthcare"))
        )
        assertEquals(null, BackupValidation.sectorBackupValue(claim("")))
        assertEquals(
            "Healthcare",
            BackupValidation.sectorFromBackup(
                "Ransomware.live", "Healthcare"
            )
        )
        // Old backup (absent) and hand-edited values stay empty.
        assertEquals(
            "", BackupValidation.sectorFromBackup("Ransomware.live", "")
        )
        assertEquals(
            "", BackupValidation.sectorFromBackup(
                "Ransomware.live", "Not Found"
            )
        )
        assertEquals(
            "", BackupValidation.sectorFromBackup(
                "Texas Attorney General", "Healthcare"
            )
        )
        assertEquals(2, BackupValidation.SCHEMA_VERSION)
    }

    @Test fun sectorWatchlistM18FieldOnlyMatch() {
        // Keyword only in the sector field, summary has no such word.
        val alert = claim(
            "Healthcare", summary = "Claim summary without the word."
        )
        assertTrue(
            WatchlistStore.matchesKeywords(listOf("Healthcare"), alert)
        )
        assertTrue(
            WatchlistStore.matchesKeywords(
                listOf("Financial"),
                claim(
                    "Financial Services",
                    summary = "Claim summary."
                )
            )
        )
        assertTrue(
            !WatchlistStore.matchesKeywords(
                listOf("Bank"),
                claim("Technology", summary = "Company in bankruptcy.")
            )
        )
    }

    // ---- wave: safeSourceUrl / isExactSourceLink (10) ----
    @Test fun waveSafeHttpsRequired() {
        assertEquals(
            null, BreachMetadata.safeSourceUrl(
                fakeAlert(url = "http://oag.ca.gov/x")
            )
        )
    }
    @Test fun waveSafeOnionAndFileBlocked() {
        assertEquals(
            null, BreachMetadata.safeSourceUrl(
                fakeAlert(url = "https://example.onion/x")
            )
        )
        assertEquals(
            null, BreachMetadata.safeSourceUrl(
                fakeAlert(url = "https://oag.ca.gov/leak.zip")
            )
        )
    }
    @Test fun waveSafeAllowListHost() {
        assertEquals(
            null, BreachMetadata.safeSourceUrl(
                fakeAlert(url = "https://unknown-host.example/x")
            )
        )
        assertTrue(
            BreachMetadata.safeSourceUrl(
                fakeAlert(url = "https://oag.ca.gov/x")
            ) != null
        )
    }
    @Test fun waveSafeSubdomainOnly() {
        assertTrue(
            BreachMetadata.safeSourceUrl(
                fakeAlert(url = "https://www.ransomware.live/")
            ) != null
        )
        assertEquals(
            null, BreachMetadata.safeSourceUrl(
                fakeAlert(url = "https://evilransomware.live/")
            )
        )
    }
    @Test fun waveExactRansomwareNever() {
        assertTrue(
            !BreachMetadata.isExactSourceLink(
                claim("").copy(exactSourceLink = true)
            )
        )
    }
    @Test fun waveExactHhsListingNever() {
        assertTrue(
            !BreachMetadata.isExactSourceLink(
                fakeAlert(
                    source = "HHS OCR HIPAA Breach Portal",
                    url = "https://ocrportal.hhs.gov/ocr/breach/",
                    exactSourceLink = true
                )
            )
        )
    }
    @Test fun waveExactTxListingNever() {
        assertTrue(
            !BreachMetadata.isExactSourceLink(
                fakeAlert(exactSourceLink = true)
            )
        )
    }
    @Test fun waveExactHibpAnchor() {
        assertTrue(
            BreachMetadata.isExactSourceLink(
                fakeAlert(
                    source = "Have I Been Pwned",
                    url = "https://haveibeenpwned.com/PwnedWebsites#Example"
                )
            )
        )
        assertTrue(
            !BreachMetadata.isExactSourceLink(
                fakeAlert(
                    source = "Have I Been Pwned",
                    url = "https://haveibeenpwned.com/PwnedWebsites"
                )
            )
        )
    }
    @Test fun waveExactCaNoticePath() {
        assertTrue(
            BreachMetadata.isExactSourceLink(
                fakeAlert(
                    source = "California Attorney General",
                    url = "https://oag.ca.gov/ecrime/databreach/reports/sb24-000000"
                )
            )
        )
    }
    @Test fun waveExactHomepageNever() {
        assertTrue(
            !BreachMetadata.isExactSourceLink(
                fakeAlert(
                    source = "BleepingComputer",
                    url = "https://www.bleepingcomputer.com/"
                )
            )
        )
    }

    // ---- wave: breachDate (5 net; HHS case already exists) ----
    @Test fun waveBreachDateHibpIso() {
        assertEquals(
            "2024-01-02",
            BreachMetadata.breachDate(
                fakeAlert(summary = "Exposed: Names. Breach date: 2024-01-02.")
            )
        )
    }
    @Test fun waveBreachDateCaSingle() {
        assertEquals(
            "2024-01-02",
            BreachMetadata.breachDate(
                fakeAlert(summary = "Breach date(s): 01/02/2024. Filed.")
            )
        )
    }
    @Test fun waveBreachDateCaRange() {
        assertEquals(
            "2024-01-02, 2024-02-03",
            BreachMetadata.breachDate(
                fakeAlert(
                    summary = "Breach date(s): 01/02/2024, 02/03/2024. Filed."
                )
            )
        )
    }
    @Test fun waveBreachDateBadCaDate() {
        assertEquals(
            "Not stated in source report",
            BreachMetadata.breachDate(
                fakeAlert(summary = "Breach date(s): 13/40/2024. Filed.")
            )
        )
    }
    @Test fun waveBreachDateReportedNeverBreach() {
        assertEquals(
            "Not stated in source report",
            BreachMetadata.breachDate(
                fakeAlert(
                    summary = "Official filing.",
                    publishedAt = "2026-12-01T00:00:00Z"
                )
            )
        )
    }

    // ---- wave: affected label/unit/pill (7 net) ----
    @Test fun waveAffectedUnits() {
        assertEquals(
            "1,000 Texans affected",
            BreachMetadata.affectedLabel(fakeAlert(affectedCount = 1000))
        )
        assertEquals(
            "1,000 individuals affected",
            BreachMetadata.affectedLabel(
                fakeAlert(
                    source = "HHS OCR HIPAA Breach Portal",
                    affectedCount = 1000
                )
            )
        )
        assertEquals(
            "1,000 accounts affected",
            BreachMetadata.affectedLabel(
                fakeAlert(
                    source = "Have I Been Pwned", affectedCount = 1000
                )
            )
        )
    }
    @Test fun waveAffectedTitleCountParse() {
        assertEquals(
            1234L,
            BreachMetadata.affectedCount(
                fakeAlert(title = "Example (1,234 accounts)")
            )
        )
    }
    @Test fun waveAffectedZeroNull() {
        assertEquals(null, BreachMetadata.affectedLabel(fakeAlert()))
        assertEquals(null, BreachMetadata.affectedPill(fakeAlert()))
    }
    @Test fun wavePill999() {
        assertEquals(
            "999 Texans affected",
            BreachMetadata.affectedPill(fakeAlert(affectedCount = 999))
        )
    }
    @Test fun wavePill1K() {
        assertEquals(
            "1K Texans affected",
            BreachMetadata.affectedPill(fakeAlert(affectedCount = 1000))
        )
    }
    @Test fun wavePillMillions() {
        assertEquals(
            "1M Texans affected",
            BreachMetadata.affectedPill(
                fakeAlert(affectedCount = 1_000_000)
            )
        )
        assertEquals(
            "1.2M Texans affected",
            BreachMetadata.affectedPill(
                fakeAlert(affectedCount = 1_200_000)
            )
        )
    }
    @Test fun wavePillClaimedScope() {
        assertEquals(
            "5K affected (claimed)",
            BreachMetadata.affectedPill(
                claim("").copy(affectedCount = 5000)
            )
        )
    }

    // ---- wave: country/state (6 net) ----
    @Test fun waveCountryExplicitCode() {
        assertEquals(
            "GB", BreachMetadata.countryCode(fakeAlert(countryCode = "gb"))
        )
    }
    @Test fun waveCountryNaUnknown() {
        assertEquals(
            "Unknown",
            BreachMetadata.countryCode(
                fakeAlert(
                    countryCode = "NA",
                    summary = "Sector: Other | Country: NA."
                )
            )
        )
    }
    @Test fun waveCountryFromSummary() {
        assertEquals(
            "PK",
            BreachMetadata.countryCode(
                fakeAlert(
                    countryCode = "",
                    summary = "Sector: Other | Country: PK."
                )
            )
        )
    }
    @Test fun waveStateCisaNationwideClaimNotStated() {
        assertEquals(
            "US · Nationwide",
            BreachMetadata.usStateLabel(
                fakeAlert(
                    source = "CISA KEV", verificationTier = "CISA KEV",
                    usState = ""
                )
            )
        )
        assertEquals(
            "US · State not stated",
            BreachMetadata.usStateLabel(claim(""))
        )
    }
    @Test fun waveStateTxAndUnknownLabels() {
        assertEquals("US · TX", BreachMetadata.usStateLabel(fakeAlert()))
        assertEquals(
            "Country not stated", BreachMetadata.countryLabel("Unknown")
        )
    }
    @Test fun waveStateCountsNationwideLast() {
        val counts = BreachMetadata.usStateCounts(
            listOf(
                claim("", id = "a"), claim("", id = "b"),
                claim("", id = "c"),
                fakeAlert(id = "d"),
                fakeAlert(id = "e", usState = "CA")
            )
        )
        assertEquals("Nationwide" to 3, counts.last())
        assertEquals("CA", counts.first().first)
    }

    // ---- wave: stale/newest (8) ----
    private val nowMs: Long =
        java.time.Instant.parse("2026-12-19T12:00:00Z").toEpochMilli()
    private fun health(
        status: String = "ok",
        lastSuccess: String = "",
        newest: String = "",
        source: String = "Ransomware.live"
    ) = SourceHealth(
        source = source, status = status,
        lastSuccessAt = lastSuccess, newestRecordAt = newest
    )

    @Test fun waveStaleExactly48hSilent() {
        assertEquals(
            null,
            BreachMetadata.staleWarning(
                health(lastSuccess = "2026-12-17T12:00:00Z"), nowMs
            )
        )
    }
    @Test fun waveStale48hPlus1sWarns() {
        val w = BreachMetadata.staleWarning(
            health(lastSuccess = "2026-12-17T11:59:59Z"), nowMs
        )
        assertTrue(w != null)
        assertEquals(BreachMetadata.HealthLevel.AMBER, w!!.second)
    }
    @Test fun waveStaleSkippedOfflineNever() {
        assertEquals(
            null, BreachMetadata.staleWarning(
                health(status = "skipped"), nowMs
            )
        )
        assertEquals(
            null, BreachMetadata.staleWarning(
                health(status = "offline"), nowMs
            )
        )
    }
    @Test fun waveStaleBlankSuccessRed() {
        val w = BreachMetadata.staleWarning(health(), nowMs)
        assertEquals(BreachMetadata.HealthLevel.RED, w!!.second)
    }
    @Test fun waveStaleBadTimestampAmber() {
        val w = BreachMetadata.staleWarning(
            health(lastSuccess = "not-a-time"), nowMs
        )
        assertEquals(BreachMetadata.HealthLevel.AMBER, w!!.second)
    }
    @Test fun waveNewestFast14d() {
        val fresh = BreachMetadata.newestRecordLine(
            health(newest = "2026-12-05T12:00:00Z"), nowMs
        )
        assertEquals(BreachMetadata.HealthLevel.MUTED, fresh!!.second)
        val old = BreachMetadata.newestRecordLine(
            health(newest = "2026-12-04T12:00:00Z"), nowMs
        )
        assertEquals(BreachMetadata.HealthLevel.AMBER, old!!.second)
    }
    @Test fun waveNewestSlowOfficial60d() {
        val line = BreachMetadata.newestRecordLine(
            health(
                newest = "2026-10-25T12:00:00Z",
                source = "HHS OCR HIPAA Breach Portal"
            ), nowMs
        )
        assertEquals(BreachMetadata.HealthLevel.MUTED, line!!.second)
        val older = BreachMetadata.newestRecordLine(
            health(
                newest = "2026-10-10T12:00:00Z",
                source = "HHS OCR HIPAA Breach Portal"
            ), nowMs
        )
        assertEquals(BreachMetadata.HealthLevel.AMBER, older!!.second)
    }
    @Test fun waveNewestErrorStatusNotAmber() {
        val line = BreachMetadata.newestRecordLine(
            health(
                status = "error", newest = "2026-11-01T12:00:00Z"
            ), nowMs
        )
        assertEquals(BreachMetadata.HealthLevel.MUTED, line!!.second)
    }

    // ---- wave: share texts (4 net) ----
    @Test fun waveShareReportClaimCaution() {
        val text = BreachMetadata.shareReportText(claim("Healthcare"))
        assertTrue(text.contains("Verification status: Ransomware Claim"))
        assertTrue(text.contains("unverified ransomware-group claim"))
        assertTrue(text.contains("homepage/listing page"))
    }
    @Test fun waveShareUnsafeLinkOmittedWithReason() {
        val text = BreachMetadata.shareReportText(
            fakeAlert(url = "https://unknown-host.example/leak.zip")
        )
        assertTrue(text.contains("Exact public source link: not included"))
        assertTrue(text.contains("Reason:"))
        assertTrue(!text.contains("unknown-host.example"))
    }
    @Test fun waveVictimWarningThreeLanguagesUnconfirmed() {
        val alert = claim("Healthcare")
        assertTrue(
            BreachMetadata.victimWarningText(
                alert, BreachMetadata.WarningLanguage.ENGLISH
            ).contains("not confirmed")
        )
        assertTrue(
            BreachMetadata.victimWarningText(
                alert, BreachMetadata.WarningLanguage.ROMAN_URDU
            ).contains("tasdeeq nahi")
        )
        assertTrue(
            BreachMetadata.victimWarningText(
                alert, BreachMetadata.WarningLanguage.URDU
            ).contains("تصدیق نہیں")
        )
    }
    @Test fun waveCopyAdvisoryCautionAndMalwareNote() {
        val copy = BreachMetadata.copyAdvisoryText(claim("Healthcare"))
        assertTrue(copy.contains("Status: Ransomware Claim"))
        assertTrue(copy.contains("unverified ransomware-group claim"))
        val malware = fakeAlert(
            source = "Have I Been Pwned", hibpKind = "malware",
            hibpVerified = true,
            url = "https://haveibeenpwned.com/PwnedWebsites#Example"
        )
        assertTrue(
            BreachMetadata.shareReportText(malware)
                .contains("malware-collected data")
        )
        assertTrue(
            BreachMetadata.copyAdvisoryText(malware)
                .contains("malware-collected data")
        )
    }
}
