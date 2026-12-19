package com.breachwatch.app.data

import org.junit.Assert.assertEquals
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
