package com.breachwatch.app.tools

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Tools safety batch (v3.2): no false SAFE, no false zero.
 * Sample links/passwords only; RDAP/HIBP answers are fixtures,
 * never network.
 */
class ToolsSafetyTest {

    private fun scan(
        input: String, age: Long? = 3000
    ) = LinkScanLogic.analyze(input) { age }

    // ---- Link Scan ----
    @Test fun l01CleanOldDomainNoSignFound() {
        val r = scan("https://example.com/")
        assertEquals(LinkScanLogic.VERDICT_NONE, r.verdict)
        assertFalse(r.incomplete)
        assertEquals("example.com", r.registrableDomain)
    }

    @Test fun l02HttpCaution() {
        assertEquals(
            LinkScanLogic.VERDICT_CAUTION,
            scan("http://example.com/").verdict
        )
    }

    @Test fun l03RawIpHigh() {
        assertEquals(
            LinkScanLogic.VERDICT_HIGH,
            scan("https://203.0.113.10/login").verdict
        )
    }

    @Test fun l04PrivateIpHighWithNetworkLine() {
        val r = scan("https://192.168.1.1/")
        assertEquals(LinkScanLogic.VERDICT_HIGH, r.verdict)
        assertTrue(
            r.checks.any { it.detail.contains("own network") }
        )
    }

    @Test fun l05Ipv6High() {
        assertEquals(
            LinkScanLogic.VERDICT_HIGH,
            scan("https://[2001:db8::1]/").verdict
        )
    }

    @Test fun l06SingleNumberIpKind() {
        assertEquals("public", LinkScanLogic.ipHostKind("2130706433"))
        assertEquals("private", LinkScanLogic.ipHostKind("127.1"))
        assertNull(LinkScanLogic.ipHostKind("example.com"))
    }

    @Test fun l07InvalidIpShapeIncompleteNotSafe() {
        val r = scan("https://999.999.999.999/")
        assertEquals(LinkScanLogic.VERDICT_INCOMPLETE, r.verdict)
        assertTrue(r.incomplete)
    }

    @Test fun l09PunycodeCautionDecodedShown() {
        val r = scan("https://xn--exmple-cua.com/")
        assertEquals(LinkScanLogic.VERDICT_CAUTION, r.verdict)
        assertTrue(r.decodedDomain.isNotEmpty())
    }

    @Test fun l10UnicodeHostIncomplete() {
        val r = scan("https://exämple.com/")
        assertEquals(LinkScanLogic.VERDICT_INCOMPLETE, r.verdict)
    }

    @Test fun l11AtTrickHighRealHostShown() {
        val r = scan("https://example.com@evil-example.com/")
        assertEquals(LinkScanLogic.VERDICT_HIGH, r.verdict)
        assertEquals("evil-example.com", r.domain)
    }

    @Test fun l12CredentialsInLinkFlagged() {
        val r = scan("https://user:sample@example.com/")
        assertTrue(
            r.checks.any {
                it.flagged && it.detail.contains("username/password")
            }
        )
    }

    @Test fun l13KnownShortenerCautionIncomplete() {
        val r = scan("https://bit.ly/example")
        assertEquals(LinkScanLogic.VERDICT_CAUTION, r.verdict)
        assertTrue(r.incomplete)
        assertTrue(
            r.checks.any { it.detail.contains("did not open") }
        )
    }

    @Test fun l14NewShortenerListRbGy() {
        val r = scan("https://rb.gy/example")
        assertEquals(LinkScanLogic.VERDICT_CAUTION, r.verdict)
        assertTrue(r.incomplete)
    }

    @Test fun l15ShortenerSubdomain() {
        val r = scan("https://sub.bit.ly/example")
        assertTrue(r.checks.any { it.label == "URL shortener" && it.flagged })
    }

    @Test fun l16BaitRiskyTldHigh() {
        assertEquals(
            LinkScanLogic.VERDICT_HIGH,
            scan("https://login-verify-example.xyz/").verdict
        )
    }

    @Test fun l17BaitYoungDomainHigh() {
        assertEquals(
            LinkScanLogic.VERDICT_HIGH,
            scan("https://login-verify-example.com/", age = 10).verdict
        )
    }

    @Test fun l18RiverbankWholeWordNoBait() {
        val r = scan("https://riverbank-example.xyz/")
        assertFalse(
            r.checks.any {
                it.label == "Brand bait words in domain" && it.flagged
            }
        )
    }

    @Test fun l19PathWordAloneNoFlag() {
        val r = scan("https://example.com/update")
        assertEquals(LinkScanLogic.VERDICT_NONE, r.verdict)
    }

    @Test fun l20BrandSubdomainRealDomainShown() {
        val r = scan("https://paypal.com.evil-example.com/")
        assertEquals("evil-example.com", r.registrableDomain)
        assertTrue(r.verdict != LinkScanLogic.VERDICT_NONE)
    }

    @Test fun l21DeepSubdomainDotsAloneNoCaution() {
        val r = scan("https://a.b.c.d.example.com/")
        assertEquals(LinkScanLogic.VERDICT_NONE, r.verdict)
    }

    @Test fun l22CoUkRegistrable() {
        assertEquals(
            "example.co.uk",
            LinkScanLogic.registrableDomain("www.example.co.uk")
        )
    }

    @Test fun l23ComPkRegistrable() {
        assertEquals(
            "example.com.pk",
            LinkScanLogic.registrableDomain("namuna.example.com.pk")
        )
    }

    @Test fun l24GithubIoRegistrable() {
        assertEquals(
            "namuna.github.io",
            LinkScanLogic.registrableDomain("namuna.github.io")
        )
    }

    @Test fun l25YoungDomainAloneCaution() {
        assertEquals(
            LinkScanLogic.VERDICT_CAUTION,
            scan("https://example.com/", age = 10).verdict
        )
    }

    @Test fun l26YoungPlusHttpHigh() {
        assertEquals(
            LinkScanLogic.VERDICT_HIGH,
            scan("http://example.com/", age = 10).verdict
        )
    }

    @Test fun l27AgeBoundaries() {
        assertEquals(
            LinkScanLogic.VERDICT_CAUTION,
            scan("https://example.com/", age = 29).verdict
        )
        assertEquals(
            LinkScanLogic.VERDICT_CAUTION,
            scan("https://example.com/", age = 30).verdict
        )
        assertEquals(
            LinkScanLogic.VERDICT_CAUTION,
            scan("https://example.com/", age = 179).verdict
        )
        assertEquals(
            LinkScanLogic.VERDICT_NONE,
            scan("https://example.com/", age = 180).verdict
        )
    }

    @Test fun l28RdapFailureIncompleteNeverGreenPass() {
        val r = scan("https://example.com/", age = null)
        assertTrue(r.incomplete)
        assertTrue(r.checks.any { it.unknown })
    }

    @Test fun l29RdapFailurePlusShortenerBothReasons() {
        val r = scan("https://bit.ly/example", age = null)
        assertEquals(LinkScanLogic.VERDICT_CAUTION, r.verdict)
        assertTrue(r.incomplete)
    }

    @Test fun l30FutureAgeUnknown() {
        val r = scan("https://example.com/", age = -5)
        assertTrue(r.incomplete)
        assertNull(r.domainAgeDays)
    }

    @Test fun l32SchemeOnlyIncomplete() {
        val r = scan("https://")
        assertEquals(LinkScanLogic.VERDICT_INCOMPLETE, r.verdict)
    }

    @Test fun l33NotAUrlIncomplete() {
        val r = scan("not a url")
        assertEquals(LinkScanLogic.VERDICT_INCOMPLETE, r.verdict)
    }

    @Test fun l34SchemeRelativeHostReadIncomplete() {
        val r = scan("//example.com/login")
        assertEquals("example.com", r.domain)
        assertTrue(r.incomplete)
    }

    @Test fun l35JavascriptSchemeHigh() {
        val r = scan("javascript:alert(1)")
        assertEquals(LinkScanLogic.VERDICT_HIGH, r.verdict)
    }

    @Test fun l36FtpAtLeastCaution() {
        assertEquals(
            LinkScanLogic.VERDICT_CAUTION,
            scan("ftp://example.com/").verdict
        )
    }

    @Test fun l37BareDomainAssumedHttpsStated() {
        val r = scan("example.com/login")
        assertEquals("example.com", r.domain)
        assertTrue(
            r.checks.any { it.detail.contains("assumed") }
        )
    }

    @Test fun l38TwoLinksCountedNotDropped() {
        val r = scan(
            "see https://example.com/ and https://example.org/"
        )
        assertEquals(2, r.linkCount)
        assertTrue(r.incomplete)
    }

    @Test fun l39BareDomainInMessageExtracted() {
        val urls = LinkScanLogic.extractUrls(
            "please open example.com/login today"
        )
        assertEquals(listOf("example.com/login"), urls)
    }

    @Test fun l40TrailingPunctuationTrimmed() {
        assertEquals(
            "https://example.com/login",
            LinkScanLogic.extractFirstUrl(
                "open https://example.com/login!"
            )
        )
        assertEquals(
            "https://example.com/login",
            LinkScanLogic.extractFirstUrl(
                "open https://example.com/login?"
            )
        )
    }

    @Test fun l41UnusualPortFlagged() {
        val r = scan("https://example.com:8443/")
        assertTrue(
            r.checks.any { it.label == "Unusual port" && it.flagged }
        )
    }

    @Test fun l42BackslashAmbiguousIncomplete() {
        val r = scan("https://example.com\\@evil-example.com/")
        assertEquals(LinkScanLogic.VERDICT_INCOMPLETE, r.verdict)
    }

    @Test fun l47RdapGetsRegistrableOnly() {
        var seenDomain: String? = null
        LinkScanLogic.analyze(
            "https://login.example.co.uk/path?secret=sample"
        ) { domain -> seenDomain = domain; 3000 }
        assertEquals("example.co.uk", seenDomain)
    }

    // ---- Pass Check ----
    private fun rangeBody(
        suffix: String, count: Int?, lines: Int = 128
    ): String {
        val filler = (0 until lines).map { i ->
            "%035X".format(i + 1) + ":0"
        }.toMutableList()
        if (count != null) {
            filler[0] = "$suffix:$count"
        }
        return filler.joinToString("\n")
    }

    @Test fun p01MatchCountReturned() {
        val (_, suffix) = PasswordCheckLogic.sha1Parts("sample-pass-1")
        assertEquals(
            5,
            PasswordCheckLogic.parseRangeResponse(
                rangeBody(suffix, 5), suffix
            )
        )
    }

    @Test fun p02NoMatchValidAnswerZero() {
        val (_, suffix) = PasswordCheckLogic.sha1Parts("sample-pass-2")
        assertEquals(
            0,
            PasswordCheckLogic.parseRangeResponse(
                rangeBody(suffix, null), suffix
            )
        )
        assertFalse(
            PasswordCheckLogic.NOT_FOUND_TEXT.contains("Good news")
        )
    }

    @Test fun p03EmptyBodyInvalidNotZero() {
        val (_, suffix) = PasswordCheckLogic.sha1Parts("sample-pass-3")
        assertNull(
            PasswordCheckLogic.parseRangeResponse("", suffix)
        )
    }

    @Test fun p04TruncatedBodyInvalid() {
        val (_, suffix) = PasswordCheckLogic.sha1Parts("sample-pass-4")
        assertNull(
            PasswordCheckLogic.parseRangeResponse(
                rangeBody(suffix, 0, lines = 10), suffix
            )
        )
        assertNull(
            PasswordCheckLogic.parseRangeResponse(
                rangeBody(suffix, 0) + "\nABC123", suffix
            )
        )
    }

    @Test fun p05MatchCountNotNumberInvalid() {
        val (_, suffix) = PasswordCheckLogic.sha1Parts("sample-pass-5")
        val body = rangeBody(suffix, null)
            .replaceFirst(Regex("""^[0-9A-F]{35}:0"""), "$suffix:abc")
        assertNull(
            PasswordCheckLogic.parseRangeResponse(body, suffix)
        )
    }

    @Test fun p06NegativeCountInvalid() {
        val (_, suffix) = PasswordCheckLogic.sha1Parts("sample-pass-6")
        val body = rangeBody(suffix, null)
            .replaceFirst(Regex("""^[0-9A-F]{35}:0"""), "$suffix:-5")
        assertNull(
            PasswordCheckLogic.parseRangeResponse(body, suffix)
        )
    }

    @Test fun p07OverflowCountInvalid() {
        val (_, suffix) = PasswordCheckLogic.sha1Parts("sample-pass-7")
        val body = rangeBody(suffix, null).replaceFirst(
            Regex("""^[0-9A-F]{35}:0"""),
            "$suffix:99999999999999999999"
        )
        assertNull(
            PasswordCheckLogic.parseRangeResponse(body, suffix)
        )
    }

    @Test fun p08PaddingZeroNotExposure() {
        val (_, suffix) = PasswordCheckLogic.sha1Parts("sample-pass-8")
        assertEquals(
            0,
            PasswordCheckLogic.parseRangeResponse(
                rangeBody(suffix, 0), suffix
            )
        )
    }

    @Test fun p09RateLimitedOutcome() {
        val (_, suffix) = PasswordCheckLogic.sha1Parts("sample-pass-9")
        val outcome = PasswordCheckLogic.outcomeFor(429, null, suffix)
        assertTrue(
            outcome is PasswordCheckLogic.Outcome.Failed &&
                outcome.failure ==
                PasswordCheckLogic.Failure.RATE_LIMITED
        )
    }

    @Test fun p10ServerErrorNotNotFound() {
        val (_, suffix) = PasswordCheckLogic.sha1Parts("sample-pass-10")
        val outcome = PasswordCheckLogic.outcomeFor(500, null, suffix)
        assertTrue(outcome is PasswordCheckLogic.Outcome.Failed)
    }

    @Test fun p13OnlyFiveCharPrefixLeaves() {
        val (prefix, suffix) =
            PasswordCheckLogic.sha1Parts("sample-pass-13")
        assertEquals(5, prefix.length)
        assertEquals(35, suffix.length)
        assertTrue(prefix.all { it in "0123456789ABCDEF" })
    }

    @Test fun p16SpacePasswordHashedAsIs() {
        val spaced = PasswordCheckLogic.sha1Parts(" sample ")
        val trimmed = PasswordCheckLogic.sha1Parts("sample")
        assertFalse(spaced == trimmed)
        val onlySpaces = PasswordCheckLogic.sha1Parts("   ")
        assertEquals(5, onlySpaces.first.length)
    }

    @Test fun p31CountOneSingular() {
        assertTrue(
            PasswordCheckLogic.exposedText(1).contains("1 time ")
        )
    }

    @Test fun p32CountThousandsSeparator() {
        assertTrue(
            PasswordCheckLogic.exposedText(1234567)
                .contains("1,234,567")
        )
    }
}
