package com.breachwatch.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.MessageDigest

/**
 * ARTEX article (v3.2.2): parser, card visibility, share text,
 * backup decision, source allowlist, and the shipped asset
 * itself (hash + hard-line scan). Planned cases are pinned
 * here; only tests that actually run are ever counted.
 */
class ArtexArticleTest {

    private fun assetFile(): File {
        val candidates = listOf(
            File("src/main/assets/articles/artex_urdu_v1.md"),
            File("app/src/main/assets/articles/artex_urdu_v1.md")
        )
        return candidates.firstOrNull { it.isFile }
            ?: error("artex asset not found from ${File(".").absolutePath}")
    }

    private fun assetText(): String = assetFile().readText(Charsets.UTF_8)

    // ---------- Parser ----------
    @Test fun parserHeadings() {
        val b = ArticleParser.parse("# T\n\n## A\n\n### B\n")
        assertEquals(ArticleBlock.Heading(1, "T"), b[0])
        assertEquals(ArticleBlock.Heading(2, "A"), b[1])
        assertEquals(ArticleBlock.Heading(3, "B"), b[2])
    }

    @Test fun parserJoinsSentenceLines() {
        val b = ArticleParser.parse("پہلا جملہ۔\nدوسرا جملہ۔\n")
        assertEquals(1, b.size)
        assertEquals(
            ArticleBlock.Paragraph("پہلا جملہ۔ دوسرا جملہ۔"), b[0]
        )
    }

    @Test fun parserBlankLineNewParagraph() {
        val b = ArticleParser.parse("ایک\n\nدو\n")
        assertEquals(2, b.size)
    }

    @Test fun parserSourceLine() {
        val b = ArticleParser.parse(
            "1. ماخذ، 2026، وصف: https://example.com/a-b\n"
        )
        val s = b[0] as ArticleBlock.Source
        assertEquals(1, s.number)
        assertEquals("https://example.com/a-b", s.url)
        assertTrue(s.description.contains("ماخذ"))
    }

    @Test fun parserEmpty() {
        assertEquals(0, ArticleParser.parse("").size)
        assertEquals(0, ArticleParser.parse("\n\n  \n").size)
    }

    @Test fun parserOnlyHeading() {
        assertEquals(1, ArticleParser.parse("## خلاصہ").size)
    }

    @Test fun parserCrlf() {
        val b = ArticleParser.parse("# T\r\n\r\nمتن\r\n")
        assertEquals(2, b.size)
    }

    @Test fun parserNoTrailingNewline() {
        val b = ArticleParser.parse("## A\n\nمتن")
        assertEquals(ArticleBlock.Paragraph("متن"), b[1])
    }

    @Test fun parserKeepsEnglishParentheses() {
        val b = ArticleParser.parse("آرٹیکس (ARTEX) نظام۔\n")
        assertEquals(
            ArticleBlock.Paragraph("آرٹیکس (ARTEX) نظام۔"), b[0]
        )
    }

    @Test fun citationsUniqueInOrder() {
        assertEquals(
            listOf(1, 3, 10),
            ArticleParser.citationsIn("x [1] y [3] z [1] w [10]")
        )
    }

    @Test fun citationsNone() {
        assertEquals(emptyList<Int>(), ArticleParser.citationsIn("متن"))
    }

    @Test fun sourceBlockIndexFoundAndMissing() {
        val b = ArticleParser.parse(
            "1. وصف: https://example.com/1\n" +
                "2. وصف: https://example.com/2\n"
        )
        assertEquals(1, ArticleParser.sourceBlockIndex(b, 2))
        assertEquals(-1, ArticleParser.sourceBlockIndex(b, 11))
    }

    // ---------- Shipped asset ----------
    @Test fun assetHashMatchesPaper() {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(assetFile().readBytes())
            .joinToString("") { "%02x".format(it) }
        assertEquals(ArtexArticle.PAPER_SHA256, digest)
    }

    @Test fun assetBlockCounts() {
        val b = ArticleParser.parse(assetText())
        assertEquals(1, b.count {
            it is ArticleBlock.Heading && it.level == 1
        })
        assertEquals(11, b.count {
            it is ArticleBlock.Heading && it.level == 2
        })
        assertEquals(11, b.count {
            it is ArticleBlock.Heading && it.level == 3
        })
        assertEquals(10, b.count { it is ArticleBlock.Source })
    }

    @Test fun assetTitleIsCardTitle() {
        val b = ArticleParser.parse(assetText())
        val h1 = b.first() as ArticleBlock.Heading
        assertEquals(ArtexArticle.TITLE, h1.text)
    }

    @Test fun assetSourcesExactAllowlist() {
        val urls = ArticleParser.parse(assetText())
            .filterIsInstance<ArticleBlock.Source>()
            .sortedBy { it.number }.map { it.url }
        assertEquals(ArtexArticle.SOURCE_URLS, urls)
    }

    @Test fun assetEveryCitationHasSource() {
        val b = ArticleParser.parse(assetText())
        val cited = b.filterIsInstance<ArticleBlock.Paragraph>()
            .flatMap { ArticleParser.citationsIn(it.text) }.toSet()
        assertTrue(cited.isNotEmpty())
        assertTrue(cited.all { it in 1..10 })
        assertTrue(cited.all {
            ArticleParser.sourceBlockIndex(b, it) >= 0
        })
    }

    @Test fun assetHardLineScan() {
        val text = assetText().lowercase()
        for (word in listOf(
            "download", "install", "setup", "prompt",
            "ڈاؤن لوڈ", "انسٹال", "سیٹ اپ", "پرامپٹ"
        )) {
            assertFalse("forbidden word: $word", text.contains(word))
        }
    }

    @Test fun assetSourceSixNotFbiOfficial() {
        val s = ArticleParser.parse(assetText())
            .filterIsInstance<ArticleBlock.Source>()
            .first { it.number == 6 }
        assertFalse(s.url.contains("fbi.gov"))
        assertTrue(s.description.contains("ایف بی آئی"))
    }

    @Test fun sourceUrlsAllHttpsPublic() {
        assertEquals(10, ArtexArticle.SOURCE_URLS.size)
        assertTrue(ArtexArticle.SOURCE_URLS.all {
            it.startsWith("https://")
        })
        assertEquals(
            ArtexArticle.SOURCE_URLS.size,
            ArtexArticle.SOURCE_URLS.distinct().size
        )
    }

    // ---------- Card visibility ----------
    @Test fun cardDefaultVisible() {
        assertTrue(ArtexArticle.cardVisible("", "ALL", "ALL", false))
    }

    @Test fun cardSearchArtexVisible() {
        assertTrue(ArtexArticle.cardVisible("ARTEX", "ALL", "ALL", false))
    }

    @Test fun cardSearchUrduVisible() {
        assertTrue(ArtexArticle.cardVisible("آرٹیکس", "ALL", "ALL", false))
        assertTrue(ArtexArticle.cardVisible("مضمون", "ALL", "ALL", false))
        assertTrue(ArtexArticle.cardVisible("تحقیق", "ALL", "ALL", false))
    }

    @Test fun cardSearchEnglishVisible() {
        assertTrue(ArtexArticle.cardVisible("article", "ALL", "ALL", false))
        assertTrue(ArtexArticle.cardVisible("research", "ALL", "ALL", false))
    }

    @Test fun cardSearchNonMatchHidden() {
        assertFalse(ArtexArticle.cardVisible("hospital", "ALL", "ALL", false))
    }

    @Test fun cardSeverityFilterHidden() {
        assertFalse(ArtexArticle.cardVisible("", "CRITICAL", "ALL", false))
        assertFalse(ArtexArticle.cardVisible("", "WATCHLIST", "ALL", false))
    }

    @Test fun cardStateFilterHidden() {
        assertFalse(ArtexArticle.cardVisible("", "ALL", "TX", false))
    }

    @Test fun cardDismissedHidden() {
        assertFalse(ArtexArticle.cardVisible("", "ALL", "ALL", true))
    }

    @Test fun cardDismissedBeatsSearchMatch() {
        assertFalse(ArtexArticle.cardVisible("artex", "ALL", "ALL", true))
    }

    // ---------- Share text ----------
    @Test fun shareHasTitleSummaryNotAlert() {
        val t = ArtexArticle.shareText()
        assertTrue(t.contains(ArtexArticle.TITLE))
        assertTrue(t.contains(ArtexArticle.SUMMARY))
        assertTrue(t.contains("کوئی الرٹ نہیں"))
    }

    @Test fun shareHasAllTenExactUrls() {
        val t = ArtexArticle.shareText()
        ArtexArticle.SOURCE_URLS.forEach { assertTrue(t.contains(it)) }
    }

    @Test fun shareNoSeverityWords() {
        val t = ArtexArticle.shareText()
        for (w in listOf("CRITICAL", "HIGH", "MEDIUM", "severity")) {
            assertFalse(t.contains(w))
        }
    }

    @Test fun shareNoDownloadLinkOrPaperBody() {
        val t = ArtexArticle.shareText()
        assertFalse(t.lowercase().contains("download"))
        assertFalse(t.contains("releases/download"))
        assertTrue(t.length < 3000)
    }

    @Test fun cardTextNoSeverityClaim() {
        val t = ArtexArticle.LABEL + ArtexArticle.TITLE +
            ArtexArticle.SUMMARY + ArtexArticle.META_LINE
        for (w in listOf("CRITICAL", "HIGH", "MEDIUM")) {
            assertFalse(t.contains(w))
        }
    }

    // ---------- Backup decision ----------
    @Test fun backupStatedValuesWin() {
        assertEquals(
            true to true,
            ArtexArticle.stateAfterRestore(true, true, false, false)
        )
        assertEquals(
            false to false,
            ArtexArticle.stateAfterRestore(false, false, true, true)
        )
    }

    @Test fun backupAbsentKeepsCurrent() {
        assertEquals(
            true to false,
            ArtexArticle.stateAfterRestore(null, null, true, false)
        )
    }

    @Test fun backupPartialFieldKeepsOther() {
        assertEquals(
            true to true,
            ArtexArticle.stateAfterRestore(true, null, false, true)
        )
    }

    @Test fun assetParagraphAndContentsCounts() {
        val b = ArticleParser.parse(assetText())
        assertEquals(43, b.count { it is ArticleBlock.Paragraph })
        assertEquals(22, b.count {
            it is ArticleBlock.Heading && it.level >= 2
        })
        assertEquals(76, b.size)
    }

    @Test fun assetSizeExact() {
        assertEquals(31428L, assetFile().length())
    }

    @Test fun assetCitationsCoverAllTen() {
        val cited = ArticleParser.parse(assetText())
            .filterIsInstance<ArticleBlock.Paragraph>()
            .flatMap { ArticleParser.citationsIn(it.text) }.toSet()
        assertEquals((1..10).toSet(), cited)
    }

    @Test fun assetSourceDescriptionsNonBlank() {
        ArticleParser.parse(assetText())
            .filterIsInstance<ArticleBlock.Source>()
            .forEach { assertTrue(it.description.isNotBlank()) }
    }

    @Test fun parserLongUrlLine() {
        val url = "https://example.com/" + "a".repeat(120)
        val b = ArticleParser.parse("3. وصف: $url\n")
        assertEquals(url, (b[0] as ArticleBlock.Source).url)
    }

    @Test fun searchBlankNeverMatches() {
        assertFalse(ArtexArticle.searchMatches(""))
        assertFalse(ArtexArticle.searchMatches("   "))
    }

    @Test fun shareNumberedSources() {
        val t = ArtexArticle.shareText()
        assertTrue(t.contains("1. " + ArtexArticle.SOURCE_URLS[0]))
        assertTrue(t.contains("10. " + ArtexArticle.SOURCE_URLS[9]))
    }

    @Test fun labelAndMetaTruthful() {
        assertTrue(ArtexArticle.LABEL.contains("آگاہی مضمون"))
        assertTrue(ArtexArticle.META_LINE.contains("9 حصے"))
        assertTrue(ArtexArticle.META_LINE.contains("10 ذرائع"))
    }

    @Test fun titleNamesArtex() {
        assertTrue(ArtexArticle.TITLE.contains("ARTEX"))
        assertTrue(ArtexArticle.TITLE.contains("آرٹیکس"))
    }

    @Test fun cardSearchMatchStillHiddenBySeverity() {
        assertFalse(
            ArtexArticle.cardVisible("artex", "HIGH", "ALL", false)
        )
    }

    @Test fun backupDamagedNullsKeepDismissed() {
        assertEquals(
            false to true,
            ArtexArticle.stateAfterRestore(null, null, false, true)
        )
    }
}
