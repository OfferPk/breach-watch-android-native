package com.breachwatch.app.share

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import androidx.core.content.FileProvider
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
import com.breachwatch.app.ui.theme.BreachColors
import com.breachwatch.app.ui.theme.BreachPalettes
import com.breachwatch.app.ui.theme.severityStyle
import java.io.File
import java.io.FileOutputStream

/**
 * 1-tap shareable alert card: renders a dark-themed 1080x1350 PNG locally
 * with Android Canvas (no external library) and opens the native share
 * sheet. Metadata labels only - never actual personal data values, and
 * never a leak-file or dark-web link. The only link that may appear in the
 * caption is the exact public reporting source link.
 */
object AlertCardSharer {

    private const val WIDTH = 1080
    private const val HEIGHT = 1350

    // Share card is always the dark branded palette, whatever
    // theme the phone is in (light blueprint §2): it forwards
    // into WhatsApp/reports where one identity and measured
    // contrast must hold. Colours come from the same token
    // table as the screens, never a second hex list.
    private val palette = BreachPalettes.Dark

    fun shareAlertCard(
        context: Context,
        alert: BreachAlert,
        relatedCount: Int = 0
    ) {
        val bitmap = renderCard(alert, relatedCount)
        val dir = File(context.cacheDir, "shared_cards").apply { mkdirs() }
        val safeId = alert.id.replace(Regex("[^A-Za-z0-9_-]"), "_").take(60)
        val file = File(dir, "breach-watch-$safeId.png")
        FileOutputStream(file).use { out ->
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
        }
        bitmap.recycle()
        val uri = FileProvider.getUriForFile(
            context, "${context.packageName}.fileprovider", file
        )
        // v3.1 share-truth: caption carries the full caution
        // line, scoped pill and exact-vs-listing link truth.
        val caption = BreachMetadata.shareCaption(alert, relatedCount)
        val share = Intent(Intent.ACTION_SEND).apply {
            type = "image/png"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_TEXT, caption)
            putExtra(
                Intent.EXTRA_SUBJECT,
                if (BreachMetadata.isUnconfirmed(alert)) {
                    "Possible data breach (not confirmed): ${alert.title}"
                } else {
                    "Data breach alert: ${alert.title}"
                }
            )
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(share, "Share alert card"))
    }

    private fun renderCard(alert: BreachAlert, relatedCount: Int = 0): Bitmap {
        val bitmap = Bitmap.createBitmap(WIDTH, HEIGHT, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        val paint = Paint(Paint.ANTI_ALIAS_FLAG)

        // Background
        paint.color = palette.background.toInt()
        canvas.drawRect(0f, 0f, WIDTH.toFloat(), HEIGHT.toFloat(), paint)
        // Accent bar
        paint.color = palette.primary.toInt()
        canvas.drawRect(0f, 0f, WIDTH.toFloat(), 18f, paint)

        val margin = 72f
        val maxWidth = WIDTH - margin * 2
        var y = 120f

        // Severity badge: the one display severity (v2.9), never
        // the old two-label "CRITICAL · HIGH".
        val badgeText = BreachMetadata.displaySeverity(alert)
        // Same severity shape as the app: CRITICAL filled,
        // HIGH/MEDIUM/INFO outlined, measured badge pairs
        // (the old red badge with white text failed contrast).
        val badgeStyle = severityStyle(badgeText, BreachColors(palette))
        paint.typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        paint.textSize = 44f
        val badgeWidth = paint.measureText(badgeText) + 56f
        val badgeRect = RectF(margin, y - 52f, margin + badgeWidth, y + 22f)
        paint.style = Paint.Style.FILL
        paint.color = android.graphics.Color.argb(
            (badgeStyle.background.alpha * 255).toInt(),
            (badgeStyle.background.red * 255).toInt(),
            (badgeStyle.background.green * 255).toInt(),
            (badgeStyle.background.blue * 255).toInt()
        )
        canvas.drawRoundRect(badgeRect, 37f, 37f, paint)
        if (!badgeStyle.filled) {
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = 4f
            paint.color = android.graphics.Color.argb(
                (badgeStyle.border.alpha * 255).toInt(),
                (badgeStyle.border.red * 255).toInt(),
                (badgeStyle.border.green * 255).toInt(),
                (badgeStyle.border.blue * 255).toInt()
            )
            canvas.drawRoundRect(badgeRect, 37f, 37f, paint)
            paint.style = Paint.Style.FILL
        }
        paint.color = android.graphics.Color.argb(
            (badgeStyle.text.alpha * 255).toInt(),
            (badgeStyle.text.red * 255).toInt(),
            (badgeStyle.text.green * 255).toInt(),
            (badgeStyle.text.blue * 255).toInt()
        )
        canvas.drawText(badgeText, margin + 28f, y, paint)
        y += 96f

        // Company / title
        paint.typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        paint.textSize = 72f
        paint.color = palette.onSurface.toInt()
        y = drawWrapped(canvas, paint, alert.title, margin, y, maxWidth, 86f, maxLines = 4)
        y += 28f

        // Country + date
        paint.typeface = Typeface.DEFAULT
        paint.textSize = 46f
        paint.color = palette.primary.toInt()
        val countryLine = BreachMetadata.usStateLabel(alert) +
            "  ·  " + BreachMetadata.publishedDate(alert)
        y = drawWrapped(canvas, paint, countryLine, margin, y, maxWidth, 58f, maxLines = 2)
        // v3.1: verification badge on EVERY record, not only US —
        // the image forwards without its caption, so the image
        // itself must say claim/unverified/advisory.
        run {
            paint.typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            paint.textSize = 40f
            val tierText = BreachMetadata.verificationLabel(alert)
            val tierWidth = paint.measureText(tierText) + 48f
            val unconfirmed = BreachMetadata.isUnconfirmed(alert)
            paint.color = if (unconfirmed) {
                palette.claimBackground.toInt()
            } else palette.verifiedBackground.toInt()
            canvas.drawRoundRect(
                RectF(margin, y - 44f, margin + tierWidth, y + 18f), 31f, 31f, paint
            )
            paint.color = if (unconfirmed) {
                palette.claimText.toInt()
            } else palette.verifiedText.toInt()
            canvas.drawText(tierText, margin + 24f, y, paint)
            y += 76f
            paint.typeface = Typeface.DEFAULT
            paint.textSize = 46f
        }
        BreachMetadata.cautionStrip(alert)?.let { strip ->
            paint.color = palette.affectedText.toInt()
            paint.textSize = 42f
            y = drawWrapped(canvas, paint, strip, margin, y, maxWidth, 54f, maxLines = 2)
            paint.textSize = 46f
        }
        BreachMetadata.affectedPill(alert)?.let {
            paint.color = palette.affectedText.toInt()
            y = drawWrapped(canvas, paint, it, margin, y + 10f, maxWidth, 58f, maxLines = 1)
        }
        if (alert.cisaDueDate.isNotBlank()) {
            paint.color = palette.cisaText.toInt()
            val dueLine = "CISA due date: ${alert.cisaDueDate}" +
                (BreachMetadata.cisaDueBadge(alert)?.let { " · $it" } ?: "")
            y = drawWrapped(canvas, paint, dueLine, margin, y + 10f, maxWidth, 58f, maxLines = 1)
        }
        if (alert.source.contains("California", true) &&
            BreachMetadata.affectedCount(alert) == null
        ) {
            paint.color = palette.secondary.toInt()
            val caLine = if (alert.caDetailStatus == "checked") {
                "Count not stated in notice"
            } else {
                "Count not stated in public list"
            }
            y = drawWrapped(canvas, paint, caLine, margin, y + 10f, maxWidth, 58f, maxLines = 1)
        }
        if (relatedCount > 0) {
            paint.color = palette.secondary.toInt()
            y = drawWrapped(
                canvas, paint,
                "+$relatedCount related official notice in app — counts not added",
                margin, y + 10f, maxWidth, 54f, maxLines = 2
            )
        }
        y += 44f

        // Exposed data types (labels only)
        paint.typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        paint.textSize = 42f
        paint.color = palette.secondary.toInt()
        canvas.drawText("DATA THAT MAY BE EXPOSED", margin, y, paint)
        y += 64f
        paint.typeface = Typeface.DEFAULT
        paint.textSize = 50f
        paint.color = palette.chipText.toInt()
        val labels = BreachMetadata.dataTypeLabels(alert)
        val labelText = if (labels.isEmpty()) {
            "Not confirmed in the source report"
        } else {
            labels.joinToString("  ·  ")
        }
        y = drawWrapped(canvas, paint, labelText, margin, y, maxWidth, 64f, maxLines = 4)
        y += 40f

        // Short summary line
        val summary = alert.summary.replace(Regex("\\s+"), " ").trim().take(220)
        if (summary.isNotEmpty()) {
            paint.textSize = 44f
            paint.color = palette.body.toInt()
            y = drawWrapped(canvas, paint, summary, margin, y, maxWidth, 58f, maxLines = 4)
        }

        // Footer badge
        val footerY = HEIGHT - 120f
        paint.color = palette.surface.toInt()
        canvas.drawRoundRect(
            RectF(margin, footerY - 58f, WIDTH - margin, footerY + 34f), 24f, 24f, paint
        )
        paint.typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        paint.textSize = 44f
        paint.color = palette.primary.toInt()
        canvas.drawText("🛡 Breach Watch", margin + 32f, footerY, paint)
        paint.typeface = Typeface.DEFAULT
        paint.textSize = 36f
        paint.color = palette.secondary.toInt()
        val sourceText = "Source: ${alert.source}" +
            when {
                BreachMetadata.safeSourceUrl(alert) == null -> ""
                BreachMetadata.isExactSourceLink(alert) ->
                    " · exact link in caption"
                else -> " · listing link in caption"
            }
        canvas.drawText(
            sourceText,
            WIDTH - margin - 32f - paint.measureText(sourceText),
            footerY,
            paint
        )
        return bitmap
    }

    private fun drawWrapped(
        canvas: Canvas,
        paint: Paint,
        text: String,
        x: Float,
        startY: Float,
        maxWidth: Float,
        lineHeight: Float,
        maxLines: Int
    ): Float {
        var y = startY
        var remaining = text.trim()
        var lines = 0
        while (remaining.isNotEmpty() && lines < maxLines) {
            val count = paint.breakText(remaining, true, maxWidth, null)
            if (count <= 0) break
            var line = remaining.substring(0, count)
            // Prefer breaking at a word boundary when more text follows.
            if (count < remaining.length) {
                val lastSpace = line.lastIndexOf(' ')
                if (lastSpace > count / 2) line = line.substring(0, lastSpace)
            }
            val isLastLine = lines == maxLines - 1 && line.length < remaining.length
            canvas.drawText(if (isLastLine) line.trimEnd() + "…" else line, x, y, paint)
            remaining = remaining.substring(line.length).trimStart()
            y += lineHeight
            lines++
        }
        return y
    }
}
