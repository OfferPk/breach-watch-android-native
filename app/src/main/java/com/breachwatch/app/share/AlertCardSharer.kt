package com.breachwatch.app.share

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import androidx.core.content.FileProvider
import com.breachwatch.app.data.BreachAlert
import com.breachwatch.app.data.BreachMetadata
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

    fun shareAlertCard(context: Context, alert: BreachAlert) {
        val bitmap = renderCard(alert)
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
        val labels = BreachMetadata.dataTypeLabels(alert)
        val displaySeverity = BreachMetadata.displaySeverity(alert)
        val caption = buildString {
            // v2.9: an unconfirmed claim no longer headlines the
            // share card as a confirmed "data breach".
            append(
                when (BreachMetadata.verificationLabel(alert)) {
                    "Ransomware Claim" ->
                        "⚠️ $displaySeverity unverified claim: ${alert.title}"
                    else -> if (BreachMetadata.isUnconfirmed(alert)) {
                        "⚠️ $displaySeverity possible breach " +
                            "(not confirmed): ${alert.title}"
                    } else {
                        "⚠️ $displaySeverity data breach: ${alert.title}"
                    }
                }
            )
            append("\n${BreachMetadata.usStateLabel(alert)}")
            BreachMetadata.affectedPill(alert)?.let { append(" · $it") }
            append(" · ${BreachMetadata.verificationLabel(alert)}")
            BreachMetadata.hibpKindLine(alert)?.let { append("\n$it") }
            append(" · ${BreachMetadata.publishedDate(alert)}")
            if (labels.isNotEmpty()) {
                val exposedLabel = when {
                    BreachMetadata.verificationLabel(alert) ==
                        "Ransomware Claim" -> "Claimed exposed"
                    BreachMetadata.isUnconfirmed(alert) -> "Reported exposed"
                    else -> "Exposed"
                }
                append("\n$exposedLabel: ${labels.joinToString(", ")}")
            }
            append("\nNever share your OTP, PIN, CVV or full card number.")
            BreachMetadata.safeSourceUrl(alert)?.let { append("\nSource: $it") }
            append("\nShared via Breach Watch")
        }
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

    private fun renderCard(alert: BreachAlert): Bitmap {
        val bitmap = Bitmap.createBitmap(WIDTH, HEIGHT, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        val paint = Paint(Paint.ANTI_ALIAS_FLAG)

        // Background
        paint.color = Color.parseColor("#0B1120")
        canvas.drawRect(0f, 0f, WIDTH.toFloat(), HEIGHT.toFloat(), paint)
        // Accent bar
        paint.color = Color.parseColor("#38BDF8")
        canvas.drawRect(0f, 0f, WIDTH.toFloat(), 18f, paint)

        val margin = 72f
        val maxWidth = WIDTH - margin * 2
        var y = 120f

        // Severity badge: the one display severity (v2.9), never
        // the old two-label "CRITICAL · HIGH".
        val badgeText = BreachMetadata.displaySeverity(alert)
        val badgeColor = when (badgeText) {
            "CRITICAL", "HIGH" -> "#EF4444"
            "MEDIUM" -> "#F59E0B"
            else -> "#22C55E"
        }
        paint.typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        paint.textSize = 44f
        val badgeWidth = paint.measureText(badgeText) + 56f
        paint.color = Color.parseColor(badgeColor)
        canvas.drawRoundRect(RectF(margin, y - 52f, margin + badgeWidth, y + 22f), 37f, 37f, paint)
        paint.color = Color.WHITE
        canvas.drawText(badgeText, margin + 28f, y, paint)
        y += 96f

        // Company / title
        paint.typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        paint.textSize = 72f
        paint.color = Color.WHITE
        y = drawWrapped(canvas, paint, alert.title, margin, y, maxWidth, 86f, maxLines = 4)
        y += 28f

        // Country + date
        paint.typeface = Typeface.DEFAULT
        paint.textSize = 46f
        paint.color = Color.parseColor("#38BDF8")
        val countryLine = BreachMetadata.usStateLabel(alert) +
            "  ·  " + BreachMetadata.publishedDate(alert)
        y = drawWrapped(canvas, paint, countryLine, margin, y, maxWidth, 58f, maxLines = 2)
        if (BreachMetadata.isUs(alert)) {
            // Official US Filing / CISA KEV badge on the share card.
            paint.typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            paint.textSize = 40f
            val tierText = BreachMetadata.verificationLabel(alert)
            val tierWidth = paint.measureText(tierText) + 48f
            paint.color = Color.parseColor("#14532D")
            canvas.drawRoundRect(
                RectF(margin, y - 44f, margin + tierWidth, y + 18f), 31f, 31f, paint
            )
            paint.color = Color.parseColor("#86EFAC")
            canvas.drawText(tierText, margin + 24f, y, paint)
            y += 76f
            paint.typeface = Typeface.DEFAULT
            paint.textSize = 46f
        }
        BreachMetadata.affectedPill(alert)?.let {
            paint.color = Color.parseColor("#FBBF24")
            y = drawWrapped(canvas, paint, it, margin, y + 10f, maxWidth, 58f, maxLines = 1)
        }
        y += 44f

        // Exposed data types (labels only)
        paint.typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        paint.textSize = 42f
        paint.color = Color.parseColor("#94A3B8")
        canvas.drawText("DATA THAT MAY BE EXPOSED", margin, y, paint)
        y += 64f
        paint.typeface = Typeface.DEFAULT
        paint.textSize = 50f
        paint.color = Color.parseColor("#E2E8F0")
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
            paint.color = Color.parseColor("#CBD5E1")
            y = drawWrapped(canvas, paint, summary, margin, y, maxWidth, 58f, maxLines = 4)
        }

        // Footer badge
        val footerY = HEIGHT - 120f
        paint.color = Color.parseColor("#111827")
        canvas.drawRoundRect(
            RectF(margin, footerY - 58f, WIDTH - margin, footerY + 34f), 24f, 24f, paint
        )
        paint.typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        paint.textSize = 44f
        paint.color = Color.parseColor("#38BDF8")
        canvas.drawText("🛡 Breach Watch", margin + 32f, footerY, paint)
        paint.typeface = Typeface.DEFAULT
        paint.textSize = 36f
        paint.color = Color.parseColor("#94A3B8")
        val sourceText = "Source: ${alert.source}"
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
