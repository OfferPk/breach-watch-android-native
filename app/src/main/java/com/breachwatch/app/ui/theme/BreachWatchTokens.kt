package com.breachwatch.app.ui.theme

import androidx.compose.ui.graphics.Color

/**
 * v3.1 token seed (v3.2 audit C-Token shart): nayi grouping /
 * CISA / CA UI naye hardcode rang/size par nahi banti. Ye token
 * maujooda palette ki exact values hain — visual tabdeeli koi
 * nahi — taake v3.2 C-Token migration mein v3.1 ki satrain
 * dobara na chhooni paren. Poora theme migration (light mode,
 * theme preference, strings extraction) v3.2 C-Token ka kaam
 * hai; yahan sirf nayi UI ke rang ek jagah bandhay hain.
 * Text size nayi UI mein MaterialTheme.typography se aata hai.
 */
object BreachWatchTokens {
    val Background = Color(0xFF0B1120)
    val Surface = Color(0xFF111827)
    val SurfaceVariant = Color(0xFF1E293B)
    val Primary = Color(0xFF38BDF8)
    val OnSurface = Color.White
    val OnSurfaceVariant = Color(0xFFCBD5E1)
    val Muted = Color(0xFF94A3B8)
    val Faint = Color(0xFF64748B)
    val Critical = Color(0xFFEF4444)
    val CriticalSoft = Color(0xFFFCA5A5)
    val Warning = Color(0xFFF59E0B)
    val WarningSoft = Color(0xFFFBBF24)
    val Ok = Color(0xFF22C55E)
    val InfoSoft = Color(0xFF7DD3FC)
    val InfoDeep = Color(0xFF0C4A6E)
    val Heading = Color(0xFFE2E8F0)

    /** Ek hi severity-rang qaida nayi UI ke liye (C-Semantics
     * v3.2 mein isi par SeverityStyle banay ga). */
    fun severityColor(severity: String): Color = when (severity) {
        "CRITICAL", "HIGH" -> Critical
        "MEDIUM" -> Warning
        else -> Ok
    }

    /** CISA due badge: overdue critical, due-soon warning. */
    fun dueColor(overdue: Boolean): Color =
        if (overdue) Critical else Warning
}
