package com.breachwatch.app.ui.theme

import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/**
 * Theme-aware token names for screens (v3.2.1 C-Token).
 *
 * The v3.1 seed held fixed dark hex values; every name now
 * resolves through [LocalBreachColors], so the same screen code
 * renders the measured dark or light palette. Screens must use
 * these names (or LocalBreachColors directly) — no hex values,
 * no fixed white/grey text, no alpha-tint badges on screens.
 * Meaning colours that used to be one raw red/amber/green now
 * resolve to the text token of that meaning, whose contrast is
 * measured on the surface in both themes.
 */
object BreachWatchTokens {
    val Background: Color
        @Composable get() = LocalBreachColors.current.background
    val Surface: Color
        @Composable get() = LocalBreachColors.current.surface
    val SurfaceVariant: Color
        @Composable get() = LocalBreachColors.current.chipBackground
    val Primary: Color
        @Composable get() = LocalBreachColors.current.primary
    val PrimaryText: Color
        @Composable get() = LocalBreachColors.current.primaryText
    val OnSurface: Color
        @Composable get() = LocalBreachColors.current.onSurface
    val OnSurfaceVariant: Color
        @Composable get() = LocalBreachColors.current.body
    val Muted: Color
        @Composable get() = LocalBreachColors.current.secondary
    /** Hint text: secondary token, never the old faint grey. */
    val Faint: Color
        @Composable get() = LocalBreachColors.current.secondary
    val Critical: Color
        @Composable get() = LocalBreachColors.current.staleRedText
    val CriticalSoft: Color
        @Composable get() = LocalBreachColors.current.whyCriticalText
    val Warning: Color
        @Composable get() = LocalBreachColors.current.staleAmberText
    val WarningSoft: Color
        @Composable get() = LocalBreachColors.current.affectedText
    val Ok: Color
        @Composable get() = LocalBreachColors.current.healthOkText
    val InfoSoft: Color
        @Composable get() = LocalBreachColors.current.primaryText
    val InfoDeep: Color
        @Composable get() = LocalBreachColors.current.primaryContainer
    val Heading: Color
        @Composable get() = LocalBreachColors.current.chipText
    val Divider: Color
        @Composable get() = LocalBreachColors.current.divider

    /** Severity text colour; badge shape comes from
     * [severityStyle], the single severity rule. */
    @Composable
    fun severityColor(severity: String): Color =
        severityStyle(severity, LocalBreachColors.current).text

    /** CISA due badge text: overdue red, due-soon amber. */
    @Composable
    fun dueColor(overdue: Boolean): Color =
        if (overdue) Critical else Warning
}
