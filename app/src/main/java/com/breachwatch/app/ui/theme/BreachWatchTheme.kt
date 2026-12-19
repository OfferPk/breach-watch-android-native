package com.breachwatch.app.ui.theme

import android.app.Activity
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import com.breachwatch.app.data.ThemeMode
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

/**
 * v3.2.1 C-Token theme (light blueprint §2, palette hu-ba-hu).
 *
 * Every colour on a screen comes from [BreachColors] through
 * [LocalBreachColors]; screens hold no hex values. The raw
 * palette lives in pure ARGB [Long] constants so JVM unit tests
 * can run the WCAG contrast formula without Android stubs.
 * Dynamic colour (Material You) is deliberately not used:
 * wallpaper colours would break the severity contrast promise.
 */
data class BreachPaletteValues(
    val background: Long,
    val surface: Long,
    val onSurface: Long,
    val body: Long,
    val secondary: Long,
    val chipBackground: Long,
    val chipText: Long,
    val primary: Long,
    val onPrimary: Long,
    val primaryText: Long,
    val primaryContainer: Long,
    val onPrimaryContainer: Long,
    val outline: Long,
    val divider: Long,
    val bannerBackground: Long,
    val bannerText: Long,
    val bannerAction: Long,
    val bannerDismiss: Long,
    val navSelected: Long,
    val navIndicator: Long,
    val navUnselected: Long,
    val criticalBackground: Long,
    val criticalText: Long,
    val criticalBorder: Long,
    val highBackground: Long,
    val highText: Long,
    val highBorder: Long,
    val mediumBackground: Long,
    val mediumText: Long,
    val mediumBorder: Long,
    val infoBackground: Long,
    val infoText: Long,
    val infoBorder: Long,
    val newBackground: Long,
    val newText: Long,
    val verifiedBackground: Long,
    val verifiedText: Long,
    val cisaBackground: Long,
    val cisaText: Long,
    val claimBackground: Long,
    val claimText: Long,
    val affectedBackground: Long,
    val affectedText: Long,
    val whyCriticalText: Long,
    val staleRedText: Long,
    val staleAmberText: Long,
    val healthOkText: Long,
    val healthFailedText: Long,
    val healthOfflineText: Long,
    val healthSkippedText: Long,
    val kpiSelectedBackground: Long,
    val kpiSelectedCount: Long,
    val kpiSelectedLabel: Long,
    val kpiSelectedBorder: Long,
    val reviewedSurface: Long,
    val reviewedTitle: Long,
    val reviewedSecondary: Long,
    val passDangerBackground: Long,
    val passDangerText: Long,
    val passSafeBackground: Long,
    val passSafeText: Long,
    val passNeutralBackground: Long,
    val passNeutralText: Long,
    val passFailedBackground: Long,
    val passFailedText: Long,
    val linkRiskText: Long,
    val linkCautionText: Long,
    val linkOkText: Long,
    val highlightBorder: Long
)

object BreachPalettes {
    val Dark = BreachPaletteValues(
        background = 0xFF0B1120, surface = 0xFF111827,
        onSurface = 0xFFF8FAFC, body = 0xFFCBD5E1,
        secondary = 0xFF94A3B8, chipBackground = 0xFF1E293B,
        chipText = 0xFFE2E8F0, primary = 0xFF38BDF8,
        onPrimary = 0xFF082F49, primaryText = 0xFF7DD3FC,
        primaryContainer = 0xFF0C4A6E,
        onPrimaryContainer = 0xFFE0F2FE, outline = 0xFF64748B,
        divider = 0xFF334155, bannerBackground = 0xFF0C4A6E,
        bannerText = 0xFFFFFFFF, bannerAction = 0xFF7DD3FC,
        bannerDismiss = 0xFFE0F2FE, navSelected = 0xFF7DD3FC,
        navIndicator = 0xFF0C4A6E, navUnselected = 0xFF94A3B8,
        criticalBackground = 0xFFB91C1C, criticalText = 0xFFFFFFFF,
        criticalBorder = 0xFFB91C1C, highBackground = 0xFF450A0A,
        highText = 0xFFFCA5A5, highBorder = 0xFFEF4444,
        mediumBackground = 0xFF451A03, mediumText = 0xFFFCD34D,
        mediumBorder = 0xFFF59E0B, infoBackground = 0xFF052E16,
        infoText = 0xFF86EFAC, infoBorder = 0xFF22C55E,
        newBackground = 0xFFFBBF24, newText = 0xFF111827,
        verifiedBackground = 0xFF052E16, verifiedText = 0xFF86EFAC,
        cisaBackground = 0xFF082F49, cisaText = 0xFF7DD3FC,
        claimBackground = 0xFF451A03, claimText = 0xFFFCD34D,
        affectedBackground = 0xFF451A03, affectedText = 0xFFFBBF24,
        whyCriticalText = 0xFFFCA5A5, staleRedText = 0xFFFCA5A5,
        staleAmberText = 0xFFFCD34D, healthOkText = 0xFF86EFAC,
        healthFailedText = 0xFFFCA5A5,
        healthOfflineText = 0xFFFCD34D,
        healthSkippedText = 0xFF94A3B8,
        kpiSelectedBackground = 0xFF0C4A6E,
        kpiSelectedCount = 0xFF7DD3FC,
        kpiSelectedLabel = 0xFFE0F2FE,
        kpiSelectedBorder = 0xFF38BDF8,
        reviewedSurface = 0xFF0F172A, reviewedTitle = 0xFFCBD5E1,
        reviewedSecondary = 0xFF94A3B8,
        passDangerBackground = 0xFF7F1D1D,
        passDangerText = 0xFFFFFFFF,
        passSafeBackground = 0xFF14532D, passSafeText = 0xFFFFFFFF,
        passNeutralBackground = 0xFF082F49,
        passNeutralText = 0xFFE0F2FE,
        passFailedBackground = 0xFF451A03,
        passFailedText = 0xFFFCD34D, linkRiskText = 0xFFFCA5A5,
        linkCautionText = 0xFFFCD34D, linkOkText = 0xFF86EFAC,
        highlightBorder = 0xFF38BDF8
    )

    val Light = BreachPaletteValues(
        background = 0xFFF8FAFC, surface = 0xFFFFFFFF,
        onSurface = 0xFF0F172A, body = 0xFF334155,
        secondary = 0xFF475569, chipBackground = 0xFFE2E8F0,
        chipText = 0xFF1E293B, primary = 0xFF0369A1,
        onPrimary = 0xFFFFFFFF, primaryText = 0xFF0369A1,
        primaryContainer = 0xFFE0F2FE,
        onPrimaryContainer = 0xFF0C4A6E, outline = 0xFF64748B,
        divider = 0xFFCBD5E1, bannerBackground = 0xFF0C4A6E,
        bannerText = 0xFFFFFFFF, bannerAction = 0xFF7DD3FC,
        bannerDismiss = 0xFFE0F2FE, navSelected = 0xFF0369A1,
        navIndicator = 0xFFE0F2FE, navUnselected = 0xFF475569,
        criticalBackground = 0xFFB91C1C, criticalText = 0xFFFFFFFF,
        criticalBorder = 0xFFB91C1C, highBackground = 0xFFFEF2F2,
        highText = 0xFF991B1B, highBorder = 0xFFDC2626,
        mediumBackground = 0xFFFFFBEB, mediumText = 0xFF92400E,
        mediumBorder = 0xFFB45309, infoBackground = 0xFFF0FDF4,
        infoText = 0xFF166534, infoBorder = 0xFF15803D,
        newBackground = 0xFFFBBF24, newText = 0xFF111827,
        verifiedBackground = 0xFFDCFCE7, verifiedText = 0xFF166534,
        cisaBackground = 0xFFE0F2FE, cisaText = 0xFF075985,
        claimBackground = 0xFFFEF3C7, claimText = 0xFF92400E,
        affectedBackground = 0xFFFEF3C7, affectedText = 0xFF92400E,
        whyCriticalText = 0xFF991B1B, staleRedText = 0xFF991B1B,
        staleAmberText = 0xFF92400E, healthOkText = 0xFF166534,
        healthFailedText = 0xFF991B1B,
        healthOfflineText = 0xFF92400E,
        healthSkippedText = 0xFF475569,
        kpiSelectedBackground = 0xFFE0F2FE,
        kpiSelectedCount = 0xFF075985,
        kpiSelectedLabel = 0xFF0C4A6E,
        kpiSelectedBorder = 0xFF0369A1,
        reviewedSurface = 0xFFF1F5F9, reviewedTitle = 0xFF334155,
        reviewedSecondary = 0xFF475569,
        passDangerBackground = 0xFFFEE2E2,
        passDangerText = 0xFF7F1D1D,
        passSafeBackground = 0xFFDCFCE7, passSafeText = 0xFF14532D,
        passNeutralBackground = 0xFFE0F2FE,
        passNeutralText = 0xFF0C4A6E,
        passFailedBackground = 0xFFFEF3C7,
        passFailedText = 0xFF92400E, linkRiskText = 0xFF991B1B,
        linkCautionText = 0xFF92400E, linkOkText = 0xFF166534,
        highlightBorder = 0xFF0369A1
    )
}

/** WCAG relative-luminance contrast ratio for two ARGB values. */
fun contrastRatio(foregroundArgb: Long, backgroundArgb: Long): Double {
    fun luminance(argb: Long): Double {
        fun channel(shift: Int): Double {
            val c = ((argb shr shift) and 0xFF).toDouble() / 255.0
            return if (c <= 0.03928) c / 12.92
            else ((c + 0.055) / 1.055).pow(2.4)
        }
        return 0.2126 * channel(16) + 0.7152 * channel(8) +
            0.0722 * channel(0)
    }
    val a = luminance(foregroundArgb)
    val b = luminance(backgroundArgb)
    return (max(a, b) + 0.05) / (min(a, b) + 0.05)
}

/** Compose colours built from one palette; screens read these. */
class BreachColors(val values: BreachPaletteValues) {
    val background = Color(values.background)
    val surface = Color(values.surface)
    val onSurface = Color(values.onSurface)
    val body = Color(values.body)
    val secondary = Color(values.secondary)
    val chipBackground = Color(values.chipBackground)
    val chipText = Color(values.chipText)
    val primary = Color(values.primary)
    val onPrimary = Color(values.onPrimary)
    val primaryText = Color(values.primaryText)
    val primaryContainer = Color(values.primaryContainer)
    val onPrimaryContainer = Color(values.onPrimaryContainer)
    val outline = Color(values.outline)
    val divider = Color(values.divider)
    val bannerBackground = Color(values.bannerBackground)
    val bannerText = Color(values.bannerText)
    val bannerAction = Color(values.bannerAction)
    val bannerDismiss = Color(values.bannerDismiss)
    val navSelected = Color(values.navSelected)
    val navIndicator = Color(values.navIndicator)
    val navUnselected = Color(values.navUnselected)
    val newBackground = Color(values.newBackground)
    val newText = Color(values.newText)
    val affectedBackground = Color(values.affectedBackground)
    val affectedText = Color(values.affectedText)
    val whyCriticalText = Color(values.whyCriticalText)
    val staleRedText = Color(values.staleRedText)
    val staleAmberText = Color(values.staleAmberText)
    val healthOkText = Color(values.healthOkText)
    val healthFailedText = Color(values.healthFailedText)
    val healthOfflineText = Color(values.healthOfflineText)
    val healthSkippedText = Color(values.healthSkippedText)
    val kpiSelectedBackground = Color(values.kpiSelectedBackground)
    val kpiSelectedCount = Color(values.kpiSelectedCount)
    val kpiSelectedLabel = Color(values.kpiSelectedLabel)
    val kpiSelectedBorder = Color(values.kpiSelectedBorder)
    val reviewedSurface = Color(values.reviewedSurface)
    val reviewedTitle = Color(values.reviewedTitle)
    val reviewedSecondary = Color(values.reviewedSecondary)
    val passDangerBackground = Color(values.passDangerBackground)
    val passDangerText = Color(values.passDangerText)
    val passSafeBackground = Color(values.passSafeBackground)
    val passSafeText = Color(values.passSafeText)
    val passNeutralBackground = Color(values.passNeutralBackground)
    val passNeutralText = Color(values.passNeutralText)
    val passFailedBackground = Color(values.passFailedBackground)
    val passFailedText = Color(values.passFailedText)
    val linkRiskText = Color(values.linkRiskText)
    val linkCautionText = Color(values.linkCautionText)
    val linkOkText = Color(values.linkOkText)
    val highlightBorder = Color(values.highlightBorder)
}

val LocalBreachColors = staticCompositionLocalOf {
    BreachColors(BreachPalettes.Dark)
}

/** One badge shape everywhere: solid background, text, border. */
data class BadgeStyle(
    val background: Color,
    val text: Color,
    val border: Color,
    val filled: Boolean
)

/**
 * The single severity-style rule (C-Token): CRITICAL is filled,
 * HIGH/MEDIUM/INFO are outlined, so the two highest levels also
 * differ by shape, not colour alone. Unknown severity reads as
 * INFO shape; the label text itself is never changed here.
 */
fun severityStyle(severity: String, colors: BreachColors): BadgeStyle {
    val v = colors.values
    return when (severity) {
        "CRITICAL" -> BadgeStyle(
            Color(v.criticalBackground), Color(v.criticalText),
            Color(v.criticalBorder), filled = true
        )
        "HIGH" -> BadgeStyle(
            Color(v.highBackground), Color(v.highText),
            Color(v.highBorder), filled = false
        )
        "MEDIUM" -> BadgeStyle(
            Color(v.mediumBackground), Color(v.mediumText),
            Color(v.mediumBorder), filled = false
        )
        else -> BadgeStyle(
            Color(v.infoBackground), Color(v.infoText),
            Color(v.infoBorder), filled = false
        )
    }
}

/** The single verification-badge rule, same solid-token shape. */
fun verificationStyle(
    verification: String,
    colors: BreachColors
): BadgeStyle {
    val v = colors.values
    val (bg, fg) = when (verification) {
        "Verified", "Official US Filing" ->
            v.verifiedBackground to v.verifiedText
        "CISA KEV" -> v.cisaBackground to v.cisaText
        "Ransomware Claim", "Unverified (HIBP)" ->
            v.claimBackground to v.claimText
        else -> v.cisaBackground to v.cisaText
    }
    return BadgeStyle(Color(bg), Color(fg), Color(fg), filled = false)
}

@Composable
fun BreachWatchTheme(
    mode: ThemeMode,
    content: @Composable () -> Unit
) {
    val dark = when (mode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
    }
    val values = if (dark) BreachPalettes.Dark else BreachPalettes.Light
    val colors = BreachColors(values)
    val scheme = if (dark) {
        darkColorScheme(
            background = colors.background,
            onBackground = colors.onSurface,
            surface = colors.surface,
            onSurface = colors.onSurface,
            surfaceVariant = colors.chipBackground,
            onSurfaceVariant = colors.body,
            primary = colors.primary,
            onPrimary = colors.onPrimary,
            primaryContainer = colors.primaryContainer,
            onPrimaryContainer = colors.onPrimaryContainer,
            outline = colors.outline,
            outlineVariant = colors.divider,
            error = colors.staleRedText
        )
    } else {
        lightColorScheme(
            background = colors.background,
            onBackground = colors.onSurface,
            surface = colors.surface,
            onSurface = colors.onSurface,
            surfaceVariant = colors.chipBackground,
            onSurfaceVariant = colors.body,
            primary = colors.primary,
            onPrimary = colors.onPrimary,
            primaryContainer = colors.primaryContainer,
            onPrimaryContainer = colors.onPrimaryContainer,
            outline = colors.outline,
            outlineVariant = colors.divider,
            error = colors.staleRedText
        )
    }
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window
                ?: return@SideEffect
            @Suppress("DEPRECATION")
            window.statusBarColor = colors.background.toArgb()
            @Suppress("DEPRECATION")
            window.navigationBarColor = colors.surface.toArgb()
            val controller = WindowCompat.getInsetsController(
                window, view
            )
            controller.isAppearanceLightStatusBars = !dark
            controller.isAppearanceLightNavigationBars = !dark
        }
    }
    CompositionLocalProvider(LocalBreachColors provides colors) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}

/**
 * Solid-token badge used on every screen: measured background
 * and text pair, outlined shape unless the style is filled.
 * This replaces the old alpha-tint badges whose real contrast
 * depended on the card underneath.
 */
@Composable
fun TokenBadge(text: String, style: BadgeStyle) {
    Box(
        Modifier
            .background(style.background, RoundedCornerShape(20.dp))
            .then(
                if (style.filled) Modifier else Modifier.border(
                    1.dp, style.border, RoundedCornerShape(20.dp)
                )
            )
            .padding(horizontal = 8.dp, vertical = 2.dp)
    ) {
        Text(
            text, color = style.text, fontSize = 11.sp,
            fontWeight = FontWeight.Bold
        )
    }
}

/** NEW badge: filled yellow in both themes, dark text. */
@Composable
fun NewBadge() {
    val colors = LocalBreachColors.current
    TokenBadge(
        "NEW",
        BadgeStyle(
            colors.newBackground, colors.newText,
            colors.newBackground, filled = true
        )
    )
}
