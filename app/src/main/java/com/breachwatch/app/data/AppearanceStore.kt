package com.breachwatch.app.data

import android.content.Context

/**
 * Theme preference (v3.2.1 C-Token, light blueprint §6).
 * Default SYSTEM: the app follows the phone. The user can pin
 * Light or Dark in Watchlist > Appearance. An unknown or blank
 * stored value reads as SYSTEM, never a crash.
 */
enum class ThemeMode(val wireValue: String) {
    SYSTEM("system"),
    LIGHT("light"),
    DARK("dark");

    companion object {
        /** Strict parse for backup values: null when not a mode. */
        fun fromWireValue(raw: String?): ThemeMode? =
            values().firstOrNull { it.wireValue == raw?.trim()?.lowercase() }

        /** Lenient parse for the stored preference. */
        fun parseStored(raw: String?): ThemeMode =
            fromWireValue(raw) ?: SYSTEM
    }
}

object AppearanceStore {
    private const val PREFS = "breach_watch_appearance"
    private const val KEY_THEME_MODE = "theme_mode"

    fun themeMode(context: Context): ThemeMode =
        ThemeMode.parseStored(
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_THEME_MODE, null)
        )

    fun setThemeMode(context: Context, mode: ThemeMode) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY_THEME_MODE, mode.wireValue).apply()
        BackupManager.scheduleAutoBackup(context)
    }

    /**
     * Pure backup decision (blueprint §6): a backup that states a
     * valid theme wins in both Merge and Replace; a backup with
     * the field absent (older backup) or a damaged value says
     * nothing, so the current theme stays exactly as it is and
     * the restore never fails over the theme.
     */
    fun themeAfterRestore(
        backupWireValue: String?,
        current: ThemeMode
    ): ThemeMode = ThemeMode.fromWireValue(backupWireValue) ?: current
}
