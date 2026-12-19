package com.breachwatch.app.data

/**
 * Pure backup validation rules (v3.1 kharab-file qaida).
 *
 * A damaged or wrong-type backup file must be rejected BEFORE any
 * app state is touched: validate-before-apply, so a half-restore
 * can never wipe watchlist/saved alerts. Schema stays version 2;
 * new v3.1 fields are additive and an older backup without them
 * restores exactly as before.
 */
object BackupValidation {
    const val SCHEMA_VERSION = 2

    fun schemaSupported(schema: Int): Boolean =
        schema in 1..SCHEMA_VERSION

    /** A saved alert must at least identify itself truthfully. */
    fun savedAlertValid(id: String, title: String, source: String): Boolean =
        id.isNotBlank() && title.isNotBlank() && source.isNotBlank()

    /**
     * usaOnly meaning (v3.1): the stored boolean and backup field
     * are unchanged, only the scope it selects widened to
     * "US + country not stated". Absent field keeps current pref.
     */
    fun usaScopeAfterRestore(
        backupValue: Boolean?,
        currentValue: Boolean
    ): Boolean = backupValue ?: currentValue
}
