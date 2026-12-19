package com.breachwatch.app.tools

import java.security.MessageDigest
import java.text.NumberFormat
import java.util.Locale

/**
 * Pure Pass Check logic (v3.2 tools safety batch).
 *
 * K-anonymity hard line: only the first 5 hex characters of the
 * SHA-1 hash ever leave the phone; the password, the full hash
 * and the suffix are never stored, logged, cached or shared.
 *
 * The old parser turned an empty, truncated or malformed HIBP
 * answer into count 0 — "the answer made no sense" was shown
 * as "not found in breach data". Now the answer's shape is
 * validated first: every line must be `35-hex:count`, there
 * must be a plausible number of lines (Add-Padding answers
 * carry hundreds), and any malformed, negative or overflowing
 * count is a failed check, never zero.
 */
object PasswordCheckLogic {

    enum class Failure {
        OFFLINE_OR_NETWORK, RATE_LIMITED, SERVER, INVALID_RESPONSE
    }

    sealed class Outcome {
        data class Exposed(val count: Int) : Outcome()
        object NotFound : Outcome()
        data class Failed(val failure: Failure) : Outcome()
    }

    /** SHA-1 hex split for k-anonymity: prefix leaves, suffix stays. */
    fun sha1Parts(password: String): Pair<String, String> {
        val digest = MessageDigest.getInstance("SHA-1")
            .digest(password.toByteArray(Charsets.UTF_8))
        val sha1 = digest.joinToString("") { "%02X".format(it) }
        return sha1.substring(0, 5) to sha1.substring(5)
    }

    private val LINE_REGEX = Regex("""^[0-9A-Fa-f]{35}:\d+$""")

    // A real range answer (with Add-Padding) carries hundreds
    // of lines. Far fewer means the body was truncated or is
    // not a range answer at all; calling that "not found"
    // would be false reassurance.
    private const val MIN_PLAUSIBLE_LINES = 100

    /**
     * Parse a range response body for [suffix]. Returns the
     * exposure count (0 = valid answer, suffix absent or only
     * present as zero-count padding), or null when the answer
     * shape is invalid and no honest count exists.
     */
    fun parseRangeResponse(body: String, suffix: String): Int? {
        val lines = body.lineSequence()
            .map { it.trim() }.filter { it.isNotEmpty() }.toList()
        if (lines.size < MIN_PLAUSIBLE_LINES) return null
        var matched: Int? = null
        for (line in lines) {
            if (!LINE_REGEX.matches(line)) return null
            val countText = line.substringAfter(':')
            val count = countText.toLongOrNull() ?: return null
            if (count < 0 || count > Int.MAX_VALUE) return null
            if (line.substringBefore(':')
                    .equals(suffix, ignoreCase = true)
            ) {
                // Padding lines carry count 0 and are not an
                // exposure; a real match carries count >= 1.
                if (count > 0) matched = count.toInt()
                else if (matched == null) matched = 0
            }
        }
        return matched ?: 0
    }

    fun outcomeFor(statusCode: Int, body: String?, suffix: String): Outcome =
        when {
            statusCode == 429 -> Outcome.Failed(Failure.RATE_LIMITED)
            statusCode != 200 -> Outcome.Failed(Failure.SERVER)
            body == null -> Outcome.Failed(Failure.INVALID_RESPONSE)
            else -> when (val count = parseRangeResponse(body, suffix)) {
                null -> Outcome.Failed(Failure.INVALID_RESPONSE)
                0 -> Outcome.NotFound
                else -> Outcome.Exposed(count)
            }
        }

    /** Count with thousands separators, singular/plural exact. */
    fun exposedText(count: Int): String {
        val formatted = NumberFormat.getNumberInstance(Locale.US)
            .format(count)
        val times = if (count == 1) "time" else "times"
        return "This password has appeared $formatted $times in " +
            "known breach data. Change it everywhere you use it, " +
            "use a different password on every site, and turn " +
            "on two-step verification.\n" +
            "یہ پاس ورڈ لیک شدہ ڈیٹا میں $formatted بار ملا ہے۔ " +
            "اسے ہر جگہ بدل دیں، ہر جگہ الگ پاس ورڈ رکھیں اور " +
            "دو قدمی تصدیق آن کریں۔"
    }

    const val NOT_FOUND_TEXT: String =
        "This password was not found in known leaked data. " +
            "Still keep a strong password, different on every site.\n" +
            "یہ پاس ورڈ معلوم لیک شدہ ڈیٹا میں نہیں ملا۔ " +
            "پھر بھی مضبوط اور ہر جگہ الگ پاس ورڈ رکھیں۔"

    fun failureText(failure: Failure): String = when (failure) {
        Failure.RATE_LIMITED ->
            "Too many checks right now. Please wait a little " +
                "and try again. This does not mean the password is safe."
        Failure.OFFLINE_OR_NETWORK ->
            "The check could not be completed (no connection). " +
                "This does not mean the password is safe.\n" +
                "انٹرنیٹ نہیں ہے، اس لیے جانچ نہیں ہو سکی۔ " +
                "اس کا مطلب یہ نہیں کہ پاس ورڈ محفوظ ہے۔"
        Failure.SERVER ->
            "The check could not be completed (server error). " +
                "This does not mean the password is safe."
        Failure.INVALID_RESPONSE ->
            "The check could not be completed (the answer " +
                "could not be understood). This does not mean " +
                "the password is safe."
    }
}
