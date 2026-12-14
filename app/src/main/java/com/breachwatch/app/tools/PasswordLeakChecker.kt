package com.breachwatch.app.tools

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

object PasswordLeakChecker {
    /** Returns exposure count, or null on network/parse error. Only the 5-char SHA-1 prefix leaves the device. */
    fun checkExposureCount(password: String): Int? {
        return try {
            val digest = MessageDigest.getInstance("SHA-1")
                .digest(password.toByteArray(Charsets.UTF_8))
            val sha1 = digest.joinToString("") { "%02X".format(it) }
            val prefix = sha1.substring(0, 5)
            val suffix = sha1.substring(5)
            val conn = (URL("https://api.pwnedpasswords.com/range/$prefix")
                .openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 10000
                readTimeout = 10000
                setRequestProperty("Add-Padding", "true")
                setRequestProperty("User-Agent", "BreachWatchAndroid/1.2")
            }
            if (conn.responseCode != 200) return null
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            for (line in body.lineSequence()) {
                val parts = line.trim().split(":")
                if (parts.size == 2 && parts[0].equals(suffix, ignoreCase = true)) {
                    return parts[1].trim().toIntOrNull() ?: 0
                }
            }
            0
        } catch (_: Exception) {
            null
        }
    }
}

@Composable
fun PasswordCheckScreen() {
    var password by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    var checking by remember { mutableStateOf(false) }
    var resultCount by remember { mutableStateOf<Int?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()

    DisposableEffect(Unit) {
        onDispose { password = "" }
    }

    Column(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Password Leak Check", style = MaterialTheme.typography.titleLarge)
        Text(
            "Your password never leaves this phone. Only the first 5 characters of its SHA-1 hash are sent (k-anonymity).",
            color = Color(0xFF94A3B8)
        )
        OutlinedTextField(
            value = password,
            onValueChange = { password = it; resultCount = null; error = null },
            label = { Text("Password") },
            singleLine = true,
            visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = { visible = !visible }) {
                    Icon(
                        if (visible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                        contentDescription = if (visible) "Hide password" else "Show password"
                    )
                }
            },
            modifier = Modifier.fillMaxWidth()
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                enabled = password.isNotEmpty() && !checking,
                onClick = {
                    checking = true; error = null; resultCount = null
                    val toCheck = password
                    scope.launch {
                        val count = withContext(Dispatchers.IO) {
                            PasswordLeakChecker.checkExposureCount(toCheck)
                        }
                        checking = false
                        if (count == null) {
                            error = "Could not check. You may be offline. Please retry."
                        } else {
                            resultCount = count
                        }
                    }
                }
            ) { Text(if (checking) "Checking..." else "Check") }
            OutlinedButton(onClick = { password = ""; resultCount = null; error = null }) {
                Text("Clear")
            }
        }
        if (checking) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        error?.let {
            Surface(color = Color(0xFF7F1D1D), shape = MaterialTheme.shapes.medium) {
                Text(it, color = Color.White, modifier = Modifier.padding(12.dp))
            }
        }
        resultCount?.let { count ->
            if (count == 0) {
                Surface(color = Color(0xFF14532D), shape = MaterialTheme.shapes.medium) {
                    Text(
                        "Good news: this password was not found in known breach data.",
                        color = Color.White, modifier = Modifier.padding(12.dp)
                    )
                }
            } else {
                Surface(color = Color(0xFF7F1D1D), shape = MaterialTheme.shapes.medium) {
                    Text(
                        "Exposed: this password has appeared $count times in breach data. " +
                            "Change it everywhere you use it, use a unique password, and turn on passkey / 2FA.",
                        color = Color.White, modifier = Modifier.padding(12.dp)
                    )
                }
            }
        }
    }
}
