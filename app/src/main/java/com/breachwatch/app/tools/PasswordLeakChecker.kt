package com.breachwatch.app.tools

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import com.breachwatch.app.ui.theme.BreachWatchTokens
import com.breachwatch.app.ui.theme.LocalBreachColors

/**
 * Pass Check screen + HIBP range transport (v3.2 safety batch).
 * Pure parsing/wording lives in [PasswordCheckLogic].
 * K-anonymity: only the first 5 SHA-1 hex characters leave the
 * phone. The password is never stored, logged, cached, backed
 * up or shared, and the field clears when the screen leaves.
 */
object PasswordLeakChecker {

    fun check(password: String): PasswordCheckLogic.Outcome {
        val (prefix, suffix) = PasswordCheckLogic.sha1Parts(password)
        return try {
            val conn = (URL(
                "https://api.pwnedpasswords.com/range/$prefix"
            ).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 10000
                readTimeout = 10000
                setRequestProperty("Add-Padding", "true")
                setRequestProperty("User-Agent", "BreachWatchAndroid/3.2")
            }
            val code = conn.responseCode
            val body = if (code == 200) {
                conn.inputStream.bufferedReader().use { it.readText() }
            } else {
                null
            }
            PasswordCheckLogic.outcomeFor(code, body, suffix)
        } catch (_: Exception) {
            // Offline/timeout/TLS: a failed check, never "not found".
            PasswordCheckLogic.Outcome.Failed(
                PasswordCheckLogic.Failure.OFFLINE_OR_NETWORK
            )
        }
    }
}

@Composable
fun PasswordCheckScreen() {
    var password by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    var checking by remember { mutableStateOf(false) }
    var outcome by remember {
        mutableStateOf<PasswordCheckLogic.Outcome?>(null)
    }
    // Race guard (v3.2): editing or clearing bumps the
    // generation, so a late answer can never land on a
    // different password than the one that was checked.
    var generation by remember { mutableStateOf(0) }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    DisposableEffect(Unit) {
        onDispose {
            password = ""
            visible = false
            outcome = null
        }
    }
    // Hide a shown password when the app goes to background so
    // it does not sit in recents/screenshots.
    DisposableEffect(context) {
        val owner = context as? LifecycleOwner
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) visible = false
        }
        owner?.lifecycle?.addObserver(observer)
        onDispose { owner?.lifecycle?.removeObserver(observer) }
    }
    // A shown password hides itself again after a few seconds.
    LaunchedEffect(visible) {
        if (visible) {
            delay(10_000)
            visible = false
        }
    }

    Column(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            "Password Leak Check · پاس ورڈ جانچ",
            style = MaterialTheme.typography.titleLarge
        )
        Text(
            "Your password never leaves this phone. Only the " +
                "first 5 characters of its SHA-1 hash are sent " +
                "(k-anonymity), and the app does not save the " +
                "password — leaving this screen clears the field.\n" +
                "اصل پاس ورڈ اس فون سے باہر نہیں جاتا۔ صرف اس " +
                "کے خفیہ کوڈ کے پہلے پانچ حروف بھیجے جاتے ہیں، " +
                "جن سے اصل پاس ورڈ معلوم نہیں ہوتا۔",
            color = BreachWatchTokens.Muted
        )
        OutlinedTextField(
            value = password,
            onValueChange = {
                password = it
                generation++
                checking = false
                outcome = null
            },
            label = { Text("Password") },
            singleLine = true,
            visualTransformation = if (visible) {
                VisualTransformation.None
            } else {
                PasswordVisualTransformation()
            },
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Password,
                autoCorrect = false,
                capitalization = KeyboardCapitalization.None
            ),
            trailingIcon = {
                IconButton(
                    onClick = { visible = !visible },
                    modifier = Modifier.size(48.dp)
                ) {
                    Icon(
                        if (visible) {
                            Icons.Default.VisibilityOff
                        } else {
                            Icons.Default.Visibility
                        },
                        contentDescription = if (visible) {
                            "Hide password"
                        } else {
                            "Show password"
                        }
                    )
                }
            },
            modifier = Modifier.fillMaxWidth()
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                enabled = password.isNotEmpty() && !checking,
                modifier = Modifier.heightIn(min = 48.dp),
                onClick = {
                    val mine = ++generation
                    checking = true
                    outcome = null
                    val toCheck = password
                    scope.launch {
                        val result = withContext(Dispatchers.IO) {
                            PasswordLeakChecker.check(toCheck)
                        }
                        if (mine == generation) {
                            outcome = result
                            checking = false
                        }
                    }
                }
            ) { Text(if (checking) "Checking..." else "Check") }
            OutlinedButton(
                modifier = Modifier.heightIn(min = 48.dp),
                onClick = {
                    generation++
                    password = ""
                    visible = false
                    checking = false
                    outcome = null
                }
            ) {
                Text("Clear")
            }
        }
        if (checking) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }
        outcome?.let { result ->
            val colors = LocalBreachColors.current
            val (text, bg, fg) = when (result) {
                is PasswordCheckLogic.Outcome.Exposed -> Triple(
                    PasswordCheckLogic.exposedText(result.count),
                    colors.passDangerBackground, colors.passDangerText
                )
                PasswordCheckLogic.Outcome.NotFound -> Triple(
                    PasswordCheckLogic.NOT_FOUND_TEXT,
                    colors.passNeutralBackground, colors.passNeutralText
                )
                is PasswordCheckLogic.Outcome.Failed -> Triple(
                    PasswordCheckLogic.failureText(result.failure),
                    colors.passFailedBackground, colors.passFailedText
                )
            }
            Surface(
                color = bg,
                shape = MaterialTheme.shapes.medium,
                modifier = Modifier.semantics {
                    liveRegion = LiveRegionMode.Polite
                }
            ) {
                Text(
                    text, color = fg,
                    modifier = Modifier.padding(12.dp)
                )
            }
        }
        Text(
            "Note: if you pasted the password, it may stay in " +
                "the clipboard history. The app itself never " +
                "saves it.",
            color = BreachWatchTokens.Muted
        )
    }
}
