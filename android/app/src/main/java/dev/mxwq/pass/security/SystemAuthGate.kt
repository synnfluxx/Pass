package dev.mxwq.pass.security

import android.os.SystemClock
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.ui.Modifier
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.material3.TextButton
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.activity.compose.LocalActivity
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import dev.mxwq.pass.data.VaultRepository
import dev.mxwq.pass.ui.screens.VaultButton
import dev.mxwq.pass.ui.screens.VaultError
import dev.mxwq.pass.ui.screens.VaultField
import dev.mxwq.pass.ui.screens.VaultForm
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import javax.crypto.Cipher

internal class SystemApproval(private val started: Long, private val epoch: Long) {
    @Volatile private var cancelled = false
    @Volatile private var approved = false
    private var committing = false

    fun valid(now: Long, currentEpoch: Long) =
        !cancelled && epoch == currentEpoch && now - started in 0L until 60_000L

    fun approve(now: Long, currentEpoch: Long): Boolean {
        if (approved || !valid(now, currentEpoch)) return false
        approved = true
        return true
    }

    fun isApproved(now: Long, currentEpoch: Long) = approved && valid(now, currentEpoch)
    @Synchronized fun beginCommit(now: Long, currentEpoch: Long): Boolean {
        if (committing || !isApproved(now, currentEpoch)) return false
        committing = true
        return true
    }

    @Synchronized fun cancel() { cancelled = true }
}

@Composable
internal fun SystemAuthGate(
    repo: VaultRepository,
    recipient: String,
    onCancel: () -> Unit,
    content: @Composable (SystemApproval) -> Unit
) = key(recipient) {
    val activity = LocalActivity.current as FragmentActivity
    val scope = rememberCoroutineScope()
    val state by repo.state.collectAsState()
    val request = remember { SystemApproval(SystemClock.elapsedRealtime(), repo.sessionEpoch) }
    val cancelCallback by rememberUpdatedState(onCancel)
    var approved by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var password by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var usePassword by remember { mutableStateOf(!state.biometryEnabled) }
    val target = remember(recipient) {
        recipient.filterNot { it.isISOControl() || it.category == CharCategory.FORMAT }.take(256)
    }
    fun valid() = request.valid(SystemClock.elapsedRealtime(), repo.sessionEpoch)
    fun cancel() {
        request.cancel()
        password = ""
        cancelCallback()
    }
    fun verify(cipher: Cipher?, supplied: String?) {
        if (busy || !valid()) return
        busy = true
        password = ""
        scope.launch {
            try {
                if (repo.verifySystemRequest(cipher, supplied, ::valid)) {
                    if (request.approve(SystemClock.elapsedRealtime(), repo.sessionEpoch)) approved = true
                    else cancel()
                } else cancel()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                usePassword = true
                error = "Could not verify. Enter your master password."
            } finally {
                busy = false
            }
        }
    }
    val prompt = remember {
        BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val cipher = result.cryptoObject?.cipher ?: return cancel()
                    verify(cipher, null)
                }

                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    if (!valid()) return
                    when (code) {
                        BiometricPrompt.ERROR_HW_UNAVAILABLE, BiometricPrompt.ERROR_NO_BIOMETRICS,
                        BiometricPrompt.ERROR_HW_NOT_PRESENT, BiometricPrompt.ERROR_LOCKOUT,
                        BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> usePassword = true
                        else -> cancel()
                    }
                }
            })
    }
    BackHandler { cancel() }
    DisposableEffect(request) {
        onDispose {
            request.cancel()
            prompt.cancelAuthentication()
        }
    }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { cancel() }
    LaunchedEffect(request) {
        if (!state.hasExistingVault) return@LaunchedEffect cancel()
        if (!usePassword) {
            val cipher = runCatching { repo.keystore.createBiometricDecryptCipher() }.getOrNull()
            if (cipher == null) usePassword = true
            else {
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Verify with Pass")
                    .setSubtitle(target.ifBlank { "Confirm this request" })
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setNegativeButtonText("Cancel").build()
                prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            }
        }
        delay(60_000L)
        cancel()
    }
    when {
        !valid() || (approved && !repo.state.value.isUnlocked) -> LaunchedEffect(Unit) { cancel() }
        approved && request.isApproved(SystemClock.elapsedRealtime(), repo.sessionEpoch) -> content(request)
        else -> VaultForm("Verify with Pass", target) {
            if (usePassword) {
                VaultField(password, { password = it }, "Master password", enabled = !busy)
                VaultError(error)
                VaultButton("Continue", busy, Modifier.fillMaxWidth(), enabled = password.isNotEmpty()) {
                    verify(null, password)
                }
            }
            TextButton(onClick = ::cancel) { Text("Cancel") }
        }
    }
}
