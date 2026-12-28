package dev.mxwq.pass

import android.os.Bundle
import android.content.Intent
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.Surface
import androidx.compose.material3.VerticalDivider
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.Alignment
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import dev.mxwq.pass.data.VaultRepository
import dev.mxwq.pass.ui.screens.EntryDetailScreen
import dev.mxwq.pass.ui.screens.EntryEditorScreen
import dev.mxwq.pass.ui.screens.OnboardingScreen
import dev.mxwq.pass.ui.screens.SettingsScreen
import dev.mxwq.pass.ui.screens.UnlockScreen
import dev.mxwq.pass.ui.screens.VaultListScreen
import dev.mxwq.pass.ui.screens.VaultListState
import dev.mxwq.pass.ui.theme.PassTheme
import kotlinx.coroutines.launch
import uniffi.pass_core.VaultEntry

internal fun isWideVault(width: Dp) = width >= 840.dp

@Composable
private fun VaultWindow(padding: PaddingValues, content: @Composable (Boolean) -> Unit) {
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val wide = isWideVault(maxWidth)
        Box(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding)) {
            content(wide)
        }
    }
}

@Composable
private fun VaultPanels(
    wide: Boolean,
    selectedId: String?,
    list: @Composable () -> Unit,
    detail: @Composable (String) -> Unit
) {
    Row(Modifier.fillMaxSize()) {
        if (wide || selectedId == null) {
            Box(if (wide) Modifier.width(320.dp).fillMaxHeight() else Modifier.fillMaxSize()) {
                list()
            }
        }
        if (wide) VerticalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        if (selectedId != null) {
            detail(selectedId)
        } else if (wide) {
            Surface(Modifier.fillMaxSize()) {
                Box(contentAlignment = Alignment.Center) {
                    Text("Select an entry", color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

private sealed class AppScreen {
    data object List : AppScreen()
    data class Detail(val entryId: String) : AppScreen()
    data class Editor(val entry: VaultEntry?) : AppScreen()
    data object Settings : AppScreen()
}

class MainActivity : FragmentActivity() {
    private var shortcut by mutableStateOf<String?>(null)

    override fun onResume() {
        super.onResume()
        // A form that finishes immediately after commit can lose Android's save IntentSender.
        if (intent.action != Intent.ACTION_MAIN) return
        val ticket = dev.mxwq.pass.autofill.requests.unclaimed { it.password != null } ?: return
        startActivity(Intent(this, dev.mxwq.pass.autofill.AutofillAuthActivity::class.java).setAction(ticket))
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        shortcut = intent.action
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) shortcut = intent.action
        // Prevent screenshots and Recents thumbnails across all screens.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        enableEdgeToEdge()

        val repo = (application as PassApplication).repository

        setContent {
            PassTheme {
                val state by repo.state.collectAsState()
                val scope = rememberCoroutineScope()
                val snackbarHostState = remember { SnackbarHostState() }
                var screen by remember(state.isUnlocked) { mutableStateOf<AppScreen>(AppScreen.List) }

                LaunchedEffect(state.toastMessage) {
                    val msg = state.toastMessage ?: return@LaunchedEffect
                    snackbarHostState.showSnackbar(msg)
                }

                Scaffold(
                    snackbarHost = { SnackbarHost(snackbarHostState) }
                ) { outerPadding ->
                    VaultWindow(outerPadding) { wide ->
                        when {
                            !state.hasExistingVault -> {
                                OnboardingScreen(
                                    isBusy = state.isBusy,
                                    errorMessage = state.errorMessage,
                                    onEvaluateStrength = { repo.checkPasswordStrength(it) },
                                    onConnectAndImport = { url, tok, pw ->
                                        scope.launch { repo.connectAndImportVault(url, tok, pw) }
                                    },
                                    onCreateLocal = { pw ->
                                        scope.launch { repo.createLocalVault(pw) }
                                    }
                                )
                            }

                            !state.isUnlocked -> {
                                UnlockScreen(
                                    isBusy = state.isBusy,
                                    errorMessage = state.errorMessage,
                                    biometryEnabled = state.biometryEnabled,
                                    onUnlockPassword = { pw ->
                                        scope.launch { repo.unlockWithPassword(pw) }
                                    },
                                    onUnlockBiometrics = {
                                        promptBiometricUnlock(repo) { cipher ->
                                            scope.launch { repo.unlockWithBiometricCipher(cipher) }
                                        }
                                    }
                                )
                            }

                            else -> {
                                val listState = remember { VaultListState() }
                                LaunchedEffect(shortcut) {
                                    val destination = shortcutDestination(shortcut, state.isUnlocked)
                                    shortcut = null
                                    if (screen is AppScreen.Editor || screen is AppScreen.Settings) return@LaunchedEffect
                                    when (destination) {
                                        ShortcutDestination.Create -> screen = AppScreen.Editor(null)
                                        ShortcutDestination.Search -> {
                                            screen = AppScreen.List
                                            listState.requestSearch()
                                        }
                                        null -> Unit
                                    }
                                }
                                BackHandler(enabled = screen !is AppScreen.List) {
                                    screen = when (val cur = screen) {
                                        is AppScreen.Editor -> {
                                            if (cur.entry != null) AppScreen.Detail(cur.entry.id) else AppScreen.List
                                        }
                                        else -> AppScreen.List
                                    }
                                }

                                when (val cur = screen) {
                                    is AppScreen.List, is AppScreen.Detail -> VaultPanels(
                                        wide = wide,
                                        selectedId = (cur as? AppScreen.Detail)?.entryId,
                                        list = {
                                            VaultListScreen(
                                                state = state,
                                                listState = listState,
                                                selectedId = (cur as? AppScreen.Detail)?.entryId,
                                                onSelectEntry = { id -> screen = AppScreen.Detail(id) },
                                                onCreateEntry = { screen = AppScreen.Editor(null) },
                                                onOpenSettings = { screen = AppScreen.Settings },
                                                onSyncNow = { repo.syncNow(manual = true) },
                                                onLock = { repo.lock() },
                                                onGetTotp = repo::getEntryTotp,
                                                onCopyTotp = { title, code ->
                                                    repo.clipboard.copy(
                                                        "$title 2FA",
                                                        code,
                                                        sensitive = true,
                                                        clearAfterSeconds = state.clipboardClearSeconds
                                                    )
                                                    repo.showToast("2FA code copied")
                                                },
                                                onToggleFolder = repo::toggleFolderCollapsed
                                            )
                                        },
                                        detail = { id ->
                                            val entry = remember(id, state.entries) { repo.getEntry(id) }
                                            if (entry == null) {
                                                LaunchedEffect(id) { screen = AppScreen.List }
                                            } else key(entry.id) {
                                                EntryDetailScreen(
                                                    entry = entry,
                                                    onEvaluateStrength = repo::checkPasswordStrength,
                                                    onGetTotp = { repo.getEntryTotp(entry.id) },
                                                    onBack = { screen = AppScreen.List },
                                                    onEdit = { screen = AppScreen.Editor(entry) },
                                                    onDelete = {
                                                        scope.launch {
                                                            repo.deleteEntry(entry.id).onSuccess {
                                                                if (screen == AppScreen.Detail(entry.id)) {
                                                                    screen = AppScreen.List
                                                                }
                                                            }.onFailure {
                                                                repo.showToast(it.message ?: "Delete failed")
                                                            }
                                                        }
                                                    },
                                                    onCopy = { label, value, sensitive ->
                                                        val timeout = state.clipboardClearSeconds
                                                        repo.clipboard.copy(label, value, sensitive, timeout)
                                                        val suffix = if (sensitive && timeout > 0) {
                                                            " (clears in ${timeout}s)"
                                                        } else ""
                                                        repo.showToast("$label copied$suffix")
                                                    }
                                                )
                                            }
                                        }
                                    )

                                    is AppScreen.Editor -> {
                                        EntryEditorScreen(
                                            existing = cur.entry,
                                            availableFolders = state.folders,
                                            onGeneratePassword = { repo.generatePassword() },
                                            onEvaluateStrength = { repo.checkPasswordStrength(it) },
                                            onCancel = {
                                                screen = if (cur.entry != null) {
                                                    AppScreen.Detail(cur.entry.id)
                                                } else {
                                                    AppScreen.List
                                                }
                                            },
                                            onSave = { draft ->
                                                scope.launch {
                                                    val res = if (cur.entry == null) {
                                                        repo.addEntry(draft)
                                                    } else {
                                                        repo.updateEntry(cur.entry.id, draft)
                                                    }
                                                    res.onSuccess { saved ->
                                                        screen = AppScreen.Detail(saved.id)
                                                    }.onFailure { err ->
                                                        repo.showToast(err.message ?: "Save failed")
                                                    }
                                                }
                                            }
                                        )
                                    }

                                    is AppScreen.Settings -> {
                                        SettingsScreen(
                                            state = state,
                                            onBack = { screen = AppScreen.List },
                                            onConfigureSync = { url, tok ->
                                                repo.configureSync(url, tok).exceptionOrNull()?.message
                                            },
                                            onDisconnectSync = { repo.disconnectSync() },
                                            onSyncNow = { repo.syncNow(manual = true) },
                                            onCompleteRotation = { newPw, onDone ->
                                                scope.launch {
                                                    val res = repo.completePasswordRotation(newPw)
                                                    onDone(res.exceptionOrNull()?.message)
                                                }
                                            },
                                            onToggleBiometrics = { enable, pw, onDone ->
                                                if (!enable) {
                                                    repo.disableBiometrics()
                                                    onDone(null)
                                                } else if (pw != null) {
                                                    promptBiometricEnroll(repo, onError = onDone) { encCipher ->
                                                        scope.launch {
                                                            val res = repo.enrollBiometrics(pw, encCipher)
                                                            onDone(res.exceptionOrNull()?.message)
                                                        }
                                                    }
                                                }
                                            },
                                            onSetAutoLockMinutes = { repo.setAutoLockMinutes(it) },
                                            onSetClipboardClearSeconds = { repo.setClipboardClearSeconds(it) },
                                            onChangeMasterPassword = { curPw, nextPw, onDone ->
                                                scope.launch {
                                                    val res = repo.changeMasterPassword(curPw, nextPw)
                                                    onDone(res.exceptionOrNull()?.message)
                                                }
                                            },
                                            onCreateFolder = { name ->
                                                scope.launch { repo.createFolder(name) }
                                            },
                                            onDeleteFolder = { name ->
                                                scope.launch { repo.deleteFolder(name) }
                                            }
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun promptBiometricUnlock(
        repo: VaultRepository,
        onCipherAuthenticated: (javax.crypto.Cipher) -> Unit
    ) {
        val cipher = repo.keystore.createBiometricDecryptCipher()
        if (cipher == null) {
            repo.refreshStatus()
            repo.showToast("Biometric key invalidated — unlock with master password")
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    result.cryptoObject?.cipher?.let(onCipherAuthenticated)
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Pass")
            .setSubtitle("Authenticate with biometrics")
            .setNegativeButtonText("Use master password")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun promptBiometricEnroll(
        repo: VaultRepository,
        onError: (String) -> Unit,
        onCipherAuthenticated: (javax.crypto.Cipher) -> Unit
    ) {
        val bm = BiometricManager.from(this)
        if (bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            onError("Strong biometrics are not enrolled on this device.")
            return
        }
        val cipher = try {
            repo.keystore.createBiometricEncryptCipher()
        } catch (e: Exception) {
            onError(e.message ?: "Could not initialize Keystore biometric key.")
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    result.cryptoObject?.cipher?.let(onCipherAuthenticated)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Enable Biometric Unlock")
            .setSubtitle("Encrypt your vault key in Android Keystore")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
