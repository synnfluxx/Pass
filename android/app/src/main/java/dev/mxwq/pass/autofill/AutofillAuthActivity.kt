package dev.mxwq.pass.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import dev.mxwq.pass.PassApplication
import dev.mxwq.pass.data.VaultRepository
import dev.mxwq.pass.ui.screens.UnlockScreen
import dev.mxwq.pass.ui.theme.PassTheme
import kotlinx.coroutines.launch
import uniffi.pass_core.EntrySummary

class AutofillAuthActivity : FragmentActivity() {

    companion object {
        const val EXTRA_USERNAME_IDS = "extra_username_ids"
        const val EXTRA_PASSWORD_IDS = "extra_password_ids"
        const val EXTRA_WEB_DOMAIN = "extra_web_domain"
        const val EXTRA_APP_PACKAGE = "extra_app_package"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        enableEdgeToEdge()

        val repo = (application as PassApplication).repository
        val usernameIds = getParcelableList(EXTRA_USERNAME_IDS)
        val passwordIds = getParcelableList(EXTRA_PASSWORD_IDS)
        val webDomain = intent.getStringExtra(EXTRA_WEB_DOMAIN)
        val appPackage = intent.getStringExtra(EXTRA_APP_PACKAGE)

        setContent {
            PassTheme {
                val state by repo.state.collectAsState()
                val scope = rememberCoroutineScope()

                if (!state.isUnlocked) {
                    UnlockScreen(
                        isBusy = state.isBusy,
                        errorMessage = state.errorMessage,
                        biometryEnabled = state.biometryEnabled,
                        onUnlockPassword = { pw ->
                            scope.launch { repo.unlockWithPassword(pw) }
                        },
                        onUnlockBiometrics = {
                            triggerBiometricUnlock(repo)
                        }
                    )
                } else {
                    AutofillPickerScreen(
                        entries = state.entries,
                        matchedIds = repo.findAutofillMatches(webDomain, appPackage).map { it.id }.toSet(),
                        targetLabel = webDomain ?: appPackage ?: "Unknown app",
                        canLinkPackage = webDomain == null && !appPackage.isNullOrBlank(),
                        onCancel = {
                            setResult(Activity.RESULT_CANCELED)
                            finish()
                        },
                        onSelect = { entry, linkApp ->
                            scope.launch {
                                if (linkApp && !appPackage.isNullOrBlank()) {
                                    repo.linkPackageToEntry(entry.id, appPackage)
                                }
                                finishWithEntry(repo, entry, usernameIds, passwordIds)
                            }
                        }
                    )
                }
            }
        }
    }

    private fun triggerBiometricUnlock(repo: VaultRepository) {
        val cipher = repo.keystore.createBiometricDecryptCipher()
        if (cipher == null) {
            repo.refreshStatus()
            return
        }
        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher ?: return
                    kotlinx.coroutines.MainScope().launch {
                        repo.unlockWithBiometricCipher(authedCipher)
                    }
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Pass")
            .setSubtitle("Authenticate to fill credentials")
            .setNegativeButtonText("Use master password")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun finishWithEntry(
        repo: VaultRepository,
        entry: EntrySummary,
        usernameIds: List<AutofillId>,
        passwordIds: List<AutofillId>
    ) {
        val secret = repo.getEntrySecret(entry.id)
        if (secret == null) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_2).apply {
            setTextViewText(android.R.id.text1, entry.title)
            setTextViewText(android.R.id.text2, entry.username)
        }
        val dsBuilder = Dataset.Builder(presentation)
        for (uid in usernameIds) {
            dsBuilder.setValue(uid, AutofillValue.forText(secret.username))
        }
        for (pid in passwordIds) {
            dsBuilder.setValue(pid, AutofillValue.forText(secret.password))
        }
        val reply = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dsBuilder.build())
        setResult(Activity.RESULT_OK, reply)
        finish()
    }

    private fun getParcelableList(key: String): List<AutofillId> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(key, AutofillId::class.java).orEmpty()
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableArrayListExtra<AutofillId>(key).orEmpty()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AutofillPickerScreen(
    entries: List<EntrySummary>,
    matchedIds: Set<String>,
    targetLabel: String,
    canLinkPackage: Boolean,
    onCancel: () -> Unit,
    onSelect: (EntrySummary, Boolean) -> Unit
) {
    var query by remember { mutableStateOf("") }
    var rememberApp by remember { mutableStateOf(false) }

    val filtered = remember(entries, query, matchedIds) {
        val q = query.trim().lowercase()
        val list = if (q.isEmpty()) entries else entries.filter {
            it.title.lowercase().contains(q) ||
                it.username.lowercase().contains(q) ||
                it.website.lowercase().contains(q)
        }
        list.sortedByDescending { it.id in matchedIds }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Select Credential", style = MaterialTheme.typography.titleMedium)
                        Text(
                            targetLabel,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                actions = {
                    TextButton(onClick = onCancel) { Text("Cancel") }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp)
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text("Search vault…") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            if (canLinkPackage) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(top = 8.dp)
                ) {
                    Checkbox(checked = rememberApp, onCheckedChange = { rememberApp = it })
                    Text(
                        "Remember selected entry for this app",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                items(filtered, key = { it.id }) { entry ->
                    Surface(
                        color = if (entry.id in matchedIds) {
                            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.25f)
                        } else {
                            MaterialTheme.colorScheme.surface
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onSelect(entry, rememberApp) }
                    ) {
                        Column(modifier = Modifier.padding(vertical = 12.dp, horizontal = 8.dp)) {
                            Text(
                                entry.title,
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = FontWeight.Medium
                            )
                            val sub = listOf(entry.username, entry.website)
                                .filter { it.isNotBlank() }
                                .joinToString(" · ")
                            if (sub.isNotBlank()) {
                                Text(
                                    sub,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                }
            }
        }
    }
}
