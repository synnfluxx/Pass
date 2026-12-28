package dev.mxwq.pass.credentials

import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import android.util.Log
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.credentials.*
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import dev.mxwq.pass.PassApplication
import dev.mxwq.pass.autofill.withPassword
import dev.mxwq.pass.security.SystemAuthGate
import dev.mxwq.pass.security.SystemApproval
import dev.mxwq.pass.ui.theme.PassTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.pass_core.EntryDraft
import uniffi.pass_core.VaultHandle

private data class Choice(val id: String?, val label: String, val username: String)

private fun String.singleLine() = filterNot { it.isISOControl() || it.category == CharCategory.FORMAT ||
    it.category == CharCategory.LINE_SEPARATOR || it.category == CharCategory.PARAGRAPH_SEPARATOR }

@RequiresApi(34)
class CredentialActivity : FragmentActivity() {
    private val repo get() = (application as PassApplication).repository
    private val links by lazy { getSharedPreferences("autofill_signers", MODE_PRIVATE) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setResult(RESULT_CANCELED)
        if (savedInstanceState != null) return finish()
        setContent {
            PassTheme {
                Surface(Modifier.fillMaxSize()) {
                    var request by remember { mutableStateOf<Request?>(null) }
                    LaunchedEffect(Unit) {
                        try {
                            request = withContext(Dispatchers.IO) { Request() }
                        } catch (e: Exception) {
                            Log.w("PassCredential", "Credential request rejected: ${e.javaClass.simpleName}")
                            finish()
                        }
                    }
                    val current = request
                    if (current == null) {
                        Box(Modifier.fillMaxSize(), contentAlignment = androidx.compose.ui.Alignment.Center) {
                            CircularProgressIndicator()
                        }
                    } else {
                        SystemAuthGate(repo, current.recipient, ::finish) { Confirm(current, it) }
                    }
                }
            }
        }
    }

    private inner class Request {
        val operation = Operation.valueOf(requireNotNull(intent.action))
        val caller: Caller
        val passkey: PasskeyRequest?
        val save: CreatePasswordRequest?
        val allowed: Set<String>
        val recipient: String
        private val issued = intent.getLongExtra("issuedAt", -1)

        fun fresh() = issued >= 0 && SystemClock.elapsedRealtime() - issued in 0L..120_000L

        init {
            require(fresh())
            if (operation.create) {
                val request = requireNotNull(PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent))
                caller = Caller(request.callingAppInfo)
                val input = request.callingRequest
                allowed = emptySet()
                if (operation.passkey) {
                    require(input is CreatePublicKeyCredentialRequest)
                    passkey = PasskeyRequest(caller, input.requestJson, input.clientDataHash, true)
                    save = null
                } else {
                    require(input is CreatePasswordRequest && input.id.isNotBlank() && input.password.isNotEmpty())
                    save = input
                    passkey = null
                }
            } else {
                val request = requireNotNull(PendingIntentHandler.retrieveProviderGetCredentialRequest(intent))
                caller = Caller(request.callingAppInfo)
                save = null
                if (operation.passkey) {
                    val input = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().first()
                    passkey = PasskeyRequest(caller, input.requestJson, input.clientDataHash, false)
                    allowed = emptySet()
                } else {
                    allowed = request.credentialOptions.filterIsInstance<GetPasswordOption>().first().allowedUserIds
                    passkey = null
                }
            }
            recipient = listOfNotNull(caller.web ?: caller.app, passkey?.rp).joinToString(" · ")
        }

        fun choices(vault: VaultHandle): List<Choice> {
            if (passkey != null) {
                if (operation.create) return listOf(Choice(null, "Create passkey", passkey.username))
                return vault.findPasskeysForRp(passkey.rp, passkey.ids).map {
                    Choice(it.credentialId, "Use passkey", it.userName)
                }
            }
            val linked = links.getStringSet(caller.binding, emptySet()).orEmpty()
            val entries = vault.listEntrySummaries("").filter { entry ->
                entry.username.isNotBlank() && (allowed.isEmpty() || entry.username in allowed) &&
                    (save == null || entry.username == save.id) &&
                    if (caller.web == null) entry.id in linked
                    else (entry.extraWebsites + entry.website).any { matchesWebsite(it, caller.web) }
            }
            return buildList {
                if (save != null) add(Choice(null, "Save new password", save.id))
                entries.forEach {
                    val action = if (save == null) "Use password" else "Update password"
                    add(Choice(it.id, "$action · ${it.title}", it.username))
                }
            }
        }

        fun complete(vault: VaultHandle, choice: Choice, approval: SystemApproval): Intent {
            fun begin() {
                require(fresh() && vault === repo.systemVault() && !isFinishing && !isDestroyed)
                require(approval.beginCommit(SystemClock.elapsedRealtime(), repo.sessionEpoch))
            }
            val output = Intent()
            if (passkey != null) {
                begin()
                val json = passkey.execute(vault, choice.id, repo::systemVaultChanged)
                if (operation.create) {
                    PendingIntentHandler.setCreateCredentialResponse(output, CreatePublicKeyCredentialResponse(json))
                } else {
                    PendingIntentHandler.setGetCredentialResponse(output, GetCredentialResponse(PublicKeyCredential(json)))
                }
            } else if (save != null) {
                if (choice.id == null) {
                    begin()
                    val created = vault.addEntry(EntryDraft(
                        recipient, "", "LOGIN", "", save.id, save.password, caller.web.orEmpty(),
                        emptyList(), "", ""
                    ))
                    if (caller.web == null) {
                        val existing = links.getStringSet(caller.binding, emptySet()).orEmpty()
                        links.edit().putStringSet(caller.binding, existing + created.id).apply()
                    }
                } else {
                    val entry = vault.getEntry(choice.id)
                    require(entry.username == save.id && choice in choices(vault))
                    begin()
                    vault.updateEntry(entry.id, entry.withPassword(save.password))
                }
                repo.systemVaultChanged()
                PendingIntentHandler.setCreateCredentialResponse(output, CreatePasswordResponse())
            } else {
                require(choice in choices(vault))
                begin()
                val entry = vault.getEntrySecret(requireNotNull(choice.id))
                require(entry.username == choice.username && entry.password.isNotEmpty())
                PendingIntentHandler.setGetCredentialResponse(
                    output, GetCredentialResponse(PasswordCredential(entry.username, entry.password))
                )
            }
            return output
        }
    }

    @Composable
    private fun Confirm(request: Request, approval: SystemApproval) {
        val scope = rememberCoroutineScope()
        var choices by remember { mutableStateOf<List<Choice>?>(null) }
        var busy by remember { mutableStateOf(false) }
        val vault = remember { repo.systemVault() }
        LaunchedEffect(request) {
            try {
                choices = withContext(Dispatchers.IO) { request.choices(requireNotNull(vault)) }
            } catch (e: Exception) {
                Log.w("PassCredential", "Failed to load credential choices: ${e.javaClass.simpleName}")
                finish()
            }
        }
        Column(Modifier.safeDrawingPadding().padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(request.recipient, style = MaterialTheme.typography.titleLarge)
            if (choices == null || busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (choices?.isEmpty() == true) Text("No matching accounts in Pass")
            LazyColumn(Modifier.weight(1f, fill = false)) {
                items(choices.orEmpty()) { choice ->
                    FilledTonalButton(
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                        onClick = {
                            if (!busy && vault != null) {
                                busy = true
                                scope.launch {
                                    try {
                                        val output = withContext(Dispatchers.IO) { request.complete(vault, choice, approval) }
                                        if (request.fresh() && repo.systemVault() === vault && !isFinishing &&
                                            approval.isApproved(SystemClock.elapsedRealtime(), repo.sessionEpoch)) {
                                            setResult(RESULT_OK, output)
                                        }
                                    } catch (e: Exception) {
                                        Log.w("PassCredential", "Failed to complete credential request: ${e.javaClass.simpleName}")
                                        setResult(RESULT_CANCELED)
                                    } finally {
                                        finish()
                                    }
                                }
                            }
                        }
                    ) {
                        Text("${choice.label.singleLine()}\n${choice.username.singleLine()}")
                    }
                }
            }
            TextButton(onClick = ::finish, enabled = !busy) { Text("Cancel") }
        }
    }
}
