@file:Suppress("DEPRECATION")

package dev.mxwq.pass.autofill

import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import dev.mxwq.pass.PassApplication
import dev.mxwq.pass.security.SystemAuthGate
import dev.mxwq.pass.ui.theme.PassTheme
import kotlinx.coroutines.launch
import uniffi.pass_core.EntryDraft
import uniffi.pass_core.EntrySummary

class AutofillAuthActivity : FragmentActivity() {
    private val repo by lazy { (application as PassApplication).repository }
    private val links by lazy { getSharedPreferences("autofill_signers", MODE_PRIVATE) }
    private val ticket get() = intent.action.orEmpty()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setResult(RESULT_CANCELED)
        val operation = requests.claim(ticket) ?: return finish()
        val form = operation.form
        val login = operation.login
        if (login == null && !sameForm(form)) return finish()
        val target = form.recipient
        setContent {
            PassTheme {
                SystemAuthGate(repo, target.label, ::finish) { approval ->
                    val state by repo.state.collectAsState()
                    val epoch = remember { repo.sessionEpoch }
                    var busy by remember { mutableStateOf(false) }
                    val scope = rememberCoroutineScope()
                    BackHandler { if (!busy) finish() }
                    val linked = remember { target.linkKey?.let { links.getStringSet(it, emptySet()) }.orEmpty() }
                    Picker(form, login, state.entries, linked, busy, ::finish) { choice ->
                        if (!busy) {
                            busy = true
                            scope.launch {
                                val request = if (login == null) requests.active(ticket) else requests.consume(ticket)
                                val success = request != null && !isFinishing && epoch == repo.sessionEpoch &&
                                    repo.state.value.isUnlocked && signer(target.app) == target.signature &&
                                    approval.beginCommit(android.os.SystemClock.elapsedRealtime(), repo.sessionEpoch) &&
                                    perform(request, choice, epoch) && epoch == repo.sessionEpoch && repo.state.value.isUnlocked
                                if (success && choice.link) target.linkKey?.let { key ->
                                    choice.entry?.let { links.edit().putStringSet(key, linked + it.id).apply() }
                                }
                                if (!success) Toast.makeText(this@AutofillAuthActivity,
                                    "Request unavailable. Try again.", Toast.LENGTH_SHORT).show()
                                finish()
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        requests.cancel(ticket)
        super.onDestroy()
    }

    private fun sameForm(form: Form) = runCatching {
        val structure = intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        structure != null && parse(structure, form.focus)?.form == form
    }.getOrDefault(false)

    private suspend fun perform(request: Operation, choice: Choice, epoch: Long): Boolean {
        val form = request.form
        val target = form.recipient
        val entry = choice.entry
        val password = request.password
        if (password != null && entry != null) {
            val old = repo.getEntry(entry.id) ?: return false
            if (old.username != entry.username || old.title != entry.title ||
                (!request.login.isNullOrBlank() && old.username != request.login)) return false
            return repo.updateEntry(entry.id, old.withPassword(password)).isSuccess
        }
        if (password == null && !sameForm(form)) return false
        val values = mutableMapOf<Role, String>()
        if (password != null || choice.generate) {
            val login = request.login ?: choice.login.trim()
            val secret = password ?: runCatching { repo.generatePassword() }.getOrNull() ?: return false
            if (secret.isEmpty()) return false
            val draft = EntryDraft(target.host ?: target.app, "", "LOGIN", "", login, secret,
                target.host?.let { "https://$it" }.orEmpty(), emptyList(), "", "")
            val created = repo.addEntry(draft).getOrNull() ?: return false
            if (choice.link) target.linkKey?.let { key ->
                links.edit().putStringSet(key, links.getStringSet(key, emptySet()).orEmpty() + created.id).apply()
            }
            if (password != null) return true
            if (login.isNotEmpty()) values[Role.USER] = login
            values[Role.NEW] = secret
            values[Role.CONFIRM] = secret
        } else {
            if (entry == null) return false
            if (choice.otp) {
                values[Role.OTP] = repo.getEntryTotp(entry.id)?.code ?: return false
            } else {
                val secret = repo.getEntrySecret(entry.id) ?: return false
                if (secret.username != entry.username) return false
                if (secret.username.isNotEmpty()) values[Role.USER] = secret.username
                if (secret.password.isNotEmpty()) values[Role.PASSWORD] = secret.password
            }
        }
        val fields = form.fields.filterKeys { it in values }
        if (fields.isEmpty() || isFinishing || !repo.state.value.isUnlocked || !sameForm(form)) return false
        val dataset = Dataset.Builder(RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, "Pass")
        })
        fields.forEach { (role, id) -> dataset.setValue(id, AutofillValue.forText(values.getValue(role))) }
        val result = Intent().apply {
            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build())
            if (Build.VERSION.SDK_INT >= 31) {
                putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true)
            }
        }
        if (epoch != repo.sessionEpoch || requests.consume(ticket) !== request) return false
        setResult(RESULT_OK, result)
        return true
    }
}

private data class Choice(
    val entry: EntrySummary? = null,
    val link: Boolean = false,
    val otp: Boolean = false,
    val generate: Boolean = false,
    val login: String = ""
)

@Composable
private fun Picker(
    form: Form,
    login: String?,
    entries: List<EntrySummary>,
    linked: Set<String>,
    busy: Boolean,
    cancel: () -> Unit,
    confirm: (Choice) -> Unit
) {
    val target = form.recipient
    val saving = login != null
    val otp = !saving && Role.OTP in form.fields &&
        (form.fields[Role.OTP] == form.focus || form.fields.size == 1)
    val generate = !saving && !otp && Role.NEW in form.fields
    val unknown = target.host == null && target.linkKey == null
    var query by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<EntrySummary?>(null) }
    var link by remember { mutableStateOf(false) }
    val matches = remember(entries, query) {
        entries.filter {
            (!otp || it.hasTotp) && (!saving || login.isNullOrBlank() || it.username == login) &&
                if (query.isBlank()) it.id in linked || target.matches(it.website) || it.extraWebsites.any(target::matches)
                else listOf(it.title, it.username, it.website).any { value -> value.contains(query.trim(), true) }
        }
    }
    Surface(Modifier.fillMaxSize()) {
        Column(Modifier.safeDrawingPadding().imePadding().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(target.label, style = MaterialTheme.typography.titleLarge)
            if (unknown) Text("Check the address in your browser. This choice won’t link the browser to your account.",
                color = MaterialTheme.colorScheme.error)
            if (saving) Text("${login.ifBlankOrMissing()}  ·  ••••••••", maxLines = 2)
            LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (target.linkKey != null) item {
                    Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                        Checkbox(link, { link = it }, enabled = !busy)
                        Text("Remember this account for this app")
                    }
                }
                if (generate) item {
                    OutlinedTextField(username, { username = it }, Modifier.fillMaxWidth(),
                        label = { Text("New account login") }, singleLine = true)
                    Button({ confirm(Choice(link = link, generate = true, login = username)) },
                        enabled = !busy && username.isNotBlank()) { Text("Generate, save and fill password") }
                }
                if (saving) item {
                    OutlinedButton({ confirm(Choice(link = link)) }, enabled = !busy) { Text("Save as new account") }
                    Text("Or choose an account to update", style = MaterialTheme.typography.titleMedium)
                }
                if (!generate || Role.PASSWORD in form.fields) {
                    item {
                        OutlinedTextField(query, { query = it; selected = null }, Modifier.fillMaxWidth(),
                            label = { Text("Search Pass") }, singleLine = true)
                    }
                    items(matches, key = { it.id }) { entry ->
                        Column(Modifier.fillMaxWidth().clickable(enabled = !busy) { selected = entry }.padding(vertical = 8.dp)) {
                            Text(entry.title, style = MaterialTheme.typography.titleMedium)
                            Text(entry.username.ifBlankOrMissing(), color = MaterialTheme.colorScheme.onSurfaceVariant)
                            if (selected == entry) {
                                Button({ confirm(Choice(entry, link, otp)) }, enabled = !busy) {
                                    Text(when {
                                        saving -> "Update password"
                                        otp -> "Fill verification code"
                                        Role.PASSWORD !in form.fields -> "Fill username"
                                        else -> "Fill password"
                                    })
                                }
                                if (!otp && !saving && Role.OTP in form.fields && entry.hasTotp) {
                                    OutlinedButton({ confirm(Choice(entry, link, otp = true)) }, enabled = !busy) {
                                        Text("Fill verification code only")
                                    }
                                }
                            }
                        }
                        HorizontalDivider()
                    }
                    if (matches.isEmpty()) item {
                        Text(if (query.isBlank()) "Search by account or website" else "No matching accounts")
                    }
                }
            }
            TextButton(cancel, enabled = !busy) { Text("Cancel") }
        }
    }
}

private fun String?.ifBlankOrMissing() = this?.takeIf { it.isNotBlank() } ?: "No username"
