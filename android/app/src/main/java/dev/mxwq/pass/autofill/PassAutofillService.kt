@file:Suppress("DEPRECATION")

package dev.mxwq.pass.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.service.autofill.*
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import dev.mxwq.pass.MainActivity

internal const val REQUEST_TTL = 120_000L
internal val requests = Requests<Operation>(REQUEST_TTL, SystemClock::elapsedRealtime)
internal class Operation(val form: Form, val login: String? = null, val password: String? = null)

class PassAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val response = runCatching {
            val context = request.fillContexts.lastOrNull() ?: return@runCatching null
            val focus = if (Build.VERSION.SDK_INT >= 29) context.focusedId else null
            val form = parse(context.structure, focus)?.form ?: return@runCatching null
            val auth = pending(Operation(form), cancellationSignal)
            val menu = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, "Pass")
            }
            val dataset = Dataset.Builder(menu).setAuthentication(auth.intentSender)
            form.fields.values.forEach { dataset.setValue(it, null) }
            if (Build.VERSION.SDK_INT >= 30) runCatching {
                val spec = request.inlineSuggestionsRequest?.inlinePresentationSpecs?.firstOrNull {
                    UiVersions.INLINE_UI_VERSION_1 in UiVersions.getVersions(it.style)
                }
                if (spec != null) {
                    val attribution = PendingIntent.getActivity(this, 0,
                        Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
                    val content: UiVersions.Content = InlineSuggestionUi.newContentBuilder(attribution)
                        .setTitle("Pass").build()
                    dataset.setInlinePresentation(InlinePresentation(content.slice, spec, false))
                }
            }
            val builder = FillResponse.Builder().addDataset(dataset.build())
            form.passwordId?.let { password ->
                val user = form.fields[Role.USER]
                val type = SaveInfo.SAVE_DATA_TYPE_PASSWORD or (if (user != null) SaveInfo.SAVE_DATA_TYPE_USERNAME else 0)
                val save = SaveInfo.Builder(type, arrayOf(password))
                val optional = listOfNotNull(user, form.fields[Role.CONFIRM])
                if (optional.isNotEmpty()) save.setOptionalIds(optional.toTypedArray())
                builder.setSaveInfo(save.build()).setClientState(form.clientState())
            }
            builder.build()
        }.getOrNull()
        if (!cancellationSignal.isCanceled) callback.onSuccess(response)
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val sender = runCatching {
            val state = requireNotNull(request.clientState)
            val structure = request.fillContexts.last().structure
            val parsed = requireNotNull(parse(structure, state.getParcelable<AutofillId>("focus")))
            val form = parsed.form
            val actual = form.clientState()
            require(actual.keySet() == state.keySet() && actual.keySet().all { actual[it] == state[it] })
            val password = requireNotNull(passwordToSave(form.fields.keys
                .filter { it == Role.PASSWORD || it == Role.NEW || it == Role.CONFIRM }
                .associateWith(parsed::value)))
            val login = parsed.value(Role.USER).orEmpty().trim()
            require(login.length <= 1024)
            pending(Operation(form, login, password)).intentSender
        }.getOrNull()
        if (sender != null) callback.onSuccess(sender) else callback.onFailure(null)
    }

    private fun Form.clientState() = Bundle().apply {
        putString("app", recipient.app)
        putString("cert", recipient.signature)
        putBoolean("web", recipient.web)
        putString("scheme", recipient.scheme)
        putString("domain", recipient.domain)
        putParcelable("focus", focus)
        fields.forEach { (role, id) -> putParcelable(role.name, id) }
    }

    private fun pending(operation: Operation, signal: CancellationSignal? = null): PendingIntent {
        val id = requests.put(operation)
        Handler(Looper.getMainLooper()).postDelayed({ requests.cancel(id) }, REQUEST_TTL)
        signal?.setOnCancelListener { requests.cancel(id) }
        val intent = Intent(this, AutofillAuthActivity::class.java).setAction(id)
        // Android supplies EXTRA_ASSIST_STRUCTURE only for fill authentication.
        val flags = when {
            signal == null -> PendingIntent.FLAG_IMMUTABLE
            Build.VERSION.SDK_INT >= 31 -> PendingIntent.FLAG_MUTABLE
            else -> 0
        }
        return PendingIntent.getActivity(this, 0, intent, flags or PendingIntent.FLAG_ONE_SHOT)
    }
}
