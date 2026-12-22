package dev.mxwq.pass.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import dev.mxwq.pass.PassApplication

data class ParsedAutofillFields(
    val usernameIds: List<AutofillId>,
    val passwordIds: List<AutofillId>,
    val webDomain: String?,
    val appPackage: String?
) {
    val allIds: List<AutofillId>
        get() = (usernameIds + passwordIds).distinct()
}

class PassAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val parsed = parseStructure(structure)
        if (parsed.allIds.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val repo = (application as PassApplication).repository
        val state = repo.state.value

        val responseBuilder = FillResponse.Builder()

        // If vault is locked, require explicit unlock via AutofillAuthActivity.
        if (!state.isUnlocked) {
            val authIntent = buildAuthIntent(parsed, requestCode = 1001)
            val presentation = buildPresentation("Unlock Pass", "Authenticate to fill credentials")
            responseBuilder.setAuthentication(
                parsed.allIds.toTypedArray(),
                authIntent.intentSender,
                presentation
            )
            callback.onSuccess(responseBuilder.build())
            return
        }

        // Strict domain and package verification: unknown apps NEVER receive passwords automatically.
        val matches = repo.findAutofillMatches(
            webDomain = parsed.webDomain,
            appPackage = parsed.appPackage
        )

        var addedAny = false
        for (entry in matches.take(5)) {
            val secret = repo.getEntrySecret(entry.id) ?: continue
            val dsBuilder = Dataset.Builder(
                buildPresentation(
                    entry.title.ifBlank { "Pass" },
                    entry.username.ifBlank { entry.website }
                )
            )
            var hasField = false
            for (uid in parsed.usernameIds) {
                if (secret.username.isNotEmpty()) {
                    dsBuilder.setValue(uid, AutofillValue.forText(secret.username))
                    hasField = true
                }
            }
            for (pid in parsed.passwordIds) {
                if (secret.password.isNotEmpty()) {
                    dsBuilder.setValue(pid, AutofillValue.forText(secret.password))
                    hasField = true
                }
            }
            if (hasField) {
                responseBuilder.addDataset(dsBuilder.build())
                addedAny = true
            }
        }

        // Always allow explicit user selection in Pass (and for unknown apps, this is the ONLY option).
        val pickerIntent = buildAuthIntent(parsed, requestCode = 1002)
        val pickerPresentation = buildPresentation(
            "Choose from Pass…",
            parsed.webDomain ?: parsed.appPackage ?: "Select an entry manually"
        )
        val pickerDataset = Dataset.Builder(pickerPresentation).apply {
            for (id in parsed.allIds) {
                setValue(id, null)
            }
            setAuthentication(pickerIntent.intentSender)
        }.build()
        responseBuilder.addDataset(pickerDataset)

        if (!addedAny && matches.isEmpty()) {
            // Only manual picker dataset is returned; zero credentials exposed to unknown app.
        }
        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
    }

    private fun buildAuthIntent(parsed: ParsedAutofillFields, requestCode: Int): PendingIntent {
        val intent = Intent(this, AutofillAuthActivity::class.java).apply {
            putParcelableArrayListExtra(AutofillAuthActivity.EXTRA_USERNAME_IDS, ArrayList(parsed.usernameIds))
            putParcelableArrayListExtra(AutofillAuthActivity.EXTRA_PASSWORD_IDS, ArrayList(parsed.passwordIds))
            putExtra(AutofillAuthActivity.EXTRA_WEB_DOMAIN, parsed.webDomain)
            putExtra(AutofillAuthActivity.EXTRA_APP_PACKAGE, parsed.appPackage)
        }
        return PendingIntent.getActivity(
            this,
            requestCode,
            intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    private fun buildPresentation(title: String, subtitle: String): RemoteViews {
        return RemoteViews(packageName, android.R.layout.simple_list_item_2).apply {
            setTextViewText(android.R.id.text1, title)
            setTextViewText(android.R.id.text2, subtitle)
        }
    }

    private fun parseStructure(structure: AssistStructure): ParsedAutofillFields {
        val usernameIds = mutableListOf<AutofillId>()
        val passwordIds = mutableListOf<AutofillId>()
        var webDomain: String? = null
        val appPackage = structure.activityComponent?.packageName

        fun traverse(node: AssistStructure.ViewNode) {
            if (webDomain == null && !node.webDomain.isNullOrBlank()) {
                webDomain = node.webDomain
            }
            val autofillId = node.autofillId
            if (autofillId != null && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
                val htmlAttrs = node.htmlInfo?.attributes?.associate {
                    it.first.lowercase() to it.second.lowercase()
                }.orEmpty()
                val hintText = listOfNotNull(node.hint, node.idEntry, node.contentDescription?.toString())
                    .joinToString(" ")
                    .lowercase()

                val inputVariation = node.inputType and InputType.TYPE_MASK_VARIATION
                val isPasswordInput = inputVariation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                    inputVariation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                    inputVariation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD

                val isPassword = hints.any { it.contains("password") } ||
                    htmlAttrs["type"] == "password" ||
                    htmlAttrs["autocomplete"]?.contains("password") == true ||
                    isPasswordInput ||
                    hintText.contains("password") ||
                    hintText.contains("passcode")

                val isUsername = !isPassword && (
                    hints.any {
                        it.contains("username") || it.contains("email") || it == View.AUTOFILL_HINT_USERNAME
                    } ||
                        htmlAttrs["type"] == "email" ||
                        htmlAttrs["autocomplete"]?.let { it.contains("username") || it.contains("email") } == true ||
                        inputVariation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                        inputVariation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS ||
                        hintText.contains("email") ||
                        hintText.contains("username") ||
                        hintText.contains("login")
                    )

                if (isPassword) {
                    passwordIds.add(autofillId)
                } else if (isUsername) {
                    usernameIds.add(autofillId)
                }
            }
            for (i in 0 until node.childCount) {
                traverse(node.getChildAt(i))
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            traverse(structure.getWindowNodeAt(i).rootViewNode)
        }

        return ParsedAutofillFields(
            usernameIds = usernameIds.distinct(),
            passwordIds = passwordIds.distinct(),
            webDomain = webDomain,
            appPackage = appPackage
        )
    }
}
