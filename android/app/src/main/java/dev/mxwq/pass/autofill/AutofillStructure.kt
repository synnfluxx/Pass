package dev.mxwq.pass.autofill

import android.app.assist.AssistStructure
import android.content.Context
import android.content.pm.PackageManager
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import java.security.MessageDigest

internal data class Form(
    val recipient: Recipient,
    val fields: Map<Role, AutofillId>,
    val focus: AutofillId?
) {
    val passwordId get() = fields[Role.NEW] ?: fields[Role.PASSWORD]
}

internal class Parsed(val form: Form, private val nodes: Map<AutofillId, AssistStructure.ViewNode>) {
    fun value(role: Role): String? {
        val node = nodes[form.fields[role]] ?: return null
        return node.autofillValue?.takeIf { it.isText }?.textValue?.toString() ?: node.text?.toString()
    }
}

@Suppress("DEPRECATION")
internal fun Context.signer(app: String): String? = runCatching {
    val info = packageManager.getPackageInfo(app, PackageManager.GET_SIGNING_CERTIFICATES)
    val cert = info.signingInfo?.apkContentsSigners?.singleOrNull() ?: return null
    MessageDigest.getInstance("SHA-256").digest(cert.toByteArray()).joinToString("") { "%02x".format(it) }
}.getOrNull()

internal fun Context.parse(structure: AssistStructure, focusedId: AutofillId?): Parsed? {
    val app = structure.activityComponent?.packageName ?: return null
    if (app == packageName) return null
    val signature = signer(app) ?: return null
    val inputs = mutableListOf<Input<AutofillId>>()
    val nodes = mutableMapOf<AutofillId, AssistStructure.ViewNode>()
    val targets = mutableMapOf<AutofillId, Recipient>()
    var group = 0
    var focus = focusedId
    var count = 0

    fun visit(node: AssistStructure.ViewNode, parent: Recipient, window: Int, depth: Int) {
        require(++count <= 10000 && depth <= 100)
        if (node.visibility != View.VISIBLE) return
        val html = node.htmlInfo
        val web = parent.web || html != null || node.webDomain != null || node.className == "android.webkit.WebView"
        val target = when {
            node.webDomain != null -> parent.copy(web = true, scheme = node.webScheme, domain = node.webDomain)
            web != parent.web -> parent.copy(web = web)
            else -> parent
        }
        val section = if (html?.tag.equals("form", true) || node.className == "android.webkit.WebView") ++group else window
        val id = node.autofillId
        if (id != null && node.isEnabled && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
            if (node.isFocused && focusedId == null) {
                require(focus == null)
                focus = id
            }
            val hints = buildList {
                node.autofillHints?.let { addAll(it) }
                html?.attributes?.forEach {
                    if (it.first.lowercase() in listOf("type", "autocomplete", "name", "id", "placeholder")) add(it.second)
                }
                listOfNotNull(node.hint, node.idEntry, node.contentDescription?.toString()).forEach { add(it) }
            }.joinToString(" ")
            val variation = node.inputType and InputType.TYPE_MASK_VARIATION
            val text = node.inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT
            val password = text && variation in listOf(InputType.TYPE_TEXT_VARIATION_PASSWORD,
                InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD, InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
            val email = text && variation in listOf(InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS,
                InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)
            val role = classify(if (email) "$hints email" else hints, password)
            if (role != null) {
                require(nodes.put(id, node) == null)
                inputs += Input(id, section, role)
                targets[id] = target
            }
        }
        for (i in 0 until node.childCount) visit(node.getChildAt(i), target, section, depth + 1)
    }

    val native = Recipient(app, signature, false, null, null)
    for (i in 0 until structure.windowNodeCount) {
        visit(structure.getWindowNodeAt(i).rootViewNode, native, ++group, 0)
    }
    val fields = selectForm(inputs, focus) ?: return null
    val target = fields.values.map { targets.getValue(it) }.distinct().singleOrNull() ?: return null
    return Parsed(Form(target, fields, focus), nodes)
}
