package dev.mxwq.pass.autofill

import java.net.URI
import java.util.UUID
import uniffi.pass_core.EntryDraft
import uniffi.pass_core.VaultEntry

private const val VIA_CERT = "3df7f89d3b8d1315f05710c914fccbcf3a4e24980afddccb8dcebde90836a390"

internal data class Recipient(
    val app: String,
    val signature: String,
    val web: Boolean,
    val scheme: String?,
    val domain: String?
) {
    val host = domain?.lowercase()?.takeIf {
        app == "mark.via.gp" && signature == VIA_CERT && scheme == "https" &&
            it.contains('.') && runCatching { URI("https://$it").host == it }.getOrDefault(false)
    }
    val linkKey = if (web || domain != null || app == "mark.via" || app.startsWith("mark.via.")) null
        else "$app:$signature"
    val label = host?.let { "$it · Via" } ?: if (linkKey == null) "$app · Unverified site" else app

    fun matches(url: String): Boolean {
        if (host == null) return false
        val uri = runCatching { URI(if ("://" in url) url else "https://$url") }.getOrNull() ?: return false
        return uri.scheme.equals("https", true) && uri.userInfo == null &&
            uri.port in listOf(-1, 443) && host.equals(uri.host, true)
    }
}

internal enum class Role { USER, PASSWORD, NEW, CONFIRM, OTP }
internal data class Input<T>(val id: T, val group: Int, val role: Role)

internal fun classify(hints: String, password: Boolean): Role? {
    val tokens = hints.lowercase().split(Regex("[^\\p{L}\\d]+")).toSet()
    fun has(vararg keys: String) = keys.any { it in tokens }
    return when {
        tokens.any { it.startsWith("creditcard") } || has("cc", "cvv", "cvc", "search") ||
            tokens.containsAll(listOf("credit", "card")) -> null
        has("otp", "smsotpcode", "emailotpcode", "onetimecode", "totp", "2fa") ||
            tokens.containsAll(listOf("one", "time", "code")) -> Role.OTP
        has("confirmpassword", "repeatpassword") || (has("confirm", "repeat", "повторите") &&
            (password || has("password", "пароль"))) -> Role.CONFIRM
        has("newpassword") || (has("new", "новый") && (password || has("password", "пароль"))) -> Role.NEW
        password || has("password", "currentpassword", "пароль") -> Role.PASSWORD
        has("username", "newusername", "email", "emailaddress", "login", "логин", "почта") ||
            tokens.containsAll(listOf("user", "name")) -> Role.USER
        else -> null
    }
}

internal fun passwordToSave(fields: Map<Role, String?>): String? {
    val password = fields[if (Role.NEW in fields) Role.NEW else Role.PASSWORD] ?: return null
    if (Role.CONFIRM in fields && fields[Role.CONFIRM] != password) return null
    return password.takeIf { it.length in 1..4096 }
}

internal fun <T> selectForm(inputs: List<Input<T>>, focus: T?): Map<Role, T>? {
    val group = if (focus == null) inputs.map { it.group }.distinct().singleOrNull()
        else inputs.singleOrNull { it.id == focus }?.group
    if (group == null) return null
    val selected = inputs.filter { it.group == group }
    if (selected.distinctBy { it.id }.size != selected.size) return null
    val roles = selected.associate { it.role to it.id }
    if (roles.size != selected.size || Role.CONFIRM in roles && Role.NEW !in roles) return null
    return roles
}

internal class Requests<T : Any>(private val ttl: Long, private val now: () -> Long) {
    private class Ticket<T>(val value: T, val until: Long, var claimed: Boolean = false)
    private val pending = linkedMapOf<String, Ticket<T>>()

    @Synchronized fun put(value: T): String {
        if (pending.size >= 24) pending.remove(pending.keys.first())
        val id = UUID.randomUUID().toString()
        pending[id] = Ticket(value, now() + ttl)
        return id
    }

    @Synchronized fun claim(id: String): T? {
        val ticket = pending[id] ?: return null
        if (ticket.claimed || now() >= ticket.until) return null
        ticket.claimed = true
        return ticket.value
    }

    @Synchronized fun active(id: String): T? =
        pending[id]?.takeIf { it.claimed && now() < it.until }?.value

    @Synchronized fun unclaimed(matches: (T) -> Boolean): String? =
        pending.entries.lastOrNull { (_, ticket) ->
            !ticket.claimed && now() < ticket.until && matches(ticket.value)
        }?.key

    @Synchronized fun consume(id: String): T? = active(id).also { pending.remove(id) }

    @Synchronized fun cancel(id: String) { pending.remove(id) }
}

internal fun VaultEntry.withPassword(value: String) = EntryDraft(
    title, subtitle, category, folder, username, value, website, extraWebsites, totpSecret, notes
)
