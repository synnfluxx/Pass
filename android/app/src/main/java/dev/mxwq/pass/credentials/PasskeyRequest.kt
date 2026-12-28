package dev.mxwq.pass.credentials

import org.json.JSONArray
import org.json.JSONObject
import uniffi.pass_core.VaultHandle
import uniffi.pass_core.validatePasskeyRpId

private fun JSONObject.text(key: String) = (get(key) as String).also { require(it.isNotBlank()) }
private fun JSONObject.optional(key: String) =
    if (has(key) && !isNull(key)) (get(key) as String).takeIf { it.isNotBlank() } else null
private fun JSONObject.optionalTextOrEmpty(key: String) =
    if (has(key) && !isNull(key)) (get(key) as String) else ""
private fun JSONObject.objectOrEmpty(key: String) =
    if (has(key) && !isNull(key)) getJSONObject(key) else JSONObject()

internal class PasskeyRequest(
    private val caller: Caller,
    json: String,
    hash: ByteArray?,
    private val create: Boolean
) {
    val rp: String
    val ids: List<String>
    val username: String
    private val display: String
    private val userId: String
    private val rpName: String
    private val data: String
    private val clientDataHash: ByteArray?
    private val credProps: Boolean

    init {
        val options = strictJson(json) as JSONObject
        val relyingParty = if (create) options.getJSONObject("rp") else null
        rp = ((if (create) relyingParty?.optional("id") else options.optional("rpId"))
            ?: requireNotNull(caller.web).removePrefix("https://")).trim().lowercase()
        require(validRp(rp, caller.web) && validatePasskeyRpId(rp, caller.web?.removePrefix("https://") ?: rp))
        val challenge = options.text("challenge")
        if (hash != null && caller.web != null) {
            // Privileged browsers construct their own clientDataJSON and supply its SHA-256 hash.
            require(hash.size == 32)
            clientDataHash = hash.copyOf()
            data = clientData(create, challenge, caller.origin, null)
        } else {
            clientDataHash = null
            data = clientData(create, challenge, caller.origin, hash)
        }
        val extensions = options.objectOrEmpty("extensions")
        credProps = create && extensions.has("credProps") && !extensions.isNull("credProps") &&
            (extensions.opt("credProps") as? Boolean == true)
        val selection = if (create) options.objectOrEmpty("authenticatorSelection") else options
        require(selection.optional("userVerification") in listOf(null, "required", "preferred", "discouraged"))
        if (create) {
            val params = if (options.has("pubKeyCredParams") && !options.isNull("pubKeyCredParams")) {
                options.getJSONArray("pubKeyCredParams")
            } else {
                JSONArray()
            }
            val algorithms = buildList {
                for (i in 0 until params.length()) {
                    val param = params.getJSONObject(i)
                    if (param.optional("type") == "public-key") {
                        add((param.get("alg") as Number).toLong())
                    }
                }
            }
            require(supportedRegistration(
                algorithms, selection.optional("authenticatorAttachment"),
                selection.optional("residentKey"), options.optional("attestation")
            ))
            if (selection.has("requireResidentKey") && !selection.isNull("requireResidentKey")) {
                require(selection.get("requireResidentKey") is Boolean)
            }
        }
        val user = if (create) options.getJSONObject("user") else null
        username = user?.optionalTextOrEmpty("name").orEmpty()
        display = user?.optionalTextOrEmpty("displayName").orEmpty().ifBlank { username }
        userId = user?.text("id").orEmpty()
        rpName = relyingParty?.optionalTextOrEmpty("name").orEmpty().ifBlank { rp }
        if (create) require(validBytes(userId, 1..64) && username.length <= 256 &&
            display.length <= 256 && rpName.length <= 256)
        val key = if (create) "excludeCredentials" else "allowCredentials"
        val descriptors = if (options.has(key) && !options.isNull(key)) options.getJSONArray(key) else JSONArray()
        require(descriptors.length() <= 256)
        ids = buildList {
            for (i in 0 until descriptors.length()) {
                val descriptor = descriptors.getJSONObject(i)
                if (descriptor.optional("type") == "public-key") {
                    val id = descriptor.text("id")
                    require(validBytes(id, 1..1023))
                    add(id)
                }
            }
        }
        require(caller.authorized(rp))
    }

    fun execute(vault: VaultHandle, id: String?, changed: () -> Unit): String {
        val response = JSONObject().put("clientDataJSON", data)
        val extensions = JSONObject()
        val credentialId = if (create) {
            val result = vault.createPasskey(rp, rpName, userId, username, display, ids, true)
            changed()
            if (credProps) extensions.put("credProps", JSONObject().put("rk", true))
            response.put("attestationObject", result.attestationObjectB64url)
                .put("authenticatorData", result.authenticatorDataB64url)
                .put("publicKey", result.publicKeySpkiB64url)
                .put("publicKeyAlgorithm", -7)
                .put("transports", JSONArray().put("internal"))
            result.credentialId
        } else {
            require(id != null && (ids.isEmpty() || id in ids))
            val result = when {
                clientDataHash != null -> vault.signPasskeyWithHash(rp, id, clientDataHash, true)
                caller.web == null -> vault.signAndroidPasskey(rp, id, data, caller.origin, true)
                else -> vault.signPasskey(id, rp, data, true)
            }
            changed()
            response.put("authenticatorData", result.authenticatorDataB64url)
                .put("signature", result.signatureB64url)
                .put("userHandle", result.userHandleB64url)
            result.credentialId
        }
        return JSONObject().put("type", "public-key").put("id", credentialId).put("rawId", credentialId)
            .put("authenticatorAttachment", "platform").put("response", response)
            .put("clientExtensionResults", extensions).toString()
    }
}
