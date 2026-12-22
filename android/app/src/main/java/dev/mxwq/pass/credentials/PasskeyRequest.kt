package dev.mxwq.pass.credentials

import org.json.JSONArray
import org.json.JSONObject
import uniffi.pass_core.VaultHandle
import uniffi.pass_core.validatePasskeyRpId

private fun JSONObject.text(key: String) = (get(key) as String).also { require(it.isNotBlank()) }
private fun JSONObject.optional(key: String) = if (has(key)) text(key) else null
private fun JSONObject.objectOrEmpty(key: String) = if (has(key)) getJSONObject(key) else JSONObject()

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
    private val credProps: Boolean

    init {
        val options = strictJson(json) as JSONObject
        val relyingParty = if (create) options.getJSONObject("rp") else null
        rp = (if (create) relyingParty?.optional("id") else options.optional("rpId"))
            ?: requireNotNull(caller.web).removePrefix("https://")
        require(validRp(rp, caller.web) && validatePasskeyRpId(rp, caller.web?.removePrefix("https://") ?: rp))
        data = clientData(create, options.text("challenge"), caller.origin, hash)
        val extensions = options.objectOrEmpty("extensions")
        require(extensions.keys().asSequence().all { create && it == "credProps" })
        credProps = extensions.has("credProps") && (extensions.get("credProps") as Boolean)
        val selection = if (create) options.objectOrEmpty("authenticatorSelection") else options
        require(selection.optional("userVerification") in listOf(null, "required", "preferred", "discouraged"))
        if (create) {
            val params = options.getJSONArray("pubKeyCredParams")
            val algorithms = (0 until params.length()).map {
                val param = params.getJSONObject(it)
                require(param.text("type") == "public-key")
                param.get("alg") as Long
            }
            require(supportedRegistration(
                algorithms, selection.optional("authenticatorAttachment"),
                selection.optional("residentKey"), options.optional("attestation")
            ))
            if (selection.has("requireResidentKey")) require(selection.get("requireResidentKey") is Boolean)
        }
        val user = if (create) options.getJSONObject("user") else null
        username = user?.text("name").orEmpty()
        display = user?.text("displayName").orEmpty()
        userId = user?.text("id").orEmpty()
        rpName = relyingParty?.text("name").orEmpty()
        if (create) require(validBytes(userId, 1..64) && username.length <= 256 &&
            display.length <= 256 && rpName.length <= 256)
        val key = if (create) "excludeCredentials" else "allowCredentials"
        val descriptors = if (options.has(key)) options.getJSONArray(key) else JSONArray()
        require(descriptors.length() <= 256)
        ids = (0 until descriptors.length()).map {
            val descriptor = descriptors.getJSONObject(it)
            require(descriptor.text("type") == "public-key")
            descriptor.text("id").also { id -> require(validBytes(id, 1..1023)) }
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
            val result = if (caller.web == null) {
                vault.signAndroidPasskey(rp, id, data, caller.origin, true)
            } else {
                vault.signPasskey(id, rp, data, true)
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
