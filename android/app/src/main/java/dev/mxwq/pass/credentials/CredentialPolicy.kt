package dev.mxwq.pass.credentials

import java.net.InetAddress
import java.security.MessageDigest
import java.util.Base64
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

internal fun matchesWebsite(site: String, web: String): Boolean {
    val url = (if ("://" in site) site else "https://$site").toHttpUrlOrNull() ?: return false
    return url.isHttps && url.port == 443 && url.username.isEmpty() && url.password.isEmpty() &&
        "https://${url.host}" == web
}

internal fun supportedRegistration(
    algorithms: List<Long>, attachment: String?, resident: String?, attestation: String?
): Boolean = (algorithms.isEmpty() || -7L in algorithms) &&
    (attachment == null || attachment == "platform") &&
    resident in listOf(null, "required", "preferred", "discouraged") &&
    attestation in listOf(null, "none", "indirect", "direct")

private fun validDomain(host: String): Boolean {
    if (host.length !in 3..253 || !host.split('.').all(label::matches)) return false
    val url = "https://$host".toHttpUrlOrNull() ?: return false
    return url.host == host && url.topPrivateDomain() != null &&
        host.substringAfterLast('.').any { it in 'a'..'z' }
}

internal fun validRp(rp: String, webOrigin: String?): Boolean {
    if (!validDomain(rp)) return false
    if (webOrigin == null) return true
    val host = webOrigin.removePrefix("https://")
    return webOrigin == "https://$host" && validDomain(host) && (host == rp || host.endsWith(".$rp"))
}

internal fun publicAddress(address: InetAddress): Boolean {
    val octets = address.address.map { it.toInt() and 255 }
    val (a, b, c) = octets
    if (octets.size == 16) {
        return a in 0x20..0x3f && !(a == 0x20 && (b == 2 ||
            b == 1 && (c < 2 || c == 0xd && octets[3] == 0xb8))) &&
            !(a == 0x3f && b == 0xff && c < 0x10)
    }
    return when (a) {
        0, 10, 127, in 224..255 -> false
        100 -> b !in 64..127
        169 -> b != 254
        172 -> b !in 16..31
        192 -> b != 168 && !(b == 0 && c in listOf(0, 2)) && !(b == 88 && c == 99)
        198 -> b !in 18..19 && !(b == 51 && c == 100)
        203 -> !(b == 0 && c == 113)
        else -> true
    }
}

internal fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

internal fun validBytes(value: String, bounds: IntRange): Boolean {
    if (value.length > (bounds.last * 4 + 2) / 3) return false
    val bytes = try { Base64.getUrlDecoder().decode(value) } catch (_: IllegalArgumentException) { return false }
    return bytes.size in bounds && encode(bytes) == value
}

internal fun clientData(create: Boolean, challenge: String, origin: String, hash: ByteArray?): String {
    require(validBytes(challenge, 16..1024))
    val type = if (create) "webauthn.create" else "webauthn.get"
    // Both interpolated values have already been restricted to JSON-safe ASCII.
    val json = """{"type":"$type","challenge":"$challenge","origin":"$origin","crossOrigin":false}"""
    val bytes = json.toByteArray()
    require(hash == null || MessageDigest.isEqual(hash, sha256(bytes)))
    return encode(bytes)
}
