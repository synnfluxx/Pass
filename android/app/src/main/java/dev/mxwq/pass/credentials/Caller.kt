package dev.mxwq.pass.credentials

import android.util.JsonReader
import android.util.JsonToken
import androidx.credentials.provider.CallingAppInfo
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject

// Release only: https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
private const val CHROME = "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
private const val BROWSERS = """{"apps":[{"type":"android","info":{"package_name":"com.android.chrome",
    "signatures":[{"build":"release","cert_fingerprint_sha256":"$CHROME"}]}}]}"""

internal class Caller(info: CallingAppInfo) {
    val app = info.packageName
    // Framework supplies the current APK signers in the final request, including non-visible apps.
    private val digest = sha256(requireNotNull(info.signingInfo.apkContentsSigners.singleOrNull()).toByteArray())
    private val fingerprint = digest.joinToString(":") { "%02X".format(it) }
    val web = info.getOrigin(BROWSERS)
    val origin = web ?: "android:apk-key-hash:${encode(digest)}"
    val binding = "$app:" + digest.joinToString("") { "%02x".format(it) }

    init {
        require(app.isNotBlank())
        if (web != null) {
            require(app == "com.android.chrome" && fingerprint == CHROME)
            require(validRp(web.removePrefix("https://"), web))
        } else {
            require(app != "com.android.chrome" && app != "mark.via" && !app.startsWith("mark.via."))
        }
    }

    fun authorized(rp: String): Boolean {
        if (!validRp(rp, web)) return false
        if (web != null) return true
        val request = Request.Builder().url("https://$rp/.well-known/assetlinks.json").build()
        val statements = dal.newCall(request).execute().use { response ->
            require(response.code == 200)
            val body = requireNotNull(response.body)
            val mime = requireNotNull(body.contentType())
            require(mime.type == "application" && mime.subtype == "json")
            require(body.contentLength() <= LIMIT && !body.source().request(LIMIT + 1L))
            strictJson(body.bytes().decodeToString(throwOnInvalidSequence = true)) as JSONArray
        }
        return (0 until statements.length()).any { i ->
            val statement = statements.optJSONObject(i) ?: return@any false
            val target = statement.optJSONObject("target") ?: return@any false
            statement.optJSONArray("relation").containsText("delegate_permission/common.get_login_creds") &&
                target.opt("namespace") == "android_app" && target.opt("package_name") == app &&
                target.optJSONArray("sha256_cert_fingerprints").containsText(fingerprint)
        }
    }
}

private const val LIMIT = 256 * 1024

private fun JSONArray?.containsText(text: String): Boolean =
    this != null && (0 until length()).any { opt(it) == text }

private val dal by lazy {
    OkHttpClient.Builder()
        .proxy(Proxy.NO_PROXY)
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .callTimeout(6, TimeUnit.SECONDS)
        .connectTimeout(3, TimeUnit.SECONDS)
        .readTimeout(3, TimeUnit.SECONDS)
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> =
                Dns.SYSTEM.lookup(hostname).filter(::publicAddress).ifEmpty { throw UnknownHostException() }
        }).build()
}

// JSONObject(String) accepts duplicate keys and non-JSON input on Android.
internal fun strictJson(text: String): Any {
    require(text.length <= LIMIT)
    return JsonReader(text.reader()).use { reader ->
        fun read(depth: Int): Any {
            require(depth <= 16)
            return when (reader.peek()) {
                JsonToken.BEGIN_ARRAY -> JSONArray().apply {
                    reader.beginArray()
                    while (reader.hasNext()) put(read(depth + 1))
                    reader.endArray()
                }
                JsonToken.BEGIN_OBJECT -> JSONObject().apply {
                    reader.beginObject()
                    while (reader.hasNext()) {
                        val name = reader.nextName()
                        require(!has(name))
                        put(name, read(depth + 1))
                    }
                    reader.endObject()
                }
                JsonToken.BOOLEAN -> reader.nextBoolean()
                JsonToken.NUMBER -> reader.nextLong()
                JsonToken.STRING -> reader.nextString()
                JsonToken.NULL -> { reader.nextNull(); JSONObject.NULL }
                else -> error("Invalid JSON")
            }
        }
        read(0).also { require(reader.peek() == JsonToken.END_DOCUMENT) }
    }
}
