package dev.mxwq.pass.sync

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

data class BridgeMergeResult(
    val pulled: Int,
    val localAhead: Boolean
)

sealed class BridgeError(message: String) : Exception(message) {
    class Locked : BridgeError("Vault is locked")
    class InvalidPassword : BridgeError("Invalid password or corrupted vault")
    class VaultMismatch : BridgeError("Vault ID mismatch")
    class KeyEpochMismatch : BridgeError("Remote key epoch is not newer than local epoch")
    class Other(msg: String) : BridgeError(msg)
}

interface VaultSyncBridge {
    @Throws(BridgeError::class)
    fun getKeyEpoch(): Long

    @Throws(BridgeError::class)
    fun exportEncryptedBytes(): ByteArray

    @Throws(BridgeError::class)
    fun mergeRemote(remoteBytes: ByteArray): BridgeMergeResult

    @Throws(BridgeError::class)
    fun mergeRemoteWithNewPassword(remoteBytes: ByteArray, newPassword: String): BridgeMergeResult
}

data class PendingPasswordRotation(
    val remoteBytes: ByteArray,
    val serverETag: String,
    val serverKeyEpoch: Long
)

data class InitialVaultDownload(
    val bytes: ByteArray,
    val etag: String,
    val keyEpoch: Long
)

sealed class SyncOutcome {
    data class Synced(val pulled: Int, val pushed: Boolean, val etag: String) : SyncOutcome()
    data object UpToDate : SyncOutcome()
    data class NeedsNewMasterPassword(val pending: PendingPasswordRotation) : SyncOutcome()
    data object Unauthorized : SyncOutcome()
    data object VaultLocked : SyncOutcome()
    data class Failed(val message: String) : SyncOutcome()
}

/**
 * HTTPS-only sync client for Pass.
 * Never performs cryptography or merge logic in Kotlin — delegates strictly to Rust core via VaultSyncBridge.
 */
class SyncClient(
    private val allowInsecureForTests: Boolean = false,
    client: OkHttpClient? = null
) {
    private val http: OkHttpClient = client ?: OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .writeTimeout(60, TimeUnit.SECONDS)
        .cache(null)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    companion object {
        const val MAX_ATTEMPTS = 5
        const val MAX_VAULT_BYTES = 16 * 1024 * 1024
        const val HEADER_KEY_EPOCH = "X-Key-Epoch"
        private val OCTET_STREAM = "application/octet-stream".toMediaType()
    }

    fun buildVaultEndpoint(baseUrlRaw: String): HttpUrl {
        val trimmed = baseUrlRaw.trim().trimEnd('/')
        require(trimmed.isNotEmpty()) { "Sync server URL is empty." }
        val parsed = trimmed.toHttpUrlOrNull()
            ?: throw IllegalArgumentException("Invalid sync server URL.")
        if (!allowInsecureForTests && !parsed.isHttps) {
            throw IllegalArgumentException("Sync server URL must use HTTPS.")
        }
        return parsed.newBuilder()
            .addPathSegment("v1")
            .addPathSegment("vault")
            .query(null)
            .fragment(null)
            .build()
    }

    suspend fun downloadInitialVault(baseUrlRaw: String, token: String): Result<InitialVaultDownload?> =
        withContext(Dispatchers.IO) {
            runCatching {
                val url = buildVaultEndpoint(baseUrlRaw)
                when (val get = performGet(url, token, ifNoneMatch = null)) {
                    is GetResult.Ok -> InitialVaultDownload(get.bytes, get.etag, get.keyEpoch)
                    is GetResult.NotFound -> null
                    is GetResult.Unauthorized -> throw IllegalStateException("Sync token was rejected or revoked.")
                    is GetResult.NotModified -> throw IllegalStateException("Unexpected 304 on initial download.")
                }
            }
        }

    suspend fun sync(
        bridge: VaultSyncBridge,
        baseUrlRaw: String,
        token: String,
        cachedETag: String?,
        localDirty: Boolean
    ): SyncOutcome = withContext(Dispatchers.IO) {
        val endpoint = try {
            buildVaultEndpoint(baseUrlRaw)
        } catch (e: Exception) {
            return@withContext SyncOutcome.Failed(e.message ?: "Invalid sync server URL.")
        }

        var totalPulled = 0
        var allowConditionalGet = !localDirty

        for (attempt in 0 until MAX_ATTEMPTS) {
            val localEpoch = try {
                bridge.getKeyEpoch()
            } catch (_: BridgeError.Locked) {
                return@withContext SyncOutcome.VaultLocked
            } catch (e: Exception) {
                return@withContext SyncOutcome.Failed(e.message ?: "Local vault error.")
            }

            val getRes = try {
                performGet(endpoint, token, if (allowConditionalGet) cachedETag else null)
            } catch (e: Exception) {
                return@withContext SyncOutcome.Failed(e.message ?: "Network error.")
            }
            allowConditionalGet = false

            when (getRes) {
                is GetResult.Unauthorized -> return@withContext SyncOutcome.Unauthorized

                is GetResult.NotModified -> {
                    if (getRes.keyEpoch > localEpoch) {
                        continue
                    }
                    if (getRes.keyEpoch < localEpoch) {
                        when (val put = pushVault(bridge, endpoint, token, ifMatch = getRes.etag, ifNoneMatchStar = false)) {
                            is PutResult.Uploaded -> return@withContext SyncOutcome.Synced(totalPulled, true, put.etag)
                            is PutResult.Retry -> continue
                            is PutResult.Unauthorized -> return@withContext SyncOutcome.Unauthorized
                            is PutResult.VaultLocked -> return@withContext SyncOutcome.VaultLocked
                            is PutResult.Failed -> return@withContext SyncOutcome.Failed(put.message)
                        }
                    }
                    return@withContext SyncOutcome.UpToDate
                }

                is GetResult.NotFound -> {
                    when (val put = pushVault(bridge, endpoint, token, ifMatch = null, ifNoneMatchStar = true)) {
                        is PutResult.Uploaded -> return@withContext SyncOutcome.Synced(totalPulled, true, put.etag)
                        is PutResult.Retry -> continue
                        is PutResult.Unauthorized -> return@withContext SyncOutcome.Unauthorized
                        is PutResult.VaultLocked -> return@withContext SyncOutcome.VaultLocked
                        is PutResult.Failed -> return@withContext SyncOutcome.Failed(put.message)
                    }
                }

                is GetResult.Ok -> {
                    if (getRes.keyEpoch > localEpoch) {
                        return@withContext SyncOutcome.NeedsNewMasterPassword(
                            PendingPasswordRotation(
                                remoteBytes = getRes.bytes,
                                serverETag = getRes.etag,
                                serverKeyEpoch = getRes.keyEpoch
                            )
                        )
                    }

                    if (getRes.keyEpoch < localEpoch) {
                        when (val put = pushVault(bridge, endpoint, token, ifMatch = getRes.etag, ifNoneMatchStar = false)) {
                            is PutResult.Uploaded -> return@withContext SyncOutcome.Synced(totalPulled, true, put.etag)
                            is PutResult.Retry -> continue
                            is PutResult.Unauthorized -> return@withContext SyncOutcome.Unauthorized
                            is PutResult.VaultLocked -> return@withContext SyncOutcome.VaultLocked
                            is PutResult.Failed -> return@withContext SyncOutcome.Failed(put.message)
                        }
                    }

                    val mergeRes = try {
                        bridge.mergeRemote(getRes.bytes)
                    } catch (_: BridgeError.Locked) {
                        return@withContext SyncOutcome.VaultLocked
                    } catch (_: BridgeError.InvalidPassword) {
                        return@withContext SyncOutcome.Failed("Remote vault could not be decrypted (corrupted or password mismatch).")
                    } catch (_: BridgeError.VaultMismatch) {
                        return@withContext SyncOutcome.Failed("Remote server holds a different vault.")
                    } catch (e: Exception) {
                        return@withContext SyncOutcome.Failed(e.message ?: "Merge failed.")
                    }

                    totalPulled += mergeRes.pulled
                    if (!mergeRes.localAhead) {
                        return@withContext SyncOutcome.Synced(totalPulled, pushed = false, etag = getRes.etag)
                    }

                    when (val put = pushVault(bridge, endpoint, token, ifMatch = getRes.etag, ifNoneMatchStar = false)) {
                        is PutResult.Uploaded -> return@withContext SyncOutcome.Synced(totalPulled, pushed = true, etag = put.etag)
                        is PutResult.Retry -> continue
                        is PutResult.Unauthorized -> return@withContext SyncOutcome.Unauthorized
                        is PutResult.VaultLocked -> return@withContext SyncOutcome.VaultLocked
                        is PutResult.Failed -> return@withContext SyncOutcome.Failed(put.message)
                    }
                }
            }
        }

        SyncOutcome.Failed("Sync conflict persisted after $MAX_ATTEMPTS attempts.")
    }

    suspend fun completePasswordRotation(
        bridge: VaultSyncBridge,
        baseUrlRaw: String,
        token: String,
        pending: PendingPasswordRotation,
        newPassword: String
    ): Result<SyncOutcome> = withContext(Dispatchers.IO) {
        val endpoint = try {
            buildVaultEndpoint(baseUrlRaw)
        } catch (e: Exception) {
            return@withContext Result.failure(e)
        }

        val mergeRes = try {
            bridge.mergeRemoteWithNewPassword(pending.remoteBytes, newPassword)
        } catch (e: Exception) {
            return@withContext Result.failure(e)
        }

        if (!mergeRes.localAhead) {
            return@withContext Result.success(
                SyncOutcome.Synced(mergeRes.pulled, pushed = false, etag = pending.serverETag)
            )
        }

        when (val put = pushVault(bridge, endpoint, token, ifMatch = pending.serverETag, ifNoneMatchStar = false)) {
            is PutResult.Uploaded -> Result.success(SyncOutcome.Synced(mergeRes.pulled, pushed = true, etag = put.etag))
            is PutResult.Retry -> Result.success(
                sync(bridge, baseUrlRaw, token, cachedETag = null, localDirty = true)
            )
            is PutResult.Unauthorized -> Result.success(SyncOutcome.Unauthorized)
            is PutResult.VaultLocked -> Result.success(SyncOutcome.VaultLocked)
            is PutResult.Failed -> Result.success(SyncOutcome.Failed(put.message))
        }
    }

    private sealed class GetResult {
        data class Ok(val bytes: ByteArray, val etag: String, val keyEpoch: Long) : GetResult()
        data class NotModified(val etag: String, val keyEpoch: Long) : GetResult()
        data object NotFound : GetResult()
        data object Unauthorized : GetResult()
    }

    private sealed class PutResult {
        data class Uploaded(val etag: String) : PutResult()
        data object Retry : PutResult()
        data object Unauthorized : PutResult()
        data object VaultLocked : PutResult()
        data class Failed(val message: String) : PutResult()
    }

    private fun performGet(url: HttpUrl, token: String, ifNoneMatch: String?): GetResult {
        val reqBuilder = Request.Builder()
            .url(url)
            .get()
            .header("Authorization", "Bearer $token")
        if (!ifNoneMatch.isNullOrEmpty()) {
            reqBuilder.header("If-None-Match", ifNoneMatch)
        }

        http.newCall(reqBuilder.build()).execute().use { resp ->
            return when (resp.code) {
                200 -> {
                    val etag = resp.header("ETag")?.trim()
                        ?: throw IOException("Server omitted ETag header.")
                    val epoch = resp.header(HEADER_KEY_EPOCH)?.trim()?.toLongOrNull()
                        ?: throw IOException("Server omitted valid X-Key-Epoch header.")
                    val body = resp.body ?: throw IOException("Empty response body.")
                    val contentLen = body.contentLength()
                    if (contentLen > MAX_VAULT_BYTES) {
                        throw IOException("Remote vault exceeds 16 MiB limit.")
                    }
                    val bytes = readBounded(body.byteStream(), MAX_VAULT_BYTES)
                    GetResult.Ok(bytes, etag, epoch)
                }
                304 -> {
                    val etag = resp.header("ETag")?.trim()
                        ?: throw IOException("Server omitted ETag on 304.")
                    val epoch = resp.header(HEADER_KEY_EPOCH)?.trim()?.toLongOrNull()
                        ?: throw IOException("Server omitted X-Key-Epoch on 304.")
                    GetResult.NotModified(etag, epoch)
                }
                401 -> GetResult.Unauthorized
                404 -> GetResult.NotFound
                429 -> throw IOException("Too many sync requests. Try again shortly.")
                else -> throw IOException("Sync server returned HTTP ${resp.code}.")
            }
        }
    }

    private fun pushVault(
        bridge: VaultSyncBridge,
        endpoint: HttpUrl,
        token: String,
        ifMatch: String?,
        ifNoneMatchStar: Boolean
    ): PutResult {
        val bytes: ByteArray
        val epoch: Long
        try {
            bytes = bridge.exportEncryptedBytes()
            epoch = bridge.getKeyEpoch()
        } catch (_: BridgeError.Locked) {
            return PutResult.VaultLocked
        } catch (e: Exception) {
            return PutResult.Failed(e.message ?: "Failed to export vault.")
        }

        if (bytes.size > MAX_VAULT_BYTES) {
            return PutResult.Failed("Vault exceeds the 16 MiB server limit.")
        }

        val reqBuilder = Request.Builder()
            .url(endpoint)
            .put(bytes.toRequestBody(OCTET_STREAM))
            .header("Authorization", "Bearer $token")
            .header(HEADER_KEY_EPOCH, epoch.toString())

        if (ifNoneMatchStar) {
            reqBuilder.header("If-None-Match", "*")
        } else if (ifMatch != null) {
            reqBuilder.header("If-Match", ifMatch)
        }

        return try {
            http.newCall(reqBuilder.build()).execute().use { resp ->
                when (resp.code) {
                    200, 201 -> {
                        val newETag = resp.header("ETag")?.trim()
                            ?: return PutResult.Failed("Server omitted ETag on PUT response.")
                        PutResult.Uploaded(newETag)
                    }
                    401 -> PutResult.Unauthorized
                    409, 412 -> PutResult.Retry
                    413 -> PutResult.Failed("Vault exceeds the 16 MiB server limit.")
                    429 -> PutResult.Failed("Too many sync requests. Try again shortly.")
                    else -> PutResult.Failed("Sync server returned HTTP ${resp.code}.")
                }
            }
        } catch (e: Exception) {
            PutResult.Failed("Network error: ${e.message ?: "connection failed"}")
        }
    }

    private fun readBounded(stream: java.io.InputStream, maxBytes: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        var total = 0
        while (true) {
            val n = stream.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) {
                throw IOException("Remote vault exceeds 16 MiB limit.")
            }
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}
