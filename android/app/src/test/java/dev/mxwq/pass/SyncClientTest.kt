package dev.mxwq.pass

import dev.mxwq.pass.sync.BridgeError
import dev.mxwq.pass.sync.BridgeMergeResult
import dev.mxwq.pass.sync.SyncClient
import dev.mxwq.pass.sync.SyncOutcome
import dev.mxwq.pass.sync.VaultSyncBridge
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okio.Buffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SyncClientTest {

    private class FakeBridge(
        var epoch: Long = 0,
        var localAhead: Boolean = false,
        var pulled: Int = 0,
        var failMergeWithInvalidPassword: Boolean = false
    ) : VaultSyncBridge {
        var exportedCalls = 0
        var adoptCalls = 0

        override fun getKeyEpoch(): Long = epoch

        override fun exportEncryptedBytes(): ByteArray {
            exportedCalls++
            return "PASS-fake-blob-epoch-$epoch".toByteArray()
        }

        override fun mergeRemote(remoteBytes: ByteArray): BridgeMergeResult {
            if (failMergeWithInvalidPassword) throw BridgeError.InvalidPassword()
            return BridgeMergeResult(pulled = pulled, localAhead = localAhead)
        }

        override fun mergeRemoteWithNewPassword(remoteBytes: ByteArray, newPassword: String): BridgeMergeResult {
            adoptCalls++
            epoch += 1
            return BridgeMergeResult(pulled = 1, localAhead = localAhead)
        }
    }

    @Test
    fun rejectsCleartextHttpInProductionMode() {
        val prodClient = SyncClient(allowInsecureForTests = false)
        var threw = false
        try {
            prodClient.buildVaultEndpoint("http://homesrv.tail4135d8.ts.net/pass-sync")
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue("Expected cleartext HTTP URL to be rejected", threw)
        val https = prodClient.buildVaultEndpoint("https://homesrv.tail4135d8.ts.net/pass-sync/")
        assertEquals("https://homesrv.tail4135d8.ts.net/pass-sync/v1/vault", https.toString())
    }

    @Test
    fun noPutWhenLocalIsNotAhead() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .addHeader("ETag", "\"v1-abc\"")
                    .addHeader("X-Key-Epoch", "0")
                    .setBody(Buffer().writeUtf8("remote-blob"))
            )
            val bridge = FakeBridge(epoch = 0, localAhead = false, pulled = 2)
            val client = SyncClient(allowInsecureForTests = true)
            val out = client.sync(bridge, server.url("/").toString(), "tok", null, localDirty = true)
            assertEquals(SyncOutcome.Synced(pulled = 2, pushed = false, etag = "\"v1-abc\""), out)
            assertEquals(1, server.requestCount)
            assertEquals(0, bridge.exportedCalls)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun retriesOn412AndPushesOnSuccess() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            // Attempt 1: GET v1, PUT -> 412
            server.enqueue(
                MockResponse().setResponseCode(200)
                    .addHeader("ETag", "\"v1\"")
                    .addHeader("X-Key-Epoch", "0")
                    .setBody(Buffer().writeUtf8("v1"))
            )
            server.enqueue(MockResponse().setResponseCode(412))
            // Attempt 2: GET v2, PUT -> 200 v3
            server.enqueue(
                MockResponse().setResponseCode(200)
                    .addHeader("ETag", "\"v2\"")
                    .addHeader("X-Key-Epoch", "0")
                    .setBody(Buffer().writeUtf8("v2"))
            )
            server.enqueue(
                MockResponse().setResponseCode(200)
                    .addHeader("ETag", "\"v3\"")
                    .addHeader("X-Key-Epoch", "0")
            )

            val bridge = FakeBridge(epoch = 0, localAhead = true, pulled = 1)
            val client = SyncClient(allowInsecureForTests = true)
            val out = client.sync(bridge, server.url("/").toString(), "tok", null, localDirty = true)
            assertEquals(SyncOutcome.Synced(pulled = 2, pushed = true, etag = "\"v3\""), out)
            assertEquals(4, server.requestCount)
            assertEquals("GET", server.takeRequest().method)
            val put1 = server.takeRequest()
            assertEquals("PUT", put1.method)
            assertEquals("\"v1\"", put1.getHeader("If-Match"))
            assertEquals("GET", server.takeRequest().method)
            val put2 = server.takeRequest()
            assertEquals("PUT", put2.method)
            assertEquals("\"v2\"", put2.getHeader("If-Match"))
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun serverNewerKeyEpochPromptsForPasswordAndNeverUploadsOldKey() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            server.enqueue(
                MockResponse().setResponseCode(200)
                    .addHeader("ETag", "\"v5\"")
                    .addHeader("X-Key-Epoch", "2")
                    .setBody(Buffer().writeUtf8("rotated-blob"))
            )
            server.enqueue(
                MockResponse().setResponseCode(200)
                    .addHeader("ETag", "\"v6\"")
                    .addHeader("X-Key-Epoch", "2")
            )

            val bridge = FakeBridge(epoch = 1, localAhead = true)
            val client = SyncClient(allowInsecureForTests = true)
            val out = client.sync(bridge, server.url("/").toString(), "tok", null, localDirty = true)
            assertTrue(out is SyncOutcome.NeedsNewMasterPassword)
            assertEquals("Must not export/upload with old key", 0, bridge.exportedCalls)

            val pending = (out as SyncOutcome.NeedsNewMasterPassword).pending
            val completed = client.completePasswordRotation(
                bridge,
                server.url("/").toString(),
                "tok",
                pending,
                "new-master-pw"
            ).getOrThrow()
            assertEquals(SyncOutcome.Synced(pulled = 1, pushed = true, etag = "\"v6\""), completed)
            assertEquals(1, bridge.adoptCalls)
            assertEquals(2, server.requestCount)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun revokedTokenReturnsUnauthorizedAndCorruptedBlobFailsClosed() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            server.enqueue(MockResponse().setResponseCode(401))
            val bridge = FakeBridge()
            val client = SyncClient(allowInsecureForTests = true)
            assertEquals(
                SyncOutcome.Unauthorized,
                client.sync(bridge, server.url("/").toString(), "revoked", null, localDirty = false)
            )

            server.enqueue(
                MockResponse().setResponseCode(200)
                    .addHeader("ETag", "\"v9\"")
                    .addHeader("X-Key-Epoch", "0")
                    .setBody(Buffer().writeUtf8("garbage"))
            )
            bridge.failMergeWithInvalidPassword = true
            val corruptOut = client.sync(bridge, server.url("/").toString(), "tok", null, localDirty = false)
            assertTrue(corruptOut is SyncOutcome.Failed)
            assertFalse(bridge.exportedCalls > 0)
        } finally {
            server.shutdown()
        }
    }
}
