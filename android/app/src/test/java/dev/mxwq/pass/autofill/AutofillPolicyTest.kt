package dev.mxwq.pass.autofill

import org.junit.Assert.*
import org.junit.Test
import uniffi.pass_core.VaultEntry

class AutofillPolicyTest {
    @Test fun recoverOnlyLiveUnclaimedSaves() {
        var now = 0L
        val store = Requests<String>(10) { now }
        val save = store.put("save")
        store.put("fill")
        assertEquals(save, store.unclaimed { it == "save" })
        store.claim(save)
        assertNull(store.unclaimed { it == "save" })
        store.put("save")
        now = 10
        assertNull(store.unclaimed { it == "save" })
    }

    private val via = "3df7f89d3b8d1315f05710c914fccbcf3a4e24980afddccb8dcebde90836a390"

    @Test fun onlySignedViaWithHttpsGetsExactHost() {
        val target = Recipient("mark.via.gp", via, true, "https", "Example.org")
        assertTrue(target.matches("https://example.org/login"))
        assertFalse(target.matches("https://example.org.fake.test"))
        assertFalse(target.matches("androidapp://mark.via.gp"))
        for (unknown in listOf(target.copy(domain = null), target.copy(scheme = "http"),
            target.copy(signature = "fake"), target.copy(domain = "bad@example.org"),
            target.copy(app = "other"), target.copy(web = false, domain = null))) {
            assertNull(unknown.host)
            assertNull(unknown.linkKey)
        }
    }

    @Test fun nativeBindingChangesWithPackageOrSigner() {
        val app = Recipient("test.app", "a", false, null, null)
        assertNotNull(app.linkKey)
        assertNotEquals(app.linkKey, app.copy(signature = "b").linkKey)
        assertNotEquals(app.linkKey, app.copy(app = "other").linkKey)
    }

    @Test fun focusedGroupOnlyAndNoAmbiguousPassword() {
        val fields = listOf(Input(1, 1, Role.USER), Input(2, 1, Role.PASSWORD), Input(3, 2, Role.OTP))
        assertEquals(mapOf(Role.OTP to 3), selectForm(fields, 3))
        assertNull(selectForm(fields, null))
        assertNull(selectForm(fields + Input(4, 1, Role.PASSWORD), 2))
        assertNull(selectForm(fields, 9))
    }

    @Test fun newPasswordAndOtpAreNeverTreatedAsExistingPassword() {
        assertEquals(Role.NEW, classify("new-password", true))
        assertEquals(Role.OTP, classify("one-time-code", true))
        assertEquals(Role.OTP, classify("smsOTPCode", false))
        assertNull(classify("search", false))
        assertNull(classify("creditCardSecurityCode", true))
        assertNull(classify("credit-card-number", false))
        assertEquals(Role.OTP, classify("emailOTPCode", false))
        assertEquals(Role.USER, classify("user_name", false))
    }

    @Test fun saveOnlyAcceptsMatchingConfirmationAndNeverStoresOtp() {
        val fields = mapOf(Role.NEW to "new", Role.PASSWORD to "old", Role.CONFIRM to "new", Role.OTP to "code")
        assertEquals("new", passwordToSave(fields))
        assertNull(passwordToSave(fields + (Role.CONFIRM to "different")))
        assertNull(passwordToSave(fields + (Role.NEW to "")))
        assertNull(passwordToSave(mapOf(Role.OTP to "code")))
    }

    @Test fun cancellationExpiryAndReplayInvalidateRequest() {
        var now = 0L
        val store = Requests<String>(10) { now }
        val id = store.put("first")
        assertEquals("first", store.claim(id))
        assertNull(store.claim(id))
        store.cancel(id)
        assertNull(store.consume(id))
        val expired = store.put("second")
        store.claim(expired)
        now = 10
        assertNull(store.consume(expired))
        val fresh = store.put("third")
        store.claim(fresh)
        assertEquals("third", store.consume(fresh))
        assertNull(store.consume(fresh))
    }

    @Test fun passwordOnlyUpdatePreservesLoginAndMetadata() {
        val old = VaultEntry("id", "title", "sub", "LOGIN", "folder", "user", "old",
            "example.org", listOf("other.test"), "seed", "notes", 1, 2, null, 3uL)
        val draft = old.withPassword("new")
        assertEquals("new", draft.password)
        assertEquals(old.username, draft.username)
        assertEquals(old.notes, draft.notes)
        assertEquals(old.folder, draft.folder)
        assertEquals(old.totpSecret, draft.totpSecret)
        assertEquals(old.extraWebsites, draft.extraWebsites)
        assertEquals(old.subtitle, draft.subtitle)
    }
}
