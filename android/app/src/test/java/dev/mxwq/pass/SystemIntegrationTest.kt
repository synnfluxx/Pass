package dev.mxwq.pass

import dev.mxwq.pass.security.SystemApproval
import org.junit.Assert.*
import org.junit.Test

class SystemIntegrationTest {
    @Test fun commitRequiresLiveApprovalAndCanStartOnlyOnce() {
        val request = SystemApproval(0, 1)
        assertFalse(request.beginCommit(1, 1))
        assertTrue(request.approve(2, 1))
        assertFalse(request.beginCommit(3, 2))
        assertTrue(request.beginCommit(4, 1))
        assertFalse(request.beginCommit(5, 1))
        val cancelled = SystemApproval(0, 1)
        cancelled.approve(2, 1)
        cancelled.cancel()
        assertFalse(cancelled.beginCommit(3, 1))
        val expired = SystemApproval(0, 1)
        expired.approve(2, 1)
        assertFalse(expired.beginCommit(60_000, 1))
    }

    @Test fun approvalIsFreshAndSingleUse() {
        val request = SystemApproval(100, 4)
        assertFalse(request.isApproved(101, 4))
        assertTrue(request.approve(102, 4))
        assertFalse(request.approve(103, 4))
        assertTrue(request.isApproved(104, 4))
        assertFalse(request.isApproved(104, 5))
        assertFalse(request.isApproved(60_100, 4))
    }

    @Test fun cancelledOrExpiredRequestCannotReopen() {
        val request = SystemApproval(100, 4)
        request.cancel()
        assertFalse(request.approve(101, 4))
        assertFalse(SystemApproval(100, 4).approve(60_101, 4))
        assertFalse(SystemApproval(100, 4).approve(101, 5))
    }

    @Test fun shortcutsAreDeferredUntilUnlock() {
        assertNull(shortcutDestination("dev.mxwq.pass.SEARCH", false))
        assertNull(shortcutDestination("dev.mxwq.pass.CREATE", false))
        assertNull(shortcutDestination("android.intent.action.VIEW", true))
        assertEquals(ShortcutDestination.Search, shortcutDestination("dev.mxwq.pass.SEARCH", true))
        assertEquals(ShortcutDestination.Create, shortcutDestination("dev.mxwq.pass.CREATE", true))
    }

    @Test fun platformFeaturesAreVersionGated() {
        assertFalse(supportsSystemCredentials(33))
        assertTrue(supportsSystemCredentials(34))
        assertTrue(supportsSystemCredentials(36))
    }

    @Test fun autofillStatusOnlyReportsPassAsSelectedProvider() {
        assertTrue(isPassAutofillProvider("dev.mxwq.pass", "dev.mxwq.pass.autofill.PassAutofillService"))
        assertFalse(isPassAutofillProvider("com.google.android.gms", "com.google.android.gms.autofill.Service"))
        assertFalse(isPassAutofillProvider(null, null))
    }
}
