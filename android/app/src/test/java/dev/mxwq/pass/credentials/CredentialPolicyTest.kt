package dev.mxwq.pass.credentials

import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

class CredentialPolicyTest {
    @Test fun registrationRequiresPlatformEs256AndSupportedOptions() {
        assertTrue(supportedRegistration(listOf(-257L, -7L), "platform", "required", "none"))
        assertTrue(supportedRegistration(listOf(-7L), null, "preferred", "direct"))
        assertTrue(supportedRegistration(listOf(-7L), null, "preferred", "indirect"))
        assertTrue(supportedRegistration(emptyList(), null, null, null))
        assertFalse(supportedRegistration(listOf(-257L), null, null, null))
        assertFalse(supportedRegistration(listOf(-7L), "cross-platform", null, null))
        assertFalse(supportedRegistration(listOf(-7L), null, "sometimes", null))
        assertFalse(supportedRegistration(listOf(-7L), null, null, "enterprise"))
    }

    @Test fun privilegedBrowserAllowlistCoversMajorBrowsers() {
        for (pkg in listOf(
            "com.android.chrome",
            "org.mozilla.firefox",
            "com.brave.browser",
            "com.microsoft.emmx",
            "com.sec.android.app.sbrowser",
            "com.yandex.browser",
            "com.opera.browser",
            "com.vivaldi.browser",
        )) {
            assertTrue(pkg, PRIVILEGED_BROWSERS[pkg]?.isNotEmpty() == true)
        }
    }

    @Test fun passwordScopeRequiresExactHttpsHostAndDefaultPort() {
        val web = "https://example.org"
        assertTrue(matchesWebsite("example.org/login", web))
        assertTrue(matchesWebsite("$web/login?a=b", web))
        for (site in listOf("http://example.org", "$web:444", "$web.evil.org", "https://evil.org@example.org")) {
            assertFalse(matchesWebsite(site, web))
        }
    }
    @Test fun onlyCanonicalHttpsOriginsWithinRegistrableRp() {
        assertTrue(validRp("example.org", "https://login.example.org"))
        assertTrue(validRp("example.org", null))
        for (rp in listOf("org", "co.uk", "github.io", "127.0.0.1", "localhost", "a..org",
            "example.org.", "example.org:443", "user@example.org", "example.org/")) {
            assertFalse(rp, validRp(rp, null))
        }
        for (origin in listOf("http://example.org", "https://badexample.org", "https://example.org.evil.org",
            "https://evil.org@example.org", "https://example.org/", "https://example.org?x",
            "https://example.org:443", "https://example.org#x")) {
            assertFalse(origin, validRp("example.org", origin))
        }
    }

    @Test fun dalRejectsPrivateAndSpecialNetworks() {
        for (ip in listOf("127.0.0.1", "0.0.0.0", "10.1.1.1", "100.64.0.1", "169.254.169.254",
            "172.16.0.1", "192.168.1.1", "198.18.0.1", "224.1.1.1", "::1", "fd00::1",
            "fe80::1", "2002:7f00:1::", "::ffff:127.0.0.1", "64:ff9b::7f00:1")) {
            assertFalse(ip, publicAddress(InetAddress.getByName(ip)))
        }
        assertTrue(publicAddress(InetAddress.getByName("8.8.8.8")))
        assertTrue(publicAddress(InetAddress.getByName("2606:4700:4700::1111")))
    }

    @Test fun canonicalBase64urlAndLengthBounds() {
        assertTrue(validBytes("AQ", 1..64))
        for (bad in listOf("", "AQ==", "AR", "+/", "a", "AQ\n", "a".repeat(88))) {
            assertFalse(bad, validBytes(bad, 1..64))
        }
    }

    @Test fun clientDataBindsOperationOriginAndChallenge() {
        val challenge = "AAAAAAAAAAAAAAAAAAAAAA"
        val origin = "https://example.org"
        val json = """{"type":"webauthn.get","challenge":"$challenge","origin":"$origin","crossOrigin":false}"""
        val hash = sha256(json.toByteArray())
        assertEquals(encode(json.toByteArray()), clientData(false, challenge, origin, hash))
        assertThrows(IllegalArgumentException::class.java) { clientData(true, challenge, origin, hash) }
        assertThrows(IllegalArgumentException::class.java) { clientData(false, challenge, "$origin.evil", hash) }
        assertThrows(IllegalArgumentException::class.java) { clientData(false, "AQ", origin, null) }
    }
}
