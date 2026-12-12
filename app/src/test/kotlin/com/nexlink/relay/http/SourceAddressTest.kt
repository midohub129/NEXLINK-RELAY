package com.nexlink.relay.http

import io.ktor.http.HttpStatusCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** A15 (pure part): source resolution rules. */
class SourceAddressTest {
    private val trusted = TrustedProxies(listOf("10.0.0.0/8", "fd00::/8"))

    @Test
    fun directPeerIsUsedWhenNoProxyIsTrusted() {
        assertEquals("v4:203.0.113.9", SourceAddress.resolve("203.0.113.9", "1.2.3.4", TrustedProxies.NONE))
    }

    @Test
    fun forwardedForIsIgnoredWhenThePeerIsNotATrustedProxy() {
        assertEquals("v4:203.0.113.9", SourceAddress.resolve("203.0.113.9", "1.2.3.4", trusted))
    }

    @Test
    fun rightmostUntrustedEntryIsUsedBehindATrustedProxy() {
        assertEquals("v4:198.51.100.7", SourceAddress.resolve("10.1.1.1", "6.6.6.6, 198.51.100.7, 10.2.2.2", trusted))
        // a forged leftmost value changes nothing
        assertEquals(
            SourceAddress.resolve("10.1.1.1", "6.6.6.6, 198.51.100.7", trusted),
            SourceAddress.resolve("10.1.1.1", "7.7.7.7, 198.51.100.7", trusted)
        )
    }

    @Test
    fun garbageOrOversizeForwardedForFallsBackToTheDirectPeer() {
        assertEquals("v4:10.1.1.1", SourceAddress.resolve("10.1.1.1", "not-an-ip", trusted))
        assertEquals("v4:10.1.1.1", SourceAddress.resolve("10.1.1.1", "1.1.1.1, localhost", trusted))
        assertEquals("v4:10.1.1.1", SourceAddress.resolve("10.1.1.1", "1.1.1.1,".repeat(100), trusted))
        assertEquals("v4:10.1.1.1", SourceAddress.resolve("10.1.1.1", "10.9.9.9", trusted))
    }

    @Test
    fun ipv6IsReducedToItsSlash64() {
        val a = SourceAddress.resolve("2001:db8:1:2:aaaa:bbbb:cccc:dddd", null, TrustedProxies.NONE)
        val b = SourceAddress.resolve("2001:db8:1:2:1:2:3:4", null, TrustedProxies.NONE)
        val c = SourceAddress.resolve("2001:db8:1:3:1:2:3:4", null, TrustedProxies.NONE)
        assertEquals(a, b)
        assertNotEquals(a, c)
    }

    @Test
    fun namesAreNeverResolved() {
        assertNull(SourceAddress.parseLiteral("localhost"))
        assertNull(SourceAddress.parseLiteral("example.com"))
        assertTrue(SourceAddress.resolve("localhost", "1.2.3.4", trusted).startsWith("raw:"))
    }

    @Test
    fun badTrustedProxyEntriesAreRefused() {
        for (bad in listOf("10.0.0.0", "10.0.0.0/33", "host/8", "10.0.0.0/x", "::1/129")) {
            assertThrows(IllegalArgumentException::class.java, { TrustedProxies(listOf(bad)) }, bad)
        }
    }
}

/** A15 (HTTP part): with the default resolver and no trusted proxy, forged X-Forwarded-For does not split the limit. */
class ForwardedForOverHttpTest : HttpTestBase() {
    @Test
    fun forgedForwardedForCannotEvadeL1() = withApp(
        deps(sourceOf = defaultSourceResolver(TrustedProxies.NONE))
    ) {
        val statuses = (1..61).map { i ->
            postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\"}", forwarded = "9.9.9.$i").status.value
        }
        assertTrue(statuses.take(60).all { it == 200 }, statuses.toString())
        assertEquals(HttpStatusCode.TooManyRequests.value, statuses[60])
    }
}
