package com.nexlink.relay.session

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class SessionServiceTest {
    private var now = 1_000_000L
    private val active = mutableSetOf("device-a", "device-b")
    private val store = InMemorySessionStore()
    private val service = SessionService(store, { id -> id in active }, clock = { now }, ttlMillis = 60_000)

    private fun rejected(result: AuthResult): RejectReason =
        (result as AuthResult.Rejected).reason

    @Test
    fun issuesASessionForAnActiveDeviceAndAuthenticatesIt() {
        val issued = service.issue("device-a")

        val result = service.authenticate(issued.token.reveal(), "device-a")

        val ok = result as AuthResult.Authenticated
        assertEquals("device-a", ok.deviceId)
        assertEquals(issued.sessionId, ok.sessionId)
        assertEquals(now + 60_000, ok.expiresAtMillis)
    }

    @Test
    fun refusesToIssueForUnknownOrInactiveDevices() {
        assertThrows(DeviceNotActiveException::class.java) { service.issue("device-unknown") }
        active.remove("device-b")
        assertThrows(DeviceNotActiveException::class.java) { service.issue("device-b") }
        assertThrows(IllegalArgumentException::class.java) { service.issue(" ") }
    }

    @Test
    fun rejectsAnUnknownToken() {
        assertEquals(RejectReason.UNKNOWN_TOKEN, rejected(service.authenticate("not-a-real-token", "device-a")))
    }

    @Test
    fun rejectsAnExpiredTokenIncludingExactlyAtExpiry() {
        val issued = service.issue("device-a")

        now += 59_999
        assertTrue(service.authenticate(issued.token.reveal(), "device-a") is AuthResult.Authenticated)

        now += 1
        assertEquals(RejectReason.EXPIRED, rejected(service.authenticate(issued.token.reveal(), "device-a")))
        now += 10_000_000
        assertEquals(RejectReason.EXPIRED, rejected(service.authenticate(issued.token.reveal(), "device-a")))
    }

    @Test
    fun rejectsARevokedSessionAndRevokingTwiceIsANoOp() {
        val issued = service.issue("device-a")

        assertTrue(service.revokeSession(issued.sessionId))
        assertFalse(service.revokeSession(issued.sessionId))

        assertEquals(RejectReason.REVOKED, rejected(service.authenticate(issued.token.reveal(), "device-a")))
    }

    @Test
    fun revokingADeviceRevokesAllItsSessionsAndOnlyThose() {
        val a1 = service.issue("device-a")
        val a2 = service.issue("device-a")
        val b = service.issue("device-b")

        assertEquals(2, service.revokeDevice("device-a"))

        assertEquals(RejectReason.REVOKED, rejected(service.authenticate(a1.token.reveal(), "device-a")))
        assertEquals(RejectReason.REVOKED, rejected(service.authenticate(a2.token.reveal(), "device-a")))
        assertTrue(service.authenticate(b.token.reveal(), "device-b") is AuthResult.Authenticated)
        assertEquals(0, service.revokeDevice("device-a"))
    }

    @Test
    fun aDeviceSuspendedAfterIssuingCanNoLongerAuthenticate() {
        val issued = service.issue("device-a")
        active.remove("device-a")

        assertEquals(RejectReason.DEVICE_NOT_ACTIVE, rejected(service.authenticate(issued.token.reveal(), "device-a")))
    }

    @Test
    fun aTokenCannotBeUsedToImpersonateAnotherDevice() {
        val a = service.issue("device-a")

        // Claiming device-b with device-a's token must fail, even though device-b is a real device.
        assertEquals(RejectReason.DEVICE_MISMATCH, rejected(service.authenticate(a.token.reveal(), "device-b")))
        // A valid token with no or blank device claim is malformed, not silently accepted.
        assertEquals(RejectReason.MALFORMED, rejected(service.authenticate(a.token.reveal(), null)))
        assertEquals(RejectReason.MALFORMED, rejected(service.authenticate(a.token.reveal(), " ")))
        assertTrue(service.authenticate(a.token.reveal(), "device-a") is AuthResult.Authenticated)
    }

    @Test
    fun malformedInputIsRejected() {
        assertEquals(RejectReason.MALFORMED, rejected(service.authenticate(null, "device-a")))
        assertEquals(RejectReason.MALFORMED, rejected(service.authenticate("", "device-a")))
        assertEquals(RejectReason.MALFORMED, rejected(service.authenticate("   ", "device-a")))
        assertEquals(RejectReason.MALFORMED, rejected(service.authenticate("x".repeat(SessionToken.MAX_CHARS + 1), "device-a")))
        assertEquals(RejectReason.MALFORMED, rejected(service.authenticate("t", "d".repeat(SessionService.MAX_DEVICE_ID_CHARS + 1))))
        assertEquals(RejectReason.MALFORMED, rejected(service.authenticate("t", "device\u0000a")))
    }

    @Test
    fun theStoreNeverHoldsTheRawToken() {
        val issued = service.issue("device-a")
        val raw = issued.token.reveal()

        val records = store.snapshot()

        assertEquals(1, records.size)
        assertFalse(records.any { it.toString().contains(raw) || it.tokenHash == raw })
        assertEquals(TokenHasher.hash(raw), records[0].tokenHash)
        assertEquals("SessionToken([REDACTED])", issued.token.toString())
    }

    @Test
    fun tokensAreLongRandomAndDistinct() {
        val tokens = (1..200).map { service.issue("device-a").token.reveal() }

        assertEquals(200, tokens.toSet().size)
        assertTrue(tokens.all { it.length == 43 })
    }

    @Test
    fun concurrentIssuingYieldsDistinctSessionsAndNoLoss() {
        val pool = Executors.newFixedThreadPool(16)
        val start = CountDownLatch(1)
        val futures = (1..200).map {
            pool.submit<SessionService.IssuedSession> {
                start.await()
                service.issue("device-a")
            }
        }
        start.countDown()
        val issued = futures.map { it.get(10, TimeUnit.SECONDS) }
        pool.shutdown()

        assertEquals(200, issued.map { it.token.reveal() }.toSet().size)
        assertEquals(200, issued.map { it.sessionId }.toSet().size)
        assertTrue(issued.all { service.authenticate(it.token.reveal(), "device-a") is AuthResult.Authenticated })
    }

    @Test
    fun aNewSessionDoesNotReviveARevokedOrExpiredOne() {
        val first = service.issue("device-a")
        service.revokeSession(first.sessionId)
        val second = service.issue("device-a")

        assertNotEquals(first.token.reveal(), second.token.reveal())
        assertEquals(RejectReason.REVOKED, rejected(service.authenticate(first.token.reveal(), "device-a")))
        assertTrue(service.authenticate(second.token.reveal(), "device-a") is AuthResult.Authenticated)
    }

    @Test
    fun sessionLifetimeMustBeBounded() {
        assertThrows(IllegalArgumentException::class.java) { SessionService(store, { true }, ttlMillis = 0) }
        assertThrows(IllegalArgumentException::class.java) {
            SessionService(store, { true }, ttlMillis = SessionService.MAX_TTL_MILLIS + 1)
        }
    }
}
