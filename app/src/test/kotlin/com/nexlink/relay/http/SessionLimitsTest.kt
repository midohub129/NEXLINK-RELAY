package com.nexlink.relay.http

import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.PopPurpose
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** L7: SESSION challenges have their own per-source bucket (120 per 10 minutes), outside L1-L4 and L6. */
class SessionLimitsTest : HttpTestBase() {

    private val pairing = "pairing-for-limits-test-00001"

    @Test
    fun sessionChallengesAreCountedOnlyInL7() {
        val limits = ChallengeLimits(clock)
        repeat(5) { assertEquals(0L, limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.1")) }
        assertEquals(5, limits.countL7("10.7.0.1"))
        assertEquals(0, limits.countL1("10.7.0.1"))
        assertEquals(0, limits.countL4("10.7.0.1"))
        assertEquals(0, limits.countL6("10.7.0.1"))
    }

    @Test
    fun theOneHundredTwentyFirstSessionChallengeIsRefused() {
        val limits = ChallengeLimits(clock)
        repeat(120) { assertEquals(0L, limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.2")) }
        assertTrue(limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.2") > 0)
        assertEquals(120, limits.countL7("10.7.0.2"))
        // another source is unaffected
        assertEquals(0L, limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.3"))
    }

    @Test
    fun theBudgetComesBackWhenTheWindowIsOver() {
        val limits = ChallengeLimits(clock, sessionLimit = 2)
        assertEquals(0L, limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.4"))
        assertEquals(0L, limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.4"))
        assertTrue(limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.4") > 0)
        clock.now = clock.now.plusSeconds(10 * 60L + 1)
        assertEquals(0L, limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.4"))
    }

    @Test
    fun l7IsIndependentOfL4InBothDirections() {
        val limits = ChallengeLimits(clock)
        // exhaust L4 with a filler purpose: sessions still pass
        var n = 0
        while (limits.tryAcquire(PopPurpose.CODE_REISSUE, null, "10.7.0.5") == 0L && n < 1000) n++
        assertEquals(600, n)
        assertEquals(0L, limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.5"))
        // exhaust L7: L4 and the other purposes are untouched
        repeat(120) { assertEquals(0L, limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.6")) }
        assertTrue(limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.6") > 0)
        assertEquals(0, limits.countL4("10.7.0.6"))
        assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_CREATE, null, "10.7.0.6"))
        assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_STATUS, pairing, "10.7.0.6"))
        assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_REVOKE, pairing, "10.7.0.6"))
    }

    @Test
    fun l7IsIndependentOfL6InBothDirections() {
        val limits = ChallengeLimits(clock)
        repeat(20) { assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_REVOKE, pairing, "10.7.0.7")) }
        assertTrue(limits.tryAcquire(PopPurpose.PAIRING_REVOKE, pairing, "10.7.0.7") > 0)
        assertEquals(0L, limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.7"))
        repeat(120) { assertEquals(0L, limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.8")) }
        assertTrue(limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.8") > 0)
        assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_REVOKE, pairing, "10.7.0.8"))
    }

    @Test
    fun twoHundredParallelRequestsAcceptExactlyOneHundredTwenty() {
        val limits = ChallengeLimits(clock)
        val pool = Executors.newFixedThreadPool(200)
        val start = CountDownLatch(1)
        try {
            val futures = List(200) { pool.submit(Callable { start.await(); limits.tryAcquire(PopPurpose.SESSION, null, "10.7.0.9") }) }
            start.countDown()
            val accepted = futures.count { it.get(60, TimeUnit.SECONDS) == 0L }
            assertEquals(120, accepted)
            assertEquals(120, limits.countL7("10.7.0.9"))
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun overHttpTheOneHundredTwentyFirstIs429WithRetryAfter() = withApp(deps(limits = ChallengeLimits(clock))) {
        val body = "{\"purpose\":\"SESSION\"}"
        repeat(120) { assertEquals(HttpStatusCode.OK, postJson("/v1/auth/challenges", body, "10.7.1.1").status) }
        val r = postJson("/v1/auth/challenges", body, "10.7.1.1")
        assertEquals(HttpStatusCode.TooManyRequests, r.status)
        assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText())
        assertNotNull(r.headers[HttpHeaders.RetryAfter])
        // another source still gets its challenges
        assertEquals(HttpStatusCode.OK, postJson("/v1/auth/challenges", body, "10.7.1.2").status)
    }

    @Test
    fun anExhaustedL7DoesNotStopCreateActivateConfirmOrRevokeFromTheSameSource() = withApp(deps(limits = ChallengeLimits(clock))) {
        val src = "10.7.2.1"
        val body = "{\"purpose\":\"SESSION\"}"
        repeat(120) { assertEquals(HttpStatusCode.OK, postJson("/v1/auth/challenges", body, src).status) }
        assertEquals(HttpStatusCode.TooManyRequests, postJson("/v1/auth/challenges", body, src).status)

        val admin = Party("dev-admin-l7")
        val linked = Party("dev-linked-l7")
        val pid = enrollActive(admin, linked, src) // create, activate and confirm challenges from the same source
        assertEquals(HttpStatusCode.OK, revokeOverHttp(pid, admin, PairingRole.ADMIN, src).status)
        assertEquals("REVOKED", pairingStatus(pid))
    }
}
