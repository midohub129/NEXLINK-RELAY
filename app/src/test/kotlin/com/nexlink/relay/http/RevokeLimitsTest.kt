package com.nexlink.relay.http

import com.nexlink.relay.pairing.PopPurpose
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** L6: revoke challenges have their own per-source bucket, outside L2, L3 and L4. */
class RevokeLimitsTest : HttpTestBase() {

    private val pairing = "pairing-for-limits-test-00001"

    @Test
    fun revokeChallengesAreCountedOnlyInL6() {
        val limits = ChallengeLimits(clock)
        repeat(5) { assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_REVOKE, pairing, "10.6.0.1")) }
        assertEquals(5, limits.countL6("10.6.0.1"))
        assertEquals(0, limits.countL2("10.6.0.1", pairing))
        assertEquals(0, limits.countL3(pairing))
        assertEquals(0, limits.countL4("10.6.0.1"))
    }

    @Test
    fun theTwentyFirstRevokeChallengeFromASourceIsRefusedAndOtherPurposesAreNotAffected() {
        val limits = ChallengeLimits(clock)
        repeat(20) { assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_REVOKE, pairing, "10.6.0.2")) }
        assertTrue(limits.tryAcquire(PopPurpose.PAIRING_REVOKE, pairing, "10.6.0.2") > 0)
        assertEquals(20, limits.countL6("10.6.0.2"))
        // other purposes from the same source, and revoke from another source, still pass
        assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_STATUS, pairing, "10.6.0.2"))
        assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_CREATE, null, "10.6.0.2"))
        assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_REVOKE, pairing, "10.6.0.3"))
    }

    @Test
    fun aSourceThatExhaustedL4StillGetsRevokeChallenges() {
        val limits = ChallengeLimits(clock)
        var n = 0
        while (limits.tryAcquire(PopPurpose.CODE_REISSUE, null, "10.6.0.4") == 0L && n < 1000) n++
        assertEquals(600, n)
        assertTrue(limits.tryAcquire(PopPurpose.PAIRING_STATUS, pairing, "10.6.0.4") > 0)
        assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_REVOKE, pairing, "10.6.0.4"))
    }

    @Test
    fun overHttpTheTwentyFirstRevokeChallengeIs429WithRetryAfter() = withApp(deps(limits = ChallengeLimits(clock))) {
        val body = "{\"purpose\":\"PAIRING_REVOKE\",\"pairingId\":\"$pairing\"}"
        repeat(20) { assertEquals(HttpStatusCode.OK, postJson("/v1/auth/challenges", body, "10.6.1.1").status) }
        val r = postJson("/v1/auth/challenges", body, "10.6.1.1")
        assertEquals(HttpStatusCode.TooManyRequests, r.status)
        assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText())
        assertNotNull(r.headers[HttpHeaders.RetryAfter])
        // status challenges from that source are unaffected
        assertEquals(HttpStatusCode.OK, postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_STATUS\",\"pairingId\":\"$pairing\"}", "10.6.1.1").status)
    }
}
