package com.nexlink.relay.http

import com.nexlink.relay.pairing.PopPurpose
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.sql.Timestamp

class ChallengeLimitsHttpTest : HttpTestBase() {

    /** A14: twenty complete pairings from one source stay under every limit; a flood of ACTIVATE hits L1 only for that source. */
    @Test
    fun twentyFullPairingsFitAndAnActivateFloodIsLimitedPerSource() {
        val limits = ChallengeLimits(clock)
        withApp(deps(limits = limits)) {
            val pids = (1..20).map { pid() }
            for (p in pids) {
                val admin = Party("admin-$p".take(40))
                val linked = Party("linked-$p".take(40))
                val code = newCode()
                assertEquals(HttpStatusCode.Created, createOverHttp(admin, p, code, "src-A").status)
                assertEquals(HttpStatusCode.OK, activateOverHttp(p, linked, admin, code, "src-A").status)
                assertEquals(HttpStatusCode.OK, confirmOverHttp(p, admin, linked.fp, "src-A").status)
                assertEquals("ACTIVE", pairingStatus(p))
            }
            assertEquals(40, limits.countL1("src-A"))
            assertEquals(60, limits.countL4("src-A"))
            for (p in pids) {
                assertEquals(1, limits.countL2("src-A", p))
                assertEquals(2, limits.countL3(p))
            }

            // flood ACTIVATE challenges from the same source: 20 more are allowed (L1 = 60), the next is not
            repeat(20) {
                assertEquals(HttpStatusCode.OK, postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_ACTIVATE\",\"pairingId\":\"flood-pairing-for-test-%04d\"}".format(it), "src-A").status)
            }
            val refused = postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_ACTIVATE\",\"pairingId\":\"flood-pairing-for-test-9999\"}", "src-A")
            assertEquals(HttpStatusCode.TooManyRequests, refused.status)
            assertTrue((refused.headers[HttpHeaders.RetryAfter] ?: "0").toLong() > 0)
            assertEquals(HttpRules.REJECTED_BODY, refused.bodyAsText())

            // another source is unaffected
            assertEquals(HttpStatusCode.OK, postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_ACTIVATE\",\"pairingId\":\"flood-pairing-for-test-9999\"}", "src-B").status)
            assertEquals(60, limits.countL1("src-A"))
        }
    }

    @Test
    fun openChallengeCapReturns429AndClearsWhenChallengesExpire() = withApp(deps(limits = ChallengeLimits(clock, openCap = 3))) {
        repeat(3) { challenge(PopPurpose.PAIRING_CREATE, null, "src-$it") }
        val r = postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\"}", "src-x")
        assertEquals(HttpStatusCode.TooManyRequests, r.status)
        assertEquals("5", r.headers[HttpHeaders.RetryAfter])
        clock.now = clock.now.plusSeconds(61)
        assertEquals(HttpStatusCode.OK, postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\"}", "src-y").status)
    }

    @Test
    fun purgeRemovesOnlyChallengesExpiredMoreThanTenMinutesAgo() = withApp(deps()) {
        repeat(3) { challenge(PopPurpose.PAIRING_CREATE, null, "src-$it") }
        assertEquals("3", scalar("SELECT count(*) FROM auth_challenges"))
        // 60 s TTL + 9 min: not yet purgeable
        clock.now = clock.now.plusSeconds(60 + 9 * 60)
        assertEquals(0, ChallengeMaintenance.purgeExpired({ connect() }, clock.instant()))
        clock.now = clock.now.plusSeconds(2 * 60)
        assertEquals(2, ChallengeMaintenance.purgeExpired({ connect() }, clock.instant(), batch = 2))
        assertEquals(1, ChallengeMaintenance.purgeExpired({ connect() }, clock.instant()))
        assertEquals("0", scalar("SELECT count(*) FROM auth_challenges"))
        assertEquals(0, ChallengeMaintenance.countOpen({ connect() }, Timestamp.from(clock.instant()).toInstant()))
    }
}
