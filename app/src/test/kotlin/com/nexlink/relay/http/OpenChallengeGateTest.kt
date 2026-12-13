package com.nexlink.relay.http

import com.nexlink.relay.pairing.PopPurpose
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit

/** L5 must hold under concurrency, on a real PostgreSQL, also across separate gates (= separate relay instances). */
class OpenChallengeGateTest : HttpTestBase() {

    private fun openCount() = scalar("SELECT count(*) FROM auth_challenges WHERE consumed_at IS NULL AND expires_at > '${clock.instant()}'")!!.toInt()

    private fun seedOpen(n: Int) {
        val now = clock.instant()
        connectAs(user, password).use { c ->
            c.createStatement().use {
                it.execute(
                    "INSERT INTO auth_challenges(id, nonce_hash, purpose, created_at, expires_at) " +
                        "SELECT 'seed-' || g, decode(md5(g::text) || md5(g::text || 'x'), 'hex'), 'PAIRING_CREATE', " +
                        "TIMESTAMPTZ '$now', TIMESTAMPTZ '$now' + INTERVAL '60 seconds' FROM generate_series(1, $n) g"
                )
            }
        }
    }

    /** [threads] callers, spread over two independent gates, all released at once. Returns how many were admitted. */
    private fun race(cap: Int, threads: Int): Int {
        val eng = engine()
        val gates = listOf(OpenChallengeGate({ connect() }, clock, cap), OpenChallengeGate({ connect() }, clock, cap))
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        try {
            val futures: List<Future<GateOutcome<*>>> = (0 until threads).map { i ->
                pool.submit<GateOutcome<*>> {
                    start.await()
                    gates[i % 2].issueIfRoom { eng.issueChallenge(PopPurpose.PAIRING_CREATE, null) }
                }
            }
            start.countDown()
            return futures.map { it.get(60, TimeUnit.SECONDS) }.count { it is GateOutcome.Done<*> && it.value != null }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun refusesWhenTheCapIsReached() {
        val gate = OpenChallengeGate({ connect() }, clock, 3)
        val eng = engine()
        repeat(3) { assertTrue(gate.issueIfRoom { eng.issueChallenge(PopPurpose.PAIRING_CREATE, null) } is GateOutcome.Done<*>) }
        assertTrue(gate.issueIfRoom { eng.issueChallenge(PopPurpose.PAIRING_CREATE, null) } is GateOutcome.Full)
        assertEquals(3, openCount())
    }

    @Test
    fun with19OpenAndConcurrentCallersAcrossTwoGatesTheCapOf20HoldsExactly() {
        seedOpen(19)
        val admitted = race(cap = 20, threads = 16)
        assertEquals(1, admitted)
        assertEquals(20, openCount())
    }

    @Test
    fun with4999OpenAndTheDefaultCapTheFinalCountIsExactly5000() {
        seedOpen(4999)
        val admitted = race(cap = ChallengeLimits.DEFAULT_L5, threads = 16)
        assertEquals(1, admitted)
        assertEquals(5000, openCount())
        // and one more is refused
        val gate = OpenChallengeGate({ connect() }, clock, ChallengeLimits.DEFAULT_L5)
        assertTrue(gate.issueIfRoom { engine().issueChallenge(PopPurpose.PAIRING_CREATE, null) } is GateOutcome.Full)
    }

    @Test
    fun aFailedIssuanceHoldsNoCapacityAndNoLock() {
        val gate = OpenChallengeGate({ connect() }, clock, 2)
        assertThrows(IllegalStateException::class.java) { gate.issueIfRoom<Any> { throw IllegalStateException("boom") } }
        assertEquals(0, openCount())
        // an engine whose own connection fails: the same, and the gate stays usable
        val broken = engine(connectFn = { throw java.sql.SQLException("down") })
        assertThrows(java.sql.SQLException::class.java) { gate.issueIfRoom { broken.issueChallenge(PopPurpose.PAIRING_CREATE, null) } }
        assertEquals(0, openCount())
        val eng = engine()
        repeat(2) { assertTrue(gate.issueIfRoom { eng.issueChallenge(PopPurpose.PAIRING_CREATE, null) } is GateOutcome.Done<*>) }
        assertEquals(2, openCount())
    }

    @Test
    fun consumingOrExpiringAChallengeFreesCapacityAtOnce() {
        val gate = OpenChallengeGate({ connect() }, clock, 2)
        val eng = engine()
        val first = eng.issueChallenge(PopPurpose.PAIRING_CREATE, null)!!
        eng.issueChallenge(PopPurpose.PAIRING_CREATE, null)
        assertTrue(gate.issueIfRoom { eng.issueChallenge(PopPurpose.PAIRING_CREATE, null) } is GateOutcome.Full)
        connectAs(user, password).use { it.createStatement().use { st -> st.execute("UPDATE auth_challenges SET consumed_at = TIMESTAMPTZ '${clock.instant()}' WHERE id = '${first.id}'") } }
        assertTrue(gate.issueIfRoom { eng.issueChallenge(PopPurpose.PAIRING_CREATE, null) } is GateOutcome.Done<*>)
        assertTrue(gate.issueIfRoom { eng.issueChallenge(PopPurpose.PAIRING_CREATE, null) } is GateOutcome.Full)
        clock.now = clock.now.plusSeconds(61) // everything expired, not yet purged
        assertTrue(gate.issueIfRoom { eng.issueChallenge(PopPurpose.PAIRING_CREATE, null) } is GateOutcome.Done<*>)
    }

    /** The same guarantee through the HTTP route (one instance, many simultaneous requests). */
    @Test
    fun simultaneousHttpRequestsCannotExceedTheCap() = withApp(deps(limits = ChallengeLimits(clock, openCap = 10))) {
        seedOpen(9)
        val statuses = coroutineScope {
            (1..10).map { i ->
                async { postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\"}", "src-$i").status }
            }.awaitAll()
        }
        assertEquals(1, statuses.count { it == HttpStatusCode.OK }, statuses.toString())
        assertEquals(9, statuses.count { it == HttpStatusCode.TooManyRequests }, statuses.toString())
        assertEquals(10, openCount())
        val refused = postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\"}", "src-late")
        assertEquals("5", refused.headers[HttpHeaders.RetryAfter])
    }
}
