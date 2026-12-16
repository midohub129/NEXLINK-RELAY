package com.nexlink.relay.http

import com.nexlink.relay.pairing.IssuedChallenge
import com.nexlink.relay.pairing.PairingEngine
import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.Pop
import com.nexlink.relay.pairing.PopPurpose
import com.nexlink.relay.pairing.RejectReason
import com.nexlink.relay.pairing.StatusRequest
import com.nexlink.relay.pairing.StatusResult
import io.ktor.http.HttpStatusCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** H2 at engine level: single use under concurrency, and lock order against activate/confirm. */
class PairingStatusEngineTest : HttpTestBase() {

    private fun request(e: PairingEngine, pid: String, who: Party, role: PairingRole): StatusRequest {
        val ch: IssuedChallenge = e.issueChallenge(PopPurpose.PAIRING_STATUS, pid)!!
        val pre = Pop.preimage(PopPurpose.PAIRING_STATUS, server, pid, who.id, role, ch.nonce, ch.expiresAt.toEpochMilli(), who.fp, ByteArray(0))
        return StatusRequest(pid, who.id, ch.id, ch.nonce, who.sign(pre))
    }

    @Test
    fun oneChallengeAnswersExactlyOneConcurrentRequest() {
        val d = deps()
        withApp(d) {
            val admin = Party("admin-c")
            val pid = pid()
            assertEquals(HttpStatusCode.Created, createOverHttp(admin, pid, newCode()).status)
            val req = request(d.engine, pid, admin, PairingRole.ADMIN)

            val threads = 8
            val pool = Executors.newFixedThreadPool(threads)
            val start = CountDownLatch(1)
            val futures = (1..threads).map {
                pool.submit<StatusResult> { start.await(); d.engine.status(req) }
            }
            start.countDown()
            val results = futures.map { it.get(30, TimeUnit.SECONDS) }
            pool.shutdown()

            assertEquals(1, results.count { it is StatusResult.Found })
            assertTrue(results.filterIsInstance<StatusResult.Rejected>().all { it.reason == RejectReason.CHALLENGE_INVALID })
            assertEquals("1", scalar("SELECT count(*) FROM auth_challenges WHERE purpose='PAIRING_STATUS' AND consumed_at IS NOT NULL"))
        }
    }

    @Test
    fun statusPollingRunsAgainstActivateAndConfirmWithoutDeadlocksOrErrors() {
        val d = deps()
        withApp(d) {
            repeat(5) {
                val admin = Party("admin-l$it")
                val linked = Party("linked-l$it")
                val pid = pid()
                val code = newCode()
                assertEquals(HttpStatusCode.Created, createOverHttp(admin, pid, code).status)

                val pool = Executors.newFixedThreadPool(2)
                val stop = java.util.concurrent.atomic.AtomicBoolean(false)
                val pollers = (0..1).map { n ->
                    pool.submit<List<StatusResult>> {
                        val out = ArrayList<StatusResult>()
                        while (!stop.get() && out.size < 200) {
                            out += d.engine.status(request(d.engine, pid, admin, PairingRole.ADMIN))
                            if (n == 1) Thread.sleep(1)
                        }
                        out
                    }
                }
                assertEquals(HttpStatusCode.OK, activateOverHttp(pid, linked, admin, code).status)
                assertEquals(HttpStatusCode.OK, confirmOverHttp(pid, admin, linked.fp).status)
                stop.set(true)
                val all = pollers.flatMap { it.get(60, TimeUnit.SECONDS) }
                pool.shutdown()

                // an exception (e.g. a deadlock victim) would have surfaced from get(); every answer is a plain Found
                assertTrue(all.isNotEmpty())
                assertTrue(all.all { it is StatusResult.Found }, all.firstOrNull { it !is StatusResult.Found }.toString())
                assertEquals("ACTIVE", pairingStatus(pid))
            }
        }
    }
}
