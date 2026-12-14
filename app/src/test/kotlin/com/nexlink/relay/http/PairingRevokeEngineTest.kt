package com.nexlink.relay.http

import com.nexlink.relay.pairing.ActivateRequest
import com.nexlink.relay.pairing.ConfirmRequest
import com.nexlink.relay.pairing.EnrollmentCode
import com.nexlink.relay.pairing.EnrollmentResult
import com.nexlink.relay.pairing.PairingEngine
import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.Pop
import com.nexlink.relay.pairing.PopPurpose
import com.nexlink.relay.pairing.RejectReason
import com.nexlink.relay.pairing.RevokeRequest
import com.nexlink.relay.pairing.StatusRequest
import com.nexlink.relay.pairing.StatusResult
import io.ktor.http.HttpStatusCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** H3 on PostgreSQL: single use, concurrent revocations, and races with the protected operations. */
class PairingRevokeEngineTest : HttpTestBase() {

    private fun revokeReq(e: PairingEngine, pid: String, who: Party, role: PairingRole): RevokeRequest {
        val ch = e.issueChallenge(PopPurpose.PAIRING_REVOKE, pid)!!
        val pre = Pop.preimage(PopPurpose.PAIRING_REVOKE, server, pid, who.id, role, ch.nonce, ch.expiresAt.toEpochMilli(), who.fp, ByteArray(0))
        return RevokeRequest(pid, who.id, ch.id, ch.nonce, who.sign(pre))
    }

    private fun statusReq(e: PairingEngine, pid: String, who: Party, role: PairingRole): StatusRequest {
        val ch = e.issueChallenge(PopPurpose.PAIRING_STATUS, pid)!!
        val pre = Pop.preimage(PopPurpose.PAIRING_STATUS, server, pid, who.id, role, ch.nonce, ch.expiresAt.toEpochMilli(), who.fp, ByteArray(0))
        return StatusRequest(pid, who.id, ch.id, ch.nonce, who.sign(pre))
    }

    private fun confirmReq(e: PairingEngine, pid: String, admin: Party, linked: Party): ConfirmRequest {
        val ch = e.issueChallenge(PopPurpose.PAIRING_CONFIRM, pid)!!
        val pre = Pop.preimage(PopPurpose.PAIRING_CONFIRM, server, pid, admin.id, PairingRole.ADMIN, ch.nonce, ch.expiresAt.toEpochMilli(), admin.fp, linked.fp)
        return ConfirmRequest(pid, admin.id, linked.fp, ch.id, ch.nonce, admin.sign(pre))
    }

    private fun activateReq(e: PairingEngine, pid: String, linked: Party, admin: Party, code: ByteArray): ActivateRequest {
        val ch = e.issueChallenge(PopPurpose.PAIRING_ACTIVATE, pid)!!
        val pre = Pop.preimage(
            PopPurpose.PAIRING_ACTIVATE, server, pid, linked.id, PairingRole.LINKED, ch.nonce, ch.expiresAt.toEpochMilli(),
            linked.fp, EnrollmentCode.hash(code) + admin.fp
        )
        return ActivateRequest(pid, linked.id, linked.material, code, ch.id, ch.nonce, linked.sign(pre), "10.9.9.9")
    }

    private fun <T> runTogether(vararg tasks: () -> T): List<T> {
        val pool = Executors.newFixedThreadPool(tasks.size)
        val start = CountDownLatch(1)
        try {
            val futures = tasks.map { t -> pool.submit(Callable { start.await(); t() }) }
            start.countDown()
            return futures.map { it.get(60, TimeUnit.SECONDS) }
        } finally {
            pool.shutdown()
        }
    }

    private fun auditId(pid: String, event: String): Long? =
        scalar("SELECT id FROM audit_events WHERE pairing_id='$pid' AND event='$event' ORDER BY id LIMIT 1")?.toLong()

    private fun auditCount(pid: String, event: String) =
        scalar("SELECT count(*) FROM audit_events WHERE pairing_id='$pid' AND event='$event'")

    private fun assertConsistentlyRevoked(pid: String) {
        assertEquals("REVOKED", pairingStatus(pid))
        assertEquals("0", scalar("SELECT count(*) FROM pairing_keys WHERE pairing_id='$pid' AND status='ACTIVE'"))
        assertEquals("1", auditCount(pid, "PAIRING_REVOKED"))
    }

    // ---- condition 2: single use under concurrency -----------------------------------------------------

    @Test
    fun oneRevokeChallengeRevokesOnceUnderConcurrency() {
        val d = deps()
        withApp(d) {
            val admin = Party("admin-e1")
            val pid = pid()
            assertEquals(HttpStatusCode.Created, createOverHttp(admin, pid, newCode()).status)
            val req = revokeReq(d.engine, pid, admin, PairingRole.ADMIN)
            val results = runTogether(*Array(8) { { d.engine.revoke(req) } })
            assertEquals(1, results.count { it is EnrollmentResult.Success })
            assertTrue(results.filterIsInstance<EnrollmentResult.Rejected>().all { it.reason == RejectReason.CHALLENGE_INVALID })
            assertConsistentlyRevoked(pid)
        }
    }

    // ---- condition 4: both parties at once ----------------------------------------------------------------

    @Test
    fun bothMembersRevokingTogetherGiveOneSuccessOneReplayedAndOneAuditEvent() {
        val d = deps()
        withApp(d) {
            repeat(6) {
                val admin = Party("admin-e2-$it")
                val linked = Party("linked-e2-$it")
                val pid = pid()
                val code = newCode()
                assertEquals(HttpStatusCode.Created, createOverHttp(admin, pid, code).status)
                assertEquals(HttpStatusCode.OK, activateOverHttp(pid, linked, admin, code).status)
                val a = revokeReq(d.engine, pid, admin, PairingRole.ADMIN)
                val b = revokeReq(d.engine, pid, linked, PairingRole.LINKED)
                val results = runTogether({ d.engine.revoke(a) }, { d.engine.revoke(b) })
                assertEquals(1, results.count { it is EnrollmentResult.Success }, results.toString())
                assertEquals(1, results.count { it is EnrollmentResult.Replayed }, results.toString())
                assertConsistentlyRevoked(pid)
                val winner = if (results[0] is EnrollmentResult.Success) "ADMIN" else "LINKED"
                assertEquals(winner, scalar("SELECT revoked_by_role FROM pairings WHERE pairing_id='$pid'"))
            }
        }
    }

    // ---- condition 3: races with the protected operations -----------------------------------------------

    @Test
    fun revokeRacingConfirmLeavesNoOperationSucceedingAfterTheRevocation() {
        val d = deps()
        withApp(d) {
            repeat(8) {
                val admin = Party("admin-e3-$it")
                val linked = Party("linked-e3-$it")
                val pid = pid()
                val code = newCode()
                assertEquals(HttpStatusCode.Created, createOverHttp(admin, pid, code).status)
                assertEquals(HttpStatusCode.OK, activateOverHttp(pid, linked, admin, code).status)
                val rv = revokeReq(d.engine, pid, linked, PairingRole.LINKED)
                val cf = confirmReq(d.engine, pid, admin, linked)
                val results = runTogether<Any>({ d.engine.revoke(rv) }, { d.engine.confirm(cf) })
                assertTrue(results[0] is EnrollmentResult.Success, "a live pairing can always be revoked: ${results[0]}")
                val confirmed = results[1] is EnrollmentResult.Success
                assertConsistentlyRevoked(pid)
                val confirmedAt = auditId(pid, "PAIRING_CONFIRMED")
                if (confirmed) {
                    // it committed before the revocation took the pairing lock
                    assertTrue(confirmedAt!! < auditId(pid, "PAIRING_REVOKED")!!)
                } else {
                    assertEquals(null, confirmedAt)
                }
                // after the revocation is committed nothing protected works any more
                assertTrue(d.engine.confirm(confirmReq(d.engine, pid, admin, linked)) is EnrollmentResult.Rejected)
                assertEquals("REVOKED", pairingStatus(pid))
                assertEquals(confirmedAt, auditId(pid, "PAIRING_CONFIRMED"))
            }
        }
    }

    @Test
    fun revokeRacingActivateLeavesNoOperationSucceedingAfterTheRevocation() {
        val d = deps()
        withApp(d) {
            repeat(8) {
                val admin = Party("admin-e4-$it")
                val linked = Party("linked-e4-$it")
                val pid = pid()
                val code = newCode()
                assertEquals(HttpStatusCode.Created, createOverHttp(admin, pid, code).status)
                val rv = revokeReq(d.engine, pid, admin, PairingRole.ADMIN)
                val ac = activateReq(d.engine, pid, linked, admin, code)
                val results = runTogether<Any>({ d.engine.revoke(rv) }, { d.engine.activate(ac) })
                assertTrue(results[0] is EnrollmentResult.Success, "a live pairing can always be revoked: ${results[0]}")
                assertConsistentlyRevoked(pid)
                val activatedAt = auditId(pid, "PAIRING_ACTIVATED")
                if (results[1] is EnrollmentResult.Success) {
                    assertTrue(activatedAt!! < auditId(pid, "PAIRING_REVOKED")!!)
                } else {
                    assertEquals(null, activatedAt)
                }
                // no live code, no active key, and a new activation or confirmation cannot succeed
                assertEquals("0", scalar("SELECT count(*) FROM enrollment_codes WHERE pairing_id='$pid' AND consumed_at IS NULL AND superseded_at IS NULL AND invalidated_at IS NULL"))
                assertTrue(d.engine.activate(activateReq(d.engine, pid, Party("linked-e4-late-$it"), admin, code)) is EnrollmentResult.Rejected)
                assertTrue(d.engine.confirm(confirmReq(d.engine, pid, admin, linked)) is EnrollmentResult.Rejected)
                assertEquals(activatedAt, auditId(pid, "PAIRING_ACTIVATED"))
                assertEquals("REVOKED", pairingStatus(pid))
            }
        }
    }

    @Test
    fun revokeRacingStatusPollingNeverDeadlocksAndTheStateOnlyMovesForward() {
        val d = deps()
        withApp(d) {
            repeat(4) {
                val admin = Party("admin-e5-$it")
                val linked = Party("linked-e5-$it")
                val pid = pid()
                val code = newCode()
                assertEquals(HttpStatusCode.Created, createOverHttp(admin, pid, code).status)
                assertEquals(HttpStatusCode.OK, activateOverHttp(pid, linked, admin, code).status)
                assertEquals(HttpStatusCode.OK, confirmOverHttp(pid, admin, linked.fp).status)

                val stop = AtomicBoolean(false)
                val pool = Executors.newFixedThreadPool(2)
                val pollers = (0..1).map {
                    pool.submit<List<String>> {
                        val seen = ArrayList<String>()
                        while (!stop.get() && seen.size < 300) {
                            val r = d.engine.status(statusReq(d.engine, pid, admin, PairingRole.ADMIN))
                            check(r is StatusResult.Found) { "status must always answer a member: $r" }
                            seen += r.view.status
                        }
                        seen
                    }
                }
                Thread.sleep(30)
                val rv = d.engine.revoke(revokeReq(d.engine, pid, linked, PairingRole.LINKED))
                stop.set(true)
                val all = pollers.map { it.get(60, TimeUnit.SECONDS) }
                pool.shutdown()

                assertTrue(rv is EnrollmentResult.Success)
                for (seen in all) {
                    val firstRevoked = seen.indexOf("REVOKED")
                    if (firstRevoked >= 0) assertTrue(seen.drop(firstRevoked).all { s -> s == "REVOKED" }, "state went back: $seen")
                }
                assertConsistentlyRevoked(pid)
            }
        }
    }
}
