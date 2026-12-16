package com.nexlink.relay.http

import com.nexlink.relay.pairing.ConfirmRequest
import com.nexlink.relay.pairing.EnrollmentResult
import com.nexlink.relay.pairing.IssuedChallenge
import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.Pop
import com.nexlink.relay.pairing.PopPurpose
import com.nexlink.relay.pairing.RevokeRequest
import com.nexlink.relay.session.CommitOutcomeUnknownException
import com.nexlink.relay.session.CommitStep
import com.nexlink.relay.session.PairingSessions
import com.nexlink.relay.session.SessionIssueResult
import com.nexlink.relay.session.SessionProof
import com.nexlink.relay.session.SessionRequest
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.SecureRandom
import java.sql.SQLException
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** H4: the two issue transactions, the commit-outcome-unknown rule, and races against revoke / confirm / itself. */
class SessionTransactionsTest : HttpTestBase() {

    private val admin = Party("dev-admin-tx")
    private val linked = Party("dev-linked-tx")

    // Hooks are swapped by the tests after the app (and the pairing) exist.
    @Volatile private var commitStep: CommitStep = CommitStep { it.commit() }
    @Volatile private var afterConsumeHook: (() -> Unit)? = null
    @Volatile private var beforeIssueHook: (() -> Unit)? = null

    private fun hooked() = PairingSessions(
        { connect() }, server, clock, SecureRandom(),
        consumeCommit = CommitStep { commitStep.run(it) },
        afterConsume = { afterConsumeHook?.invoke() },
        beforeIssueCommit = { beforeIssueHook?.invoke() }
    )

    private fun sessionCount() = scalar("SELECT count(*) FROM device_sessions")
    private fun grantCount() = scalar("SELECT count(*) FROM session_pairings")
    private fun consumed(id: String) = scalar("SELECT count(*) FROM auth_challenges WHERE id='$id' AND consumed_at IS NOT NULL")

    // ---- direct (non-HTTP) helpers -----------------------------------------------------------------------

    private fun sessionChallengeDirect(eng: com.nexlink.relay.pairing.PairingEngine): IssuedChallenge =
        checkNotNull(eng.issueChallenge(PopPurpose.SESSION, null))

    private fun requestFor(who: Party, role: PairingRole, pairings: List<String>, ch: IssuedChallenge, signer: Party = who): SessionRequest =
        SessionRequest(
            who.id, ch.id, ch.nonce,
            pairings.map { id ->
                val pre = Pop.preimage(PopPurpose.SESSION, server, id, who.id, role, ch.nonce, ch.expiresAt.toEpochMilli(), who.fp, ByteArray(0))
                SessionProof(id, signer.sign(pre))
            }
        )

    /** Proofs signed per pairing (a key belongs to one pairing); [signerOverride] signs every proof instead. */
    private fun requestForMany(items: List<Pair<String, Party>>, ch: IssuedChallenge, signerOverride: Party? = null): SessionRequest =
        SessionRequest(
            items.first().second.id, ch.id, ch.nonce,
            items.map { (id, who) ->
                val pre = Pop.preimage(PopPurpose.SESSION, server, id, who.id, PairingRole.ADMIN, ch.nonce, ch.expiresAt.toEpochMilli(), who.fp, ByteArray(0))
                SessionProof(id, (signerOverride ?: who).sign(pre))
            }
        )

    private fun revokeRequest(eng: com.nexlink.relay.pairing.PairingEngine, pid: String, who: Party, role: PairingRole): RevokeRequest {
        val ch = checkNotNull(eng.issueChallenge(PopPurpose.PAIRING_REVOKE, pid))
        val pre = Pop.preimage(PopPurpose.PAIRING_REVOKE, server, pid, who.id, role, ch.nonce, ch.expiresAt.toEpochMilli(), who.fp, ByteArray(0))
        return RevokeRequest(pid, who.id, ch.id, ch.nonce, who.sign(pre))
    }

    private fun <T> parallel(tasks: List<() -> T>): List<T> {
        val pool = Executors.newFixedThreadPool(tasks.size)
        val start = CountDownLatch(1)
        try {
            val futures = tasks.map { t -> pool.submit(Callable { start.await(); t() }) }
            start.countDown()
            return futures.map { it.get(60, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }
    }

    // ---- commit outcome ----------------------------------------------------------------------------------

    @Test
    fun aCommitThatTookEffectButWasNotAcknowledgedIs503NothingIsIssuedAndTheChallengeIsBurnt() = withApp(deps(sessions = hooked())) {
        val pid = enrollActive(admin, linked)
        val failOnce = AtomicBoolean(true)
        commitStep = CommitStep { c ->
            c.commit() // the commit really happens ...
            if (failOnce.getAndSet(false)) throw SQLException("connection reset after commit") // ... and the answer is lost
        }
        val afterConsumeCalls = AtomicInteger()
        afterConsumeHook = { afterConsumeCalls.incrementAndGet() }

        val ch = sessionChallenge()
        val body = sessionJson(admin.id, ch, listOf(pid to sessionPop(pid, admin, PairingRole.ADMIN, ch)))
        val r = postJson("/v1/sessions", body)
        assertEquals(HttpStatusCode.ServiceUnavailable, r.status)
        assertEquals(HttpRules.UNAVAILABLE_BODY, r.bodyAsText())
        assertEquals(0, afterConsumeCalls.get(), "no second transaction after an unknown commit outcome")
        assertEquals("0", sessionCount())
        assertEquals("0", grantCount())
        assertEquals("1", consumed(ch.id))
        // the challenge is not usable again; the client has to ask for a new one
        assertEquals(HttpStatusCode.Unauthorized, postJson("/v1/sessions", body).status)
        assertEquals("0", sessionCount())
        assertEquals(HttpStatusCode.Created, issueSession(admin, listOf(pid to PairingRole.ADMIN)).status)
        assertEquals("1", sessionCount())
    }

    @Test
    fun aCommitThatFailedAfterARollbackIs503AndLeavesTheChallengeUsable() = withApp(deps(sessions = hooked())) {
        val pid = enrollActive(admin, linked)
        val failOnce = AtomicBoolean(true)
        commitStep = CommitStep { c ->
            if (failOnce.getAndSet(false)) {
                c.rollback() // the commit did not happen ...
                throw SQLException("connection lost") // ... and the caller only sees an error
            }
            c.commit()
        }
        val afterConsumeCalls = AtomicInteger()
        afterConsumeHook = { afterConsumeCalls.incrementAndGet() }

        val ch = sessionChallenge()
        val body = sessionJson(admin.id, ch, listOf(pid to sessionPop(pid, admin, PairingRole.ADMIN, ch)))
        val r = postJson("/v1/sessions", body)
        assertEquals(HttpStatusCode.ServiceUnavailable, r.status)
        assertEquals(0, afterConsumeCalls.get(), "no second transaction after a failed commit")
        assertEquals("0", sessionCount())
        assertEquals("0", consumed(ch.id))
        // nothing was consumed, so the same request may simply be repeated
        assertEquals(HttpStatusCode.Created, postJson("/v1/sessions", body).status)
        assertEquals("1", sessionCount())
        assertEquals("1", consumed(ch.id))
    }

    @Test
    fun theUnknownOutcomeIsASqlExceptionSoTheHttpLayerHidesIt() {
        val e: SQLException = CommitOutcomeUnknownException(RuntimeException("secret detail"))
        assertEquals("commit outcome unknown", e.message)
    }

    @Test
    fun aFailureBeforeTheSecondCommitRollsBackSessionAndGrantsButTheChallengeStaysBurnt() = withApp(deps(sessions = hooked())) {
        val a1 = Party(admin.id)
        val a2 = Party(admin.id)
        val p1 = enrollActive(a1, Party("dev-linked-tx-a"))
        val p2 = enrollActive(a2, Party("dev-linked-tx-b"))
        beforeIssueHook = { throw IllegalStateException("boom before commit") }
        val ch = sessionChallenge()
        val body = sessionJson(admin.id, ch, listOf(p1 to sessionPop(p1, a1, PairingRole.ADMIN, ch), p2 to sessionPop(p2, a2, PairingRole.ADMIN, ch)))
        val r = postJson("/v1/sessions", body)
        assertEquals(HttpStatusCode.InternalServerError, r.status)
        assertEquals(HttpRules.UNAVAILABLE_BODY, r.bodyAsText())
        assertEquals("0", sessionCount())
        assertEquals("0", grantCount())
        assertEquals("1", consumed(ch.id))
        beforeIssueHook = null
        assertEquals(HttpStatusCode.Unauthorized, postJson("/v1/sessions", body).status)
        assertEquals("0", sessionCount())
    }

    @Test
    fun aRevocationBetweenTheTwoTransactionsIsSeenAndNothingIsGranted() = withApp(deps(sessions = hooked())) {
        val pid = enrollActive(admin, linked)
        val eng = engine()
        val revoke = revokeRequest(eng, pid, admin, PairingRole.ADMIN)
        var revoked: EnrollmentResult? = null
        afterConsumeHook = { revoked = eng.revoke(revoke) }
        val ch = sessionChallenge()
        val r = postJson("/v1/sessions", sessionJson(admin.id, ch, listOf(pid to sessionPop(pid, admin, PairingRole.ADMIN, ch))))
        assertTrue(revoked is EnrollmentResult.Success)
        assertEquals(HttpStatusCode.Unauthorized, r.status)
        assertEquals("0", sessionCount())
        assertEquals("0", grantCount())
        assertEquals("1", consumed(ch.id))
    }

    // ---- concurrency -------------------------------------------------------------------------------------

    @Test
    fun eightValidRequestsOnOneChallengeIssueExactlyOneSession() = withApp(deps()) {
        val pid = enrollActive(admin, linked)
        val eng = engine()
        val sessions = PairingSessions({ connect() }, server, clock, SecureRandom())
        val ch = sessionChallengeDirect(eng)
        val req = requestFor(admin, PairingRole.ADMIN, listOf(pid), ch)
        val results = parallel(List(8) { { sessions.issue(req) } })
        assertEquals(1, results.count { it is SessionIssueResult.Issued })
        assertEquals(7, results.count { it === SessionIssueResult.Rejected })
        assertEquals("1", sessionCount())
        assertEquals("1", grantCount())
    }

    @Test
    fun validAndInvalidRequestsOnOneChallengeNeverLeaveAPartialSession() = withApp(deps()) {
        val a1 = Party(admin.id)
        val a2 = Party(admin.id)
        val p1 = enrollActive(a1, Party("dev-linked-cc-a"))
        val p2 = enrollActive(a2, Party("dev-linked-cc-b"))
        val eng = engine()
        val sessions = PairingSessions({ connect() }, server, clock, SecureRandom())
        val forger = Party("forger-tx")
        val ch = sessionChallengeDirect(eng)
        val good = requestForMany(listOf(p1 to a1, p2 to a2), ch)
        val bad = requestForMany(listOf(p1 to a1, p2 to a2), ch, signerOverride = forger)
        val results = parallel(List(8) { i -> { sessions.issue(if (i % 2 == 0) good else bad) } })
        val issued = results.count { it is SessionIssueResult.Issued }
        assertTrue(issued <= 1, "at most one winner")
        assertEquals(issued.toString(), sessionCount())
        assertEquals((issued * 2).toString(), grantCount())
        assertEquals("1", consumed(ch.id))
    }

    @Test
    fun twoSessionsForTheSameDeviceWithDifferentChallengesBothSucceed() = withApp(deps()) {
        val pid = enrollActive(admin, linked)
        val eng = engine()
        val sessions = PairingSessions({ connect() }, server, clock, SecureRandom())
        val reqs = List(2) { requestFor(admin, PairingRole.ADMIN, listOf(pid), sessionChallengeDirect(eng)) }
        val results = parallel(reqs.map { r -> { sessions.issue(r) } })
        assertEquals(2, results.count { it is SessionIssueResult.Issued })
        assertEquals("2", sessionCount())
        assertEquals("2", grantCount())
    }

    @Test
    fun issueAgainstRevokeNeverLeavesAUsableGrantOnARevokedPairing() = withApp(deps()) {
        val eng = engine()
        val sessions = PairingSessions({ connect() }, server, clock, SecureRandom())
        repeat(8) {
            val a = Party(admin.id)
            val pid = enrollActive(a, Party("dev-linked-race-$it"))
            val issue = requestFor(a, PairingRole.ADMIN, listOf(pid), sessionChallengeDirect(eng))
            val revoke = revokeRequest(eng, pid, a, PairingRole.ADMIN)
            val results = parallel(listOf<() -> Any>({ sessions.issue(issue) }, { eng.revoke(revoke) }))
            assertTrue(results[1] is EnrollmentResult.Success, "revoke must succeed: ${results[1]}")
            assertEquals("REVOKED", pairingStatus(pid))
            assertEquals("0", scalar("SELECT count(*) FROM session_pairings WHERE pairing_id = '$pid'"))
            val issued = results[0]
            if (issued is SessionIssueResult.Issued) assertNull(sessions.authorize(issued.token.reveal(), admin.id, pid))
        }
    }

    @Test
    fun issueAgainstConfirmNeverGrantsOnAPairingThatIsNotActive() = withApp(deps()) {
        val eng = engine()
        val sessions = PairingSessions({ connect() }, server, clock, SecureRandom())
        repeat(8) {
            val a = Party(admin.id)
            val l = Party("dev-linked-conf-$it")
            val pid = pid()
            val code = newCode()
            assertEquals(HttpStatusCode.Created, createOverHttp(a, pid, code).status)
            assertEquals(HttpStatusCode.OK, activateOverHttp(pid, l, a, code).status)
            val ch = checkNotNull(eng.issueChallenge(PopPurpose.PAIRING_CONFIRM, pid))
            val pre = Pop.preimage(PopPurpose.PAIRING_CONFIRM, server, pid, a.id, PairingRole.ADMIN, ch.nonce, ch.expiresAt.toEpochMilli(), a.fp, l.fp)
            val confirm = ConfirmRequest(pid, a.id, l.fp, ch.id, ch.nonce, a.sign(pre))
            val issue = requestFor(l, PairingRole.LINKED, listOf(pid), sessionChallengeDirect(eng))
            val results = parallel(listOf<() -> Any>({ sessions.issue(issue) }, { eng.confirm(confirm) }))
            assertTrue(results[1] is EnrollmentResult.Success, "confirm must succeed: ${results[1]}")
            assertEquals("ACTIVE", pairingStatus(pid))
            val granted = scalar("SELECT count(*) FROM session_pairings WHERE pairing_id = '$pid'")!!.toInt()
            assertEquals(if (results[0] is SessionIssueResult.Issued) 1 else 0, granted)
        }
    }

    @Test
    fun theTokenHashIsUniqueSoAReplayedInsertCannotDuplicateASession() = withApp(deps()) {
        val pid = enrollActive(admin, linked)
        assertEquals(HttpStatusCode.Created, issueSession(admin, listOf(pid to PairingRole.ADMIN)).status)
        assertThrows(SQLException::class.java) {
            inOneTransaction(
                "INSERT INTO device_sessions(id, device_id, token_hash, issued_at, expires_at) " +
                    "SELECT 'dup-1', device_id, token_hash, issued_at, expires_at FROM device_sessions"
            )
        }
        assertEquals("1", sessionCount())
    }
}
