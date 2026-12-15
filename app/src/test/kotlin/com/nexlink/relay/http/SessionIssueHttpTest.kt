package com.nexlink.relay.http

import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.PopPurpose
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.MessageDigest

/** H4: POST /v1/sessions over HTTP, PostgreSQL, real signatures. */
class SessionIssueHttpTest : HttpTestBase() {

    private val admin = Party("dev-admin-sess")

    private fun sha256Hex(s: String) =
        MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

    /** One session request whose proofs are signed per pairing: a key belongs to one pairing, the device id is shared. */
    private suspend fun io.ktor.server.testing.ApplicationTestBuilder.issueFor(
        parties: List<Pair<String, Party>>, role: PairingRole = PairingRole.ADMIN
    ): io.ktor.client.statement.HttpResponse {
        val ch = sessionChallenge()
        return postJson("/v1/sessions", sessionJson(parties.first().second.id, ch, parties.map { (id, p) -> id to sessionPop(id, p, role, ch) }))
    }

    private fun sessions() = scalar("SELECT count(*) FROM device_sessions")
    private fun grants() = scalar("SELECT count(*) FROM session_pairings")
    private fun consumed(id: String) = scalar("SELECT count(*) FROM auth_challenges WHERE id='$id' AND consumed_at IS NOT NULL")

    @Test
    fun oneActivePairingGivesOneSessionWithOneGrantAndOnlyTheTokenHashIsStored() = withApp(deps()) {
        val pid = enrollActive(admin, Party("dev-linked-s1"))
        val r = issueSession(admin, listOf(pid to PairingRole.ADMIN))
        assertEquals(HttpStatusCode.Created, r.status)
        assertEquals("no-store", r.headers[HttpHeaders.CacheControl])
        val o = parse(r.bodyAsText())
        assertEquals(setOf("token", "tokenType", "expiresAtMillis", "grants"), o.keys)
        assertEquals("Bearer", o["tokenType"]!!.jsonPrimitive.content)
        assertEquals(listOf(pid), o["grants"]!!.jsonArray.map { it.jsonPrimitive.content })
        val token = o["token"]!!.jsonPrimitive.content
        assertEquals(43, token.length)
        assertEquals("1", sessions())
        assertEquals("1", grants())
        assertEquals(sha256Hex(token), scalar("SELECT encode(token_hash, 'hex') FROM device_sessions"))
        assertEquals("0", scalar("SELECT count(*) FROM device_sessions WHERE id = '$token' OR encode(token_hash, 'hex') = '$token'"))
        assertEquals(admin.id, scalar("SELECT device_id FROM device_sessions"))
    }

    @Test
    fun theExpiryComesFromTheDatabaseClockNotFromTheApplicationClock() = withApp(deps()) {
        val pid = enrollActive(admin, Party("dev-linked-s2"))
        val r = issueSession(admin, listOf(pid to PairingRole.ADMIN))
        assertEquals(HttpStatusCode.Created, r.status)
        val expires = parse(r.bodyAsText())["expiresAtMillis"]!!.jsonPrimitive.content.toLong()
        val realExpected = System.currentTimeMillis() + 15 * 60_000L
        assertTrue(Math.abs(expires - realExpected) < 60_000L, "expiry must be about real now + 15 min")
        // the application clock is frozen in 2026-12-01; it must not leak into the session
        assertNotEquals(clock.now.plusSeconds(900).toEpochMilli() / 60_000L, expires / 60_000L)
        val stored = scalar("SELECT (extract(epoch from expires_at) * 1000)::bigint FROM device_sessions")!!.toLong()
        assertTrue(Math.abs(stored - expires) <= 1L)
        assertEquals("900", scalar("SELECT round(extract(epoch from (expires_at - issued_at)))::int FROM device_sessions"))
    }

    @Test
    fun oneSessionCanCoverSeveralPairings() = withApp(deps()) {
        val a1 = Party(admin.id)
        val a2 = Party(admin.id)
        val p1 = enrollActive(a1, Party("dev-linked-m1"))
        val p2 = enrollActive(a2, Party("dev-linked-m2"))
        val r = issueFor(listOf(p1 to a1, p2 to a2))
        assertEquals(HttpStatusCode.Created, r.status)
        assertEquals(setOf(p1, p2), parse(r.bodyAsText())["grants"]!!.jsonArray.map { it.jsonPrimitive.content }.toSet())
        assertEquals("1", sessions())
        assertEquals("2", grants())
    }

    @Test
    fun theLinkedDeviceGetsItsOwnSession() = withApp(deps()) {
        val linked = Party("dev-linked-own")
        val pid = enrollActive(admin, linked)
        assertEquals(HttpStatusCode.Created, issueSession(linked, listOf(pid to PairingRole.LINKED)).status)
        assertEquals(linked.id, scalar("SELECT device_id FROM device_sessions"))
    }

    @Test
    fun oneBadProofOfThreeRejectsEverythingAndTheChallengeStaysBurnt() = withApp(deps()) {
        val a1 = Party(admin.id)
        val a2 = Party(admin.id)
        val a3 = Party(admin.id)
        val p1 = enrollActive(a1, Party("dev-linked-b1"))
        val p2 = enrollActive(a2, Party("dev-linked-b2"))
        val p3 = enrollActive(a3, Party("dev-linked-b3"))
        val forger = Party("forger-sess")
        val ch = sessionChallenge()
        val bad = listOf(
            p1 to sessionPop(p1, a1, PairingRole.ADMIN, ch),
            p2 to sessionPop(p2, a2, PairingRole.ADMIN, ch),
            p3 to sessionPop(p3, a3, PairingRole.ADMIN, ch, signer = forger)
        )
        val r = postJson("/v1/sessions", sessionJson(admin.id, ch, bad))
        assertEquals(HttpStatusCode.Unauthorized, r.status)
        assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText())
        assertEquals("0", sessions())
        assertEquals("0", grants())
        assertEquals("1", consumed(ch.id))
        // the very same challenge with a corrected set is refused too
        val good = listOf(p1 to a1, p2 to a2, p3 to a3).map { (id, party) -> id to sessionPop(id, party, PairingRole.ADMIN, ch) }
        assertEquals(HttpStatusCode.Unauthorized, postJson("/v1/sessions", sessionJson(admin.id, ch, good)).status)
        assertEquals("0", sessions())
    }

    @Test
    fun aPairingThatIsNotActiveIsRefusedWithTheSame401() = withApp(deps()) {
        val aActive = Party(admin.id)
        val aPending = Party(admin.id)
        val aAwaiting = Party(admin.id)
        val aRevoked = Party(admin.id)
        val aSuspended = Party(admin.id)
        val aExpired = Party(admin.id)
        val activeOne = enrollActive(aActive, Party("dev-linked-na0"))
        // PENDING
        val pending = pid()
        assertEquals(HttpStatusCode.Created, createOverHttp(aPending, pending, newCode()).status)
        // AWAITING_CONFIRMATION
        val awaiting = pid()
        val code = newCode()
        val linked = Party("dev-linked-na1")
        assertEquals(HttpStatusCode.Created, createOverHttp(aAwaiting, awaiting, code).status)
        assertEquals(HttpStatusCode.OK, activateOverHttp(awaiting, linked, aAwaiting, code).status)
        // REVOKED
        val revoked = enrollActive(aRevoked, Party("dev-linked-na2"))
        assertEquals(HttpStatusCode.OK, revokeOverHttp(revoked, aRevoked, PairingRole.ADMIN).status)
        // SUSPENDED
        val suspended = enrollActive(aSuspended, Party("dev-linked-na3"))
        inOneTransaction("UPDATE pairings SET status = 'SUSPENDED', updated_at = now() WHERE pairing_id = '$suspended'")
        // EXPIRED (a waiting pairing past its deadline, then touched by a status query)
        val expired = pid()
        assertEquals(HttpStatusCode.Created, createOverHttp(aExpired, expired, newCode()).status)
        clock.now = clock.now.plusSeconds(11 * 60L)
        assertEquals("EXPIRED", parse(statusOverHttp(expired, aExpired, PairingRole.ADMIN).bodyAsText())["status"]!!.jsonPrimitive.content)
        clock.now = clock.now.minusSeconds(11 * 60L)

        for ((label, idAndParty) in listOf(
            "pending" to (pending to aPending), "awaiting" to (awaiting to aAwaiting), "revoked" to (revoked to aRevoked),
            "suspended" to (suspended to aSuspended), "expired" to (expired to aExpired)
        )) {
            val r = issueFor(listOf(idAndParty))
            assertEquals(HttpStatusCode.Unauthorized, r.status, label)
            assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText(), label)
        }
        // an active pairing next to a non-active one: the whole request fails
        assertEquals(HttpStatusCode.Unauthorized, issueFor(listOf(activeOne to aActive, suspended to aSuspended)).status)
        assertEquals("0", sessions())
        assertEquals("0", grants())
    }

    @Test
    fun everyKindOfWrongProofIsTheSameUniform401() = withApp(deps()) {
        val linked = Party("dev-linked-w1")
        val pid = enrollActive(admin, linked)
        val other = enrollActive(Party(admin.id), Party("dev-linked-w2"))
        val stranger = Party("stranger-sess")
        val bodies = mutableListOf<Pair<String, String>>()

        var ch = sessionChallenge()
        bodies += "non-member" to sessionJson(stranger.id, ch, listOf(pid to sessionPop(pid, stranger, PairingRole.ADMIN, ch)))
        ch = sessionChallenge()
        bodies += "claims admin id, stranger key" to sessionJson(admin.id, ch, listOf(pid to sessionPop(pid, admin, PairingRole.ADMIN, ch, signer = stranger)))
        ch = sessionChallenge()
        bodies += "wrong role" to sessionJson(admin.id, ch, listOf(pid to sessionPop(pid, admin, PairingRole.LINKED, ch)))
        ch = sessionChallenge()
        bodies += "wrong purpose" to sessionJson(admin.id, ch, listOf(pid to sessionPop(pid, admin, PairingRole.ADMIN, ch, purpose = PopPurpose.PAIRING_STATUS)))
        ch = sessionChallenge()
        bodies += "proof for another pairing" to sessionJson(admin.id, ch, listOf(pid to sessionPop(pid, admin, PairingRole.ADMIN, ch, pairingForPreimage = other)))
        ch = sessionChallenge()
        bodies += "unknown pairing" to sessionJson(admin.id, ch, listOf("pairing-that-does-not-exist-1" to sessionPop("pairing-that-does-not-exist-1", admin, PairingRole.ADMIN, ch)))
        ch = sessionChallenge()
        bodies += "linked device with the admin role" to sessionJson(linked.id, ch, listOf(pid to sessionPop(pid, linked, PairingRole.ADMIN, ch)))

        // expired challenge: issued now, used after its 60 s are over
        ch = sessionChallenge()
        val expiredBody = sessionJson(admin.id, ch, listOf(pid to sessionPop(pid, admin, PairingRole.ADMIN, ch)))

        for ((label, body) in bodies) {
            val r = postJson("/v1/sessions", body)
            assertEquals(HttpStatusCode.Unauthorized, r.status, label)
            assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText(), label)
        }
        clock.now = clock.now.plusSeconds(61)
        val expired = postJson("/v1/sessions", expiredBody)
        assertEquals(HttpStatusCode.Unauthorized, expired.status)
        assertEquals(HttpRules.REJECTED_BODY, expired.bodyAsText())
        assertEquals("0", consumed(ch.id))
        assertEquals("0", sessions())
        assertEquals("0", grants())
    }

    @Test
    fun aWrongNonceDoesNotConsumeTheChallenge() = withApp(deps()) {
        val pid = enrollActive(admin, Party("dev-linked-n1"))
        val ch = sessionChallenge()
        val proofs = listOf(pid to sessionPop(pid, admin, PairingRole.ADMIN, ch))
        val r = postJson("/v1/sessions", sessionJson(admin.id, ch, proofs, nonce = ByteArray(32) { 7 }))
        assertEquals(HttpStatusCode.Unauthorized, r.status)
        assertEquals("0", consumed(ch.id))
        assertEquals(HttpStatusCode.Created, postJson("/v1/sessions", sessionJson(admin.id, ch, proofs)).status)
        assertEquals("1", consumed(ch.id))
    }

    @Test
    fun aChallengeCannotBeUsedTwice() = withApp(deps()) {
        val pid = enrollActive(admin, Party("dev-linked-r1"))
        val ch = sessionChallenge()
        val body = sessionJson(admin.id, ch, listOf(pid to sessionPop(pid, admin, PairingRole.ADMIN, ch)))
        assertEquals(HttpStatusCode.Created, postJson("/v1/sessions", body).status)
        assertEquals(HttpStatusCode.Unauthorized, postJson("/v1/sessions", body).status)
        assertEquals("1", sessions())
    }

    @Test
    fun aChallengeOfAnotherPurposeIsRefused() = withApp(deps()) {
        val pid = enrollActive(admin, Party("dev-linked-p1"))
        val ch = challenge(PopPurpose.PAIRING_STATUS, pid)
        val body = sessionJson(admin.id, ch, listOf(pid to sessionPop(pid, admin, PairingRole.ADMIN, ch)))
        assertEquals(HttpStatusCode.Unauthorized, postJson("/v1/sessions", body).status)
        assertEquals("0", sessions())
    }

    @Test
    fun aSessionChallengeCannotBeBoundToAPairing() = withApp(deps()) {
        val pid = enrollActive(admin, Party("dev-linked-q1"))
        val r = postJson("/v1/auth/challenges", "{\"purpose\":\"SESSION\",\"pairingId\":\"$pid\"}")
        assertEquals(HttpStatusCode.BadRequest, r.status)
        assertEquals(HttpStatusCode.OK, postJson("/v1/auth/challenges", "{\"purpose\":\"SESSION\"}").status)
    }

    @Test
    fun malformedRequestsAre400Or415WithoutTouchingTheDatabase() = withApp(deps()) {
        val ch = Challenge("challenge-id-1", ByteArray(32) { 1 }, 1L)
        val pid = "pairing-for-http-test-00001"
        val pop = ByteArray(64) { 2 }
        val before = connectCount.get()
        fun json(proofs: String, nonce: String = b64(ch.nonce), extra: String = "") =
            "{\"deviceId\":\"d1\",\"challengeId\":\"${ch.id}\",\"nonce\":\"$nonce\",\"proofs\":$proofs$extra}"
        val one = "{\"pairingId\":\"$pid\",\"pop\":\"${b64(pop)}\"}"
        val nine = (1..9).joinToString(",", "[", "]") { "{\"pairingId\":\"pairing-for-http-test-%05d\",\"pop\":\"${b64(pop)}\"}".format(it) }

        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/sessions", json("[]")).status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/sessions", json("[$one,$one]")).status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/sessions", json(nine)).status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/sessions", json("[$one]", nonce = "not base64!")).status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/sessions", json("[{\"pairingId\":\"$pid\",\"pop\":\"AAAA\"}]")).status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/sessions", json("[{\"pairingId\":\"short\",\"pop\":\"${b64(pop)}\"}]")).status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/sessions", json("[$one]", extra = ",\"extra\":1")).status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/sessions", "{}").status)
        assertEquals(HttpStatusCode.UnsupportedMediaType, postJson("/v1/sessions", json("[$one]"), type = null).status)
        assertEquals(before, connectCount.get(), "malformed requests must not open any database connection")
    }

    @Test
    fun eightProofsAreAccepted() = withApp(deps()) {
        val items = (1..8).map { i ->
            val a = Party(admin.id)
            enrollActive(a, Party("dev-linked-e$i")) to a
        }
        val r = issueFor(items)
        assertEquals(HttpStatusCode.Created, r.status)
        assertEquals("8", grants())
    }
}
