package com.nexlink.relay.http

import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.PopPurpose
import com.nexlink.relay.pairing.PublicKeyMaterial
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.ApplicationTestBuilder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Base64

/** H2: POST /v1/pairings/{id}/status over HTTP with real signatures and PostgreSQL. */
class PairingStatusHttpTest : HttpTestBase() {

    private class Pair3(val pid: String, val admin: Party, val linked: Party, val code: ByteArray)

    private suspend fun ApplicationTestBuilder.pending(): Pair3 {
        val p = Pair3(pid(), Party("admin-s"), Party("linked-s"), newCode())
        assertEquals(HttpStatusCode.Created, createOverHttp(p.admin, p.pid, p.code).status)
        return p
    }

    private suspend fun ApplicationTestBuilder.awaiting(): Pair3 {
        val p = pending()
        assertEquals(HttpStatusCode.OK, activateOverHttp(p.pid, p.linked, p.admin, p.code).status)
        return p
    }

    private suspend fun ApplicationTestBuilder.active(): Pair3 {
        val p = awaiting()
        assertEquals(HttpStatusCode.OK, confirmOverHttp(p.pid, p.admin, p.linked.fp).status)
        return p
    }

    private suspend fun obj(r: HttpResponse): JsonObject = parse(r.bodyAsText())

    private fun advance(seconds: Long) {
        clock.now = clock.now.plusSeconds(seconds)
    }

    private fun snapshot(): String = scalar(
        "SELECT (SELECT count(*) FROM audit_events) || '/' || " +
            "coalesce((SELECT string_agg(pairing_id || status || coalesce(expires_at::text, '-'), ',' ORDER BY pairing_id) FROM pairings), '') || '/' || " +
            "coalesce((SELECT string_agg(status, ',' ORDER BY id) FROM pairing_keys), '') || '/' || " +
            "(SELECT count(*) FROM pairing_members) || '/' || " +
            "coalesce((SELECT string_agg(coalesce(consumed_at::text, '-') || failed_attempts, ',' ORDER BY id) FROM enrollment_codes), '')"
    )!!

    /** One transaction: the deferred cross-table invariants are checked at commit, not between statements. */
    private fun inOneTransaction(vararg sql: String) {
        connectAs(user, password).use { c ->
            c.autoCommit = false
            c.createStatement().use { st -> sql.forEach { st.execute(it) } }
            c.commit()
        }
    }

    // ---- challenges for PAIRING_STATUS ------------------------------------------------------------

    @Test
    fun statusChallengesAreIssuedForLiveAndForFinishedPairings() = withApp(deps()) {
        val p = pending()
        challenge(PopPurpose.PAIRING_STATUS, p.pid)
        advance(11 * 60)
        // the pairing is now past its deadline but the challenge for the final-state query is still issued
        challenge(PopPurpose.PAIRING_STATUS, p.pid)
        // a status challenge without a pairing is a malformed request
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_STATUS\"}").status)
    }

    // ---- who sees what ------------------------------------------------------------------------------

    @Test
    fun adminSeesPendingWithDeadlineAndNothingElse() = withApp(deps()) {
        val p = pending()
        val r = statusOverHttp(p.pid, p.admin, PairingRole.ADMIN)
        assertEquals(HttpStatusCode.OK, r.status)
        assertEquals("no-store", r.headers[HttpHeaders.CacheControl])
        val o = obj(r)
        assertEquals(setOf("status", "expiresAtMillis"), o.keys)
        assertEquals("PENDING", o["status"]!!.jsonPrimitive.content)
        assertEquals(clock.instant().plusSeconds(600).toEpochMilli(), o["expiresAtMillis"]!!.jsonPrimitive.content.toLong())
    }

    @Test
    fun adminSeesTheLinkedKeyOnlyWhileAwaitingConfirmation() = withApp(deps()) {
        val p = awaiting()
        val o = obj(statusOverHttp(p.pid, p.admin, PairingRole.ADMIN).also { assertEquals(HttpStatusCode.OK, it.status) })
        assertEquals("AWAITING_CONFIRMATION", o["status"]!!.jsonPrimitive.content)
        assertEquals(p.linked.id, o["linkedDeviceId"]!!.jsonPrimitive.content)
        val keyset = Base64.getDecoder().decode(o["linkedSigningKeyset"]!!.jsonPrimitive.content)
        assertTrue(keyset.contentEquals(p.linked.keyset))
        assertTrue(PublicKeyMaterial.fromTinkKeyset(keyset).fingerprint.contentEquals(p.linked.fp))
        assertTrue(o.containsKey("expiresAtMillis"))

        assertEquals(HttpStatusCode.OK, confirmOverHttp(p.pid, p.admin, p.linked.fp).status)
        val after = obj(statusOverHttp(p.pid, p.admin, PairingRole.ADMIN))
        assertEquals(setOf("status"), after.keys)
        assertEquals("ACTIVE", after["status"]!!.jsonPrimitive.content)
    }

    @Test
    fun linkedNeverSeesAnyKeyAndActiveHasNoDeadline() = withApp(deps()) {
        val p = awaiting()
        val o = obj(statusOverHttp(p.pid, p.linked, PairingRole.LINKED))
        assertEquals(setOf("status", "expiresAtMillis"), o.keys)
        assertEquals("AWAITING_CONFIRMATION", o["status"]!!.jsonPrimitive.content)
        assertEquals(HttpStatusCode.OK, confirmOverHttp(p.pid, p.admin, p.linked.fp).status)
        val done = obj(statusOverHttp(p.pid, p.linked, PairingRole.LINKED))
        assertEquals(setOf("status"), done.keys)
        assertEquals("ACTIVE", done["status"]!!.jsonPrimitive.content)
    }

    @Test
    fun aSuspendedPairingShowsOnlyItsStatusToAMemberWithAnActiveKey() = withApp(deps()) {
        val p = active()
        inOneTransaction("UPDATE pairings SET status = 'SUSPENDED', updated_at = now() WHERE pairing_id = '${p.pid}'")
        val o = obj(statusOverHttp(p.pid, p.admin, PairingRole.ADMIN))
        assertEquals(setOf("status"), o.keys)
        assertEquals("SUSPENDED", o["status"]!!.jsonPrimitive.content)
    }

    // ---- uniform rejection ------------------------------------------------------------------------------

    @Test
    fun everyRejectionIsTheSame401() = withApp(deps()) {
        val p = awaiting()
        val other = pending()
        val stranger = Party("stranger-s")
        val rejected = mutableListOf<Pair<String, HttpResponse>>()
        val path = "/v1/pairings/${p.pid}/status"

        // a. a stranger with its own key and own id
        rejected += "stranger" to postJson(path, statusJson(p.pid, stranger, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_STATUS, p.pid)))
        // b. a stranger claiming the admin's id
        rejected += "claims admin id" to postJson(
            path, statusJson(p.pid, stranger, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_STATUS, p.pid), deviceId = p.admin.id)
        )
        // c. the admin's id signed by the linked key
        rejected += "wrong signer" to postJson(
            path, statusJson(p.pid, p.admin, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_STATUS, p.pid), signer = p.linked)
        )
        // d. a challenge issued for another purpose
        rejected += "other purpose" to postJson(
            path, statusJson(p.pid, p.admin, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_CONFIRM, p.pid))
        )
        // e. a challenge issued for another pairing
        rejected += "other pairing challenge" to postJson(
            path, statusJson(p.pid, p.admin, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_STATUS, other.pid))
        )
        // f. the proof is made for the other role
        rejected += "wrong role" to postJson(
            path, statusJson(p.pid, p.admin, PairingRole.LINKED, challenge(PopPurpose.PAIRING_STATUS, p.pid))
        )
        // g. an unknown pairing (the decoy challenge is not in the database)
        val unknown = "unknown-pairing-for-status-0001"
        rejected += "unknown pairing" to postJson(
            "/v1/pairings/$unknown/status", statusJson(unknown, p.admin, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_STATUS, unknown))
        )
        // h. an expired challenge
        val old = challenge(PopPurpose.PAIRING_STATUS, p.pid)
        advance(61)
        rejected += "expired challenge" to postJson(path, statusJson(p.pid, p.admin, PairingRole.ADMIN, old))
        // i. a replayed challenge
        val fresh = challenge(PopPurpose.PAIRING_STATUS, p.pid)
        val body = statusJson(p.pid, p.admin, PairingRole.ADMIN, fresh)
        assertEquals(HttpStatusCode.OK, postJson(path, body).status)
        rejected += "replay" to postJson(path, body)

        for ((name, r) in rejected) {
            assertEquals(HttpStatusCode.Unauthorized, r.status, name)
            assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText(), name)
            assertNull(r.headers[HttpHeaders.CacheControl], name)
            assertNull(r.headers[HttpHeaders.RetryAfter], name)
        }
    }

    @Test
    fun malformedStatusRequestsAreRefusedBeforeAnything() = withApp(deps()) {
        val p = pending()
        val path = "/v1/pairings/${p.pid}/status"
        val ch = challenge(PopPurpose.PAIRING_STATUS, p.pid)
        val good = statusJson(p.pid, p.admin, PairingRole.ADMIN, ch)
        for (body in listOf("{}", "not json", good.dropLast(1) + ",\"extra\":1}", good.replace("\"nonce\":\"", "\"nonce\":\" "))) {
            assertEquals(HttpStatusCode.BadRequest, postJson(path, body).status, body)
        }
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/pairings/short/status", good).status)
        assertEquals(HttpStatusCode.UnsupportedMediaType, postJson(path, good, type = io.ktor.http.ContentType.Text.Plain).status)
        // none of them consumed the challenge
        assertEquals(HttpStatusCode.OK, postJson(path, good).status)
    }

    // ---- final state of an expired pairing ------------------------------------------------------------

    @Test
    fun anExpiredPairingShowsItsFinalStateToItsMembersWithoutRestoringAnything() = withApp(deps()) {
        val p = awaiting()
        advance(11 * 60)
        val admin = obj(statusOverHttp(p.pid, p.admin, PairingRole.ADMIN))
        assertEquals(setOf("status"), admin.keys)
        assertEquals("EXPIRED", admin["status"]!!.jsonPrimitive.content)
        assertEquals("EXPIRED", pairingStatus(p.pid))
        assertEquals("0", scalar("SELECT count(*) FROM pairing_keys WHERE pairing_id='${p.pid}' AND status='ACTIVE'"))

        // the revoked keys still read the final state, from both sides, again and again
        assertEquals("EXPIRED", obj(statusOverHttp(p.pid, p.linked, PairingRole.LINKED))["status"]!!.jsonPrimitive.content)
        assertEquals("EXPIRED", obj(statusOverHttp(p.pid, p.admin, PairingRole.ADMIN))["status"]!!.jsonPrimitive.content)

        // but they cannot do anything else
        assertEquals(HttpStatusCode.Unauthorized, confirmOverHttp(p.pid, p.admin, p.linked.fp).status)
        assertEquals(HttpStatusCode.Unauthorized, activateOverHttp(p.pid, Party("late"), p.admin, p.code).status)
        assertEquals("EXPIRED", pairingStatus(p.pid))
        // a stranger still learns nothing
        assertEquals(HttpStatusCode.Unauthorized, statusOverHttp(p.pid, Party("stranger-late"), PairingRole.ADMIN).status)
    }

    @Test
    fun aRevokedPairingShowsItsFinalStateOnlyToAMemberWithARevokedKey() = withApp(deps()) {
        val p = active()
        inOneTransaction(
            "UPDATE pairings SET status = 'REVOKED', revoked_at = now(), revoked_by_role = 'ADMIN', updated_at = now() WHERE pairing_id = '${p.pid}'",
            "UPDATE pairing_keys SET status = 'REVOKED', revoked_at = now() WHERE pairing_id = '${p.pid}'"
        )
        val o = obj(statusOverHttp(p.pid, p.linked, PairingRole.LINKED))
        assertEquals(setOf("status"), o.keys)
        assertEquals("REVOKED", o["status"]!!.jsonPrimitive.content)
        assertEquals(HttpStatusCode.Unauthorized, statusOverHttp(p.pid, Party("stranger-r"), PairingRole.ADMIN).status)
    }

    @Test
    fun aNonActiveKeyIsNotAcceptedUnlessThePairingIsFinal() = withApp(deps()) {
        val p = active()
        inOneTransaction(
            "UPDATE pairings SET status = 'SUSPENDED', updated_at = now() WHERE pairing_id = '${p.pid}'",
            "UPDATE pairing_keys SET status = 'SUPERSEDED', revoked_at = now() WHERE pairing_id = '${p.pid}' AND role = 'LINKED'"
        )
        // not a final state: a key that is no longer active reads nothing, the other side still does
        assertEquals(HttpStatusCode.Unauthorized, statusOverHttp(p.pid, p.linked, PairingRole.LINKED).status)
        assertEquals("SUSPENDED", obj(statusOverHttp(p.pid, p.admin, PairingRole.ADMIN))["status"]!!.jsonPrimitive.content)
    }

    // ---- no unintended changes ----------------------------------------------------------------------------

    @Test
    fun aFailedProofChangesNothingButTheConsumedChallenge() = withApp(deps()) {
        val p = awaiting()
        val path = "/v1/pairings/${p.pid}/status"
        val before = snapshot()
        val ch = challenge(PopPurpose.PAIRING_STATUS, p.pid)
        assertEquals(HttpStatusCode.Unauthorized, postJson(path, statusJson(p.pid, p.admin, PairingRole.ADMIN, ch, signer = Party("forger"))).status)
        assertEquals(before, snapshot())
        assertEquals("true", scalar("SELECT (consumed_at IS NOT NULL)::text FROM auth_challenges WHERE id='${ch.id}'"))
    }

    @Test
    fun anInvalidChallengeChangesNothingAtAll() = withApp(deps()) {
        val p = awaiting()
        val path = "/v1/pairings/${p.pid}/status"
        val ch = challenge(PopPurpose.PAIRING_STATUS, p.pid)
        val before = snapshot()
        val wrongNonce = Challenge(ch.id, ByteArray(32) { 9 }, ch.expiresAtMillis)
        assertEquals(HttpStatusCode.Unauthorized, postJson(path, statusJson(p.pid, p.admin, PairingRole.ADMIN, wrongNonce)).status)
        assertEquals(before, snapshot())
        assertEquals("false", scalar("SELECT (consumed_at IS NOT NULL)::text FROM auth_challenges WHERE id='${ch.id}'"))
        // the real nonce still works afterwards
        assertEquals(HttpStatusCode.OK, postJson(path, statusJson(p.pid, p.admin, PairingRole.ADMIN, ch)).status)
        assertEquals("0", scalar("SELECT count(*) FROM audit_events WHERE event NOT IN ('PAIRING_CREATED','CODE_ISSUED','CODE_CONSUMED','PAIRING_ACTIVATED')"))
    }
}
