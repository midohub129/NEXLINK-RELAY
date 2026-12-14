package com.nexlink.relay.http

import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.PopPurpose
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.ApplicationTestBuilder
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

/** H3: POST /v1/pairings/{id}/revoke over HTTP with real signatures and PostgreSQL. */
class PairingRevokeHttpTest : HttpTestBase() {

    private class Flow(val pid: String, val admin: Party, val linked: Party, val code: ByteArray)

    private suspend fun ApplicationTestBuilder.pending(): Flow {
        val f = Flow(pid(), Party("admin-v"), Party("linked-v"), newCode())
        assertEquals(HttpStatusCode.Created, createOverHttp(f.admin, f.pid, f.code).status)
        return f
    }

    private suspend fun ApplicationTestBuilder.awaiting(): Flow {
        val f = pending()
        assertEquals(HttpStatusCode.OK, activateOverHttp(f.pid, f.linked, f.admin, f.code).status)
        return f
    }

    private suspend fun ApplicationTestBuilder.active(): Flow {
        val f = awaiting()
        assertEquals(HttpStatusCode.OK, confirmOverHttp(f.pid, f.admin, f.linked.fp).status)
        return f
    }

    private fun advance(seconds: Long) {
        clock.now = clock.now.plusSeconds(seconds)
    }

    private fun auditCount(pid: String, event: String) =
        scalar("SELECT count(*) FROM audit_events WHERE pairing_id='$pid' AND event='$event'")

    private fun assertFullyRevoked(pid: String, by: String) {
        assertEquals("REVOKED", pairingStatus(pid))
        assertEquals(by, scalar("SELECT revoked_by_role FROM pairings WHERE pairing_id='$pid'"))
        assertEquals("true", scalar("SELECT (expires_at IS NULL AND revoked_at IS NOT NULL)::text FROM pairings WHERE pairing_id='$pid'"))
        assertEquals("0", scalar("SELECT count(*) FROM pairing_keys WHERE pairing_id='$pid' AND status='ACTIVE'"))
        assertEquals("0", scalar("SELECT count(*) FROM enrollment_codes WHERE pairing_id='$pid' AND consumed_at IS NULL AND superseded_at IS NULL AND invalidated_at IS NULL"))
        assertEquals("1", auditCount(pid, "PAIRING_REVOKED"))
    }

    private fun snapshot(): String = scalar(
        "SELECT (SELECT count(*) FROM audit_events) || '/' || " +
            "coalesce((SELECT string_agg(pairing_id || status || coalesce(expires_at::text, '-'), ',' ORDER BY pairing_id) FROM pairings), '') || '/' || " +
            "coalesce((SELECT string_agg(status, ',' ORDER BY id) FROM pairing_keys), '') || '/' || " +
            "coalesce((SELECT string_agg(coalesce(consumed_at::text, '-') || coalesce(invalidated_at::text, '-') || failed_attempts, ',' ORDER BY id) FROM enrollment_codes), '')"
    )!!

    // ---- who may revoke, and what changes -----------------------------------------------------------------

    @Test
    fun theAdminRevokesInEveryLiveState() = withApp(deps()) {
        val a = pending()
        val r = revokeOverHttp(a.pid, a.admin, PairingRole.ADMIN)
        assertEquals(HttpStatusCode.OK, r.status)
        assertEquals("{\"status\":\"REVOKED\"}", r.bodyAsText())
        assertFullyRevoked(a.pid, "ADMIN")

        val b = awaiting()
        assertEquals(HttpStatusCode.OK, revokeOverHttp(b.pid, b.admin, PairingRole.ADMIN).status)
        assertFullyRevoked(b.pid, "ADMIN")

        val c = active()
        assertEquals(HttpStatusCode.OK, revokeOverHttp(c.pid, c.admin, PairingRole.ADMIN).status)
        assertFullyRevoked(c.pid, "ADMIN")

        val d = active()
        inOneTransaction("UPDATE pairings SET status = 'SUSPENDED', updated_at = now() WHERE pairing_id = '${d.pid}'")
        assertEquals(HttpStatusCode.OK, revokeOverHttp(d.pid, d.admin, PairingRole.ADMIN).status)
        assertFullyRevoked(d.pid, "ADMIN")
    }

    @Test
    fun theLinkedDeviceRevokesWhileAwaitingAndWhenActive() = withApp(deps()) {
        val a = awaiting()
        assertEquals(HttpStatusCode.OK, revokeOverHttp(a.pid, a.linked, PairingRole.LINKED).status)
        assertFullyRevoked(a.pid, "LINKED")
        val b = active()
        assertEquals(HttpStatusCode.OK, revokeOverHttp(b.pid, b.linked, PairingRole.LINKED).status)
        assertFullyRevoked(b.pid, "LINKED")
    }

    @Test
    fun afterTheRevocationNothingProtectedSucceedsAndOnlyTheFinalStateCanBeRead() = withApp(deps()) {
        val f = active()
        assertEquals(HttpStatusCode.OK, revokeOverHttp(f.pid, f.admin, PairingRole.ADMIN).status)
        val before = snapshot()

        assertEquals(HttpStatusCode.Unauthorized, confirmOverHttp(f.pid, f.admin, f.linked.fp).status)
        assertEquals(HttpStatusCode.Unauthorized, activateOverHttp(f.pid, Party("late-v"), f.admin, f.code).status)
        assertEquals(HttpStatusCode.Unauthorized, createOverHttp(f.admin, f.pid, f.code).status)
        assertEquals(before, snapshot())

        // both members may still read the final state, a stranger may not
        for ((who, role) in listOf(f.admin to PairingRole.ADMIN, f.linked to PairingRole.LINKED)) {
            val s = statusOverHttp(f.pid, who, role)
            assertEquals(HttpStatusCode.OK, s.status)
            assertEquals("REVOKED", parse(s.bodyAsText())["status"]!!.jsonPrimitive.content)
        }
        assertEquals(HttpStatusCode.Unauthorized, statusOverHttp(f.pid, Party("stranger-v"), PairingRole.ADMIN).status)
    }

    // ---- challenges issued before the revocation (condition 1) --------------------------------------------

    @Test
    fun anActivateChallengeIssuedBeforeTheRevocationIsRefusedAfterIt() = withApp(deps()) {
        val f = pending()
        val old = challenge(PopPurpose.PAIRING_ACTIVATE, f.pid)
        assertEquals(HttpStatusCode.OK, revokeOverHttp(f.pid, f.admin, PairingRole.ADMIN).status)
        val before = snapshot()
        val r = postJson("/v1/pairings/${f.pid}/activate", activateJson(f.pid, f.linked, f.admin, f.code, old))
        assertEquals(HttpStatusCode.Unauthorized, r.status)
        assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText())
        assertEquals("REVOKED", pairingStatus(f.pid))
        assertEquals("0", scalar("SELECT count(*) FROM pairing_members WHERE pairing_id='${f.pid}' AND role='LINKED'"))
        assertEquals(before, snapshot())
    }

    @Test
    fun aConfirmChallengeIssuedBeforeTheRevocationIsRefusedAfterIt() = withApp(deps()) {
        val f = awaiting()
        val old = challenge(PopPurpose.PAIRING_CONFIRM, f.pid)
        assertEquals(HttpStatusCode.OK, revokeOverHttp(f.pid, f.linked, PairingRole.LINKED).status)
        val before = snapshot()
        val r = postJson("/v1/pairings/${f.pid}/confirm", confirmJson(f.pid, f.admin, f.linked.fp, old))
        assertEquals(HttpStatusCode.Unauthorized, r.status)
        assertEquals("REVOKED", pairingStatus(f.pid))
        assertEquals(before, snapshot())
    }

    // ---- single use and idempotence (condition 2) --------------------------------------------------------

    @Test
    fun aConsumedRevokeChallengeIsRefusedAndTheAuditEventIsNotRepeated() = withApp(deps()) {
        val f = active()
        val ch = challenge(PopPurpose.PAIRING_REVOKE, f.pid)
        val body = revokeJson(f.pid, f.admin, PairingRole.ADMIN, ch)
        assertEquals(HttpStatusCode.OK, postJson("/v1/pairings/${f.pid}/revoke", body).status)
        assertEquals("1", auditCount(f.pid, "PAIRING_REVOKED"))
        val again = postJson("/v1/pairings/${f.pid}/revoke", body)
        assertEquals(HttpStatusCode.Unauthorized, again.status)
        assertEquals(HttpRules.REJECTED_BODY, again.bodyAsText())
        assertEquals("1", auditCount(f.pid, "PAIRING_REVOKED"))
    }

    @Test
    fun aRepeatWithAFreshChallengeIsAnsweredAgainWithoutANewAuditEvent() = withApp(deps()) {
        val f = active()
        assertEquals(HttpStatusCode.OK, revokeOverHttp(f.pid, f.admin, PairingRole.ADMIN).status)
        // the same member with its now revoked key (a lost response), then the other member
        assertEquals(HttpStatusCode.OK, revokeOverHttp(f.pid, f.admin, PairingRole.ADMIN).status)
        assertEquals(HttpStatusCode.OK, revokeOverHttp(f.pid, f.linked, PairingRole.LINKED).status)
        assertEquals("1", auditCount(f.pid, "PAIRING_REVOKED"))
        assertEquals("ADMIN", scalar("SELECT revoked_by_role FROM pairings WHERE pairing_id='${f.pid}'"))
        // a stranger still gets nothing
        assertEquals(HttpStatusCode.Unauthorized, revokeOverHttp(f.pid, Party("stranger-v2"), PairingRole.ADMIN).status)
    }

    @Test
    fun anExpiredPairingCannotBeRevoked() = withApp(deps()) {
        val f = pending()
        advance(11 * 60)
        assertEquals(HttpStatusCode.Unauthorized, revokeOverHttp(f.pid, f.admin, PairingRole.ADMIN).status)
        assertEquals("EXPIRED", pairingStatus(f.pid))
        assertEquals("0", auditCount(f.pid, "PAIRING_REVOKED"))
    }

    // ---- uniform rejection and no side effects -------------------------------------------------------------

    @Test
    fun everyRejectionIsTheSame401AndChangesNothing() = withApp(deps()) {
        val p = awaiting()
        val other = pending()
        val stranger = Party("stranger-v3")
        val path = "/v1/pairings/${p.pid}/revoke"
        val before = snapshot()
        val rejected = mutableListOf<Pair<String, HttpResponse>>()

        rejected += "stranger" to postJson(path, revokeJson(p.pid, stranger, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_REVOKE, p.pid)))
        rejected += "claims admin id" to postJson(
            path, revokeJson(p.pid, stranger, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_REVOKE, p.pid), deviceId = p.admin.id)
        )
        rejected += "wrong signer" to postJson(
            path, revokeJson(p.pid, p.admin, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_REVOKE, p.pid), signer = p.linked)
        )
        rejected += "status challenge" to postJson(path, revokeJson(p.pid, p.admin, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_STATUS, p.pid)))
        rejected += "other pairing challenge" to postJson(
            path, revokeJson(p.pid, p.admin, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_REVOKE, other.pid))
        )
        rejected += "wrong role" to postJson(path, revokeJson(p.pid, p.admin, PairingRole.LINKED, challenge(PopPurpose.PAIRING_REVOKE, p.pid)))
        val unknown = "unknown-pairing-for-revoke-0001"
        rejected += "unknown pairing" to postJson(
            "/v1/pairings/$unknown/revoke", revokeJson(unknown, p.admin, PairingRole.ADMIN, challenge(PopPurpose.PAIRING_REVOKE, unknown))
        )
        val old = challenge(PopPurpose.PAIRING_REVOKE, p.pid)
        advance(61)
        rejected += "expired challenge" to postJson(path, revokeJson(p.pid, p.admin, PairingRole.ADMIN, old))

        for ((name, r) in rejected) {
            assertEquals(HttpStatusCode.Unauthorized, r.status, name)
            assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText(), name)
            assertNull(r.headers[HttpHeaders.RetryAfter], name)
        }
        assertEquals("AWAITING_CONFIRMATION", pairingStatus(p.pid))
        assertEquals("0", auditCount(p.pid, "PAIRING_REVOKED"))
        // only the consumed nonces differ; the pairings, keys and codes are as before
        val strip = { s: String -> s.substringAfter('/') }
        assertEquals(strip(before), strip(snapshot()))
    }

    @Test
    fun aBadProofChangesNothingButTheConsumedChallengeAndAnInvalidChallengeNothingAtAll() = withApp(deps()) {
        val p = active()
        val path = "/v1/pairings/${p.pid}/revoke"
        val before = snapshot()
        val ch = challenge(PopPurpose.PAIRING_REVOKE, p.pid)
        assertEquals(HttpStatusCode.Unauthorized, postJson(path, revokeJson(p.pid, p.admin, PairingRole.ADMIN, ch, signer = Party("forger-v"))).status)
        assertEquals(before, snapshot())
        assertEquals("true", scalar("SELECT (consumed_at IS NOT NULL)::text FROM auth_challenges WHERE id='${ch.id}'"))

        val ch2 = challenge(PopPurpose.PAIRING_REVOKE, p.pid)
        val wrongNonce = Challenge(ch2.id, ByteArray(32) { 7 }, ch2.expiresAtMillis)
        assertEquals(HttpStatusCode.Unauthorized, postJson(path, revokeJson(p.pid, p.admin, PairingRole.ADMIN, wrongNonce)).status)
        assertEquals("false", scalar("SELECT (consumed_at IS NOT NULL)::text FROM auth_challenges WHERE id='${ch2.id}'"))
        assertEquals("ACTIVE", pairingStatus(p.pid))
        // the real nonce still works
        assertEquals(HttpStatusCode.OK, postJson(path, revokeJson(p.pid, p.admin, PairingRole.ADMIN, ch2)).status)
    }

    @Test
    fun malformedRevokeRequestsAreRefusedBeforeAnythingAndKeepTheChallenge() = withApp(deps()) {
        val p = pending()
        val path = "/v1/pairings/${p.pid}/revoke"
        val ch = challenge(PopPurpose.PAIRING_REVOKE, p.pid)
        val good = revokeJson(p.pid, p.admin, PairingRole.ADMIN, ch)
        for (body in listOf("{}", "not json", good.dropLast(1) + ",\"reason\":\"x\"}", good.replace("\"nonce\":\"", "\"nonce\":\" "))) {
            assertEquals(HttpStatusCode.BadRequest, postJson(path, body).status, body)
        }
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/pairings/short/revoke", good).status)
        assertEquals(HttpStatusCode.UnsupportedMediaType, postJson(path, good, type = ContentType.Text.Plain).status)
        assertEquals("false", scalar("SELECT (consumed_at IS NOT NULL)::text FROM auth_challenges WHERE id='${ch.id}'"))
        assertEquals(HttpStatusCode.OK, postJson(path, good).status)
    }

    // ---- the revoked key cannot be used for anything protected (condition 5) -------------------------------

    @Test
    fun theRevokedKeysCannotBeUsedForAnyProtectedOperation() = withApp(deps()) {
        val f = active()
        assertEquals(HttpStatusCode.OK, revokeOverHttp(f.pid, f.admin, PairingRole.ADMIN).status)
        assertEquals("0", scalar("SELECT count(*) FROM pairing_keys WHERE pairing_id='${f.pid}' AND status='ACTIVE'"))

        // the admin's revoked key cannot create a new pairing (a revoked key never enrols again) ...
        assertEquals(HttpStatusCode.Unauthorized, createOverHttp(f.admin, pid(), newCode()).status)
        // ... nor act in another live pairing it is not a member of
        val live = Flow(pid(), Party("admin-live"), Party("linked-live"), newCode())
        assertEquals(HttpStatusCode.Created, createOverHttp(live.admin, live.pid, live.code).status)
        assertEquals(HttpStatusCode.Unauthorized, statusOverHttp(live.pid, f.admin, PairingRole.ADMIN).status)
        assertEquals(HttpStatusCode.Unauthorized, revokeOverHttp(live.pid, f.admin, PairingRole.ADMIN).status)
        // the linked device's revoked key cannot enrol into that pairing either
        assertEquals(HttpStatusCode.Unauthorized, activateOverHttp(live.pid, f.linked, live.admin, live.code).status)
        // and on its own pairing it can neither confirm nor activate again
        assertEquals(HttpStatusCode.Unauthorized, confirmOverHttp(f.pid, f.admin, f.linked.fp).status)
        assertEquals("PENDING", pairingStatus(live.pid))
        assertEquals("REVOKED", pairingStatus(f.pid))
    }
}
