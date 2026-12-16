package com.nexlink.relay.http

import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.session.PairingSessions
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.security.SecureRandom
import java.sql.SQLException
import java.time.Duration

/** H4: GET /v1/pairings/{id}/access and the per-request authorisation rules; revocation cuts the grant at once. */
class SessionAuthorizeHttpTest : HttpTestBase() {

    private val admin = Party("dev-admin-auth")
    private val linked = Party("dev-linked-auth")

    private suspend fun io.ktor.server.testing.ApplicationTestBuilder.adminToken(pid: String): String {
        val r = issueSession(admin, listOf(pid to PairingRole.ADMIN))
        check(r.status == HttpStatusCode.Created) { "issue failed: ${r.status}" }
        return tokenOf(r.bodyAsText())
    }

    private suspend fun io.ktor.server.testing.ApplicationTestBuilder.issueFor(parties: List<Pair<String, Party>>): io.ktor.client.statement.HttpResponse {
        val ch = sessionChallenge()
        return postJson(
            "/v1/sessions",
            sessionJson(parties.first().second.id, ch, parties.map { (id, p) -> id to sessionPop(id, p, PairingRole.ADMIN, ch) })
        )
    }

    private suspend fun io.ktor.client.statement.HttpResponse.assertUniform401(label: String) {
        assertEquals(HttpStatusCode.Unauthorized, status, label)
        assertEquals(HttpRules.REJECTED_BODY, bodyAsText(), label)
    }

    @Test
    fun theRoleComesFromTheMembershipNotFromTheClient() = withApp(deps()) {
        val pid = enrollActive(admin, linked)
        val adminToken = adminToken(pid)
        val linkedToken = tokenOf(issueSession(linked, listOf(pid to PairingRole.LINKED)).bodyAsText())

        val a = access(pid, adminToken, admin.id)
        assertEquals(HttpStatusCode.OK, a.status)
        assertEquals("no-store", a.headers[HttpHeaders.CacheControl])
        val ao = parse(a.bodyAsText())
        assertEquals(setOf("role"), ao.keys)
        assertEquals("ADMIN", ao["role"]!!.jsonPrimitive.content)

        val l = access(pid, linkedToken, linked.id)
        assertEquals(HttpStatusCode.OK, l.status)
        assertEquals("LINKED", parse(l.bodyAsText())["role"]!!.jsonPrimitive.content)
    }

    @Test
    fun everyAuthenticationFailureIsTheSameUniform401() = withApp(deps()) {
        val pid = enrollActive(admin, linked)
        val second = enrollActive(Party(admin.id), Party("dev-linked-auth-2"))
        val token = adminToken(pid) // grant for the first pairing only

        access(pid, null, admin.id).assertUniform401("no Authorization header")
        access(pid, token, admin.id, authorization = "Basic $token").assertUniform401("wrong scheme")
        access(pid, token, admin.id, authorization = "Bearer").assertUniform401("no token")
        access(pid, token, admin.id, authorization = "Bearer ").assertUniform401("blank token")
        access(pid, token, admin.id, authorization = "Bearer $token extra").assertUniform401("whitespace in token")
        access(pid, token, admin.id, authorization = "Bearer " + "a".repeat(129)).assertUniform401("token too long")
        access(pid, "x".repeat(43), admin.id).assertUniform401("unknown token")
        access(pid, token, null).assertUniform401("no device header")
        access(pid, token, linked.id).assertUniform401("another device id")
        access(pid, token, "bad id!").assertUniform401("malformed device id")
        access(second, token, admin.id).assertUniform401("a pairing the session has no grant for")
        access("pairing-that-does-not-exist-1", token, admin.id).assertUniform401("unknown pairing")
        assertEquals(HttpStatusCode.OK, access(pid, token, admin.id).status)
    }

    @Test
    fun anInvalidPairingIdInThePathIs400() = withApp(deps()) {
        assertEquals(HttpStatusCode.BadRequest, access("short", "t".repeat(43), admin.id).status)
    }

    @Test
    fun anExpiredSessionIsRefusedAtOnce() = withApp(deps()) {
        val pid = enrollActive(admin, linked)
        val token = adminToken(pid)
        assertEquals(HttpStatusCode.OK, access(pid, token, admin.id).status)
        update("UPDATE device_sessions SET issued_at = now() - interval '20 minutes', expires_at = now() - interval '5 minutes'")
        access(pid, token, admin.id).assertUniform401("expired by back-dating")
    }

    @Test
    fun aRealShortLivedSessionExpiresByItself() {
        val short = PairingSessions({ connect() }, server, clock, SecureRandom(), ttl = Duration.ofSeconds(3))
        withApp(deps(sessions = short)) {
            val pid = enrollActive(admin, linked)
            val token = adminToken(pid)
            assertEquals(HttpStatusCode.OK, access(pid, token, admin.id).status)
            Thread.sleep(3_500)
            access(pid, token, admin.id).assertUniform401("after its ttl")
        }
    }

    @Test
    fun aRevokedSessionIsRefused() = withApp(deps()) {
        val pid = enrollActive(admin, linked)
        val token = adminToken(pid)
        update("UPDATE device_sessions SET revoked_at = now()")
        access(pid, token, admin.id).assertUniform401("session revoked")
    }

    @Test
    fun theDatabaseNeverKeepsAGrantOnAPairingOrKeyThatStoppedBeingActive() = withApp(deps()) {
        val pid = enrollActive(admin, linked)
        val token = adminToken(pid)
        assertThrows(SQLException::class.java) {
            inOneTransaction("UPDATE pairings SET status = 'SUSPENDED', updated_at = now() WHERE pairing_id = '$pid'")
        }
        assertThrows(SQLException::class.java) {
            inOneTransaction("UPDATE pairing_keys SET status = 'SUPERSEDED', revoked_at = now() WHERE pairing_id = '$pid' AND role = 'ADMIN'")
        }
        assertEquals(HttpStatusCode.OK, access(pid, token, admin.id).status)
        // taking the grant away in the same transaction is what a suspension has to do; the token then gets nothing
        inOneTransaction(
            "DELETE FROM session_pairings WHERE pairing_id = '$pid'",
            "UPDATE pairings SET status = 'SUSPENDED', updated_at = now() WHERE pairing_id = '$pid'"
        )
        access(pid, token, admin.id).assertUniform401("grant removed and pairing suspended")
    }

    // ---- revocation (H3) cuts the grant immediately -------------------------------------------------------

    @Test
    fun revokingOnePairingStopsItsAccessAtOnceAndLeavesTheOtherUntouched() = withApp(deps()) {
        val adminA = Party(admin.id)
        val adminB = Party(admin.id)
        val a = enrollActive(adminA, Party("dev-linked-rev-a"))
        val b = enrollActive(adminB, Party("dev-linked-rev-b"))
        val r = issueFor(listOf(a to adminA, b to adminB))
        assertEquals(HttpStatusCode.Created, r.status)
        val token = tokenOf(r.bodyAsText())
        assertEquals(HttpStatusCode.OK, access(a, token, admin.id).status)
        assertEquals(HttpStatusCode.OK, access(b, token, admin.id).status)

        assertEquals(HttpStatusCode.OK, revokeOverHttp(a, adminA, PairingRole.ADMIN).status)

        access(a, token, admin.id).assertUniform401("revoked pairing")
        assertEquals(HttpStatusCode.OK, access(b, token, admin.id).status)
        assertEquals("1", scalar("SELECT count(*) FROM device_sessions WHERE revoked_at IS NULL"))
        assertEquals("0", scalar("SELECT count(*) FROM session_pairings WHERE pairing_id = '$a'"))
        assertEquals("1", scalar("SELECT count(*) FROM session_pairings WHERE pairing_id = '$b'"))
    }

    @Test
    fun theOtherMemberRevokingAlsoStopsAccess() = withApp(deps()) {
        val pid = enrollActive(admin, linked)
        val token = adminToken(pid)
        assertEquals(HttpStatusCode.OK, revokeOverHttp(pid, linked, PairingRole.LINKED).status)
        access(pid, token, admin.id).assertUniform401("revoked by the other side")
    }

    @Test
    fun aRevokedPairingCannotGetANewSession() = withApp(deps()) {
        val pid = enrollActive(admin, linked)
        assertEquals(HttpStatusCode.OK, revokeOverHttp(pid, admin, PairingRole.ADMIN).status)
        assertEquals(HttpStatusCode.Unauthorized, issueSession(admin, listOf(pid to PairingRole.ADMIN)).status)
    }
}
