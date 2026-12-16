package com.nexlink.relay.http

import com.nexlink.relay.pairing.FailureThrottle
import com.nexlink.relay.pairing.PopPurpose
import com.nexlink.relay.pairing.RejectReason
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.Duration

class PairingHttpRejectionTest : HttpTestBase() {

    /** A3: schema failures are answered before any database access. */
    @Test
    fun schemaFailuresAreStateIndependentAndTouchNoDatabase() = withApp(deps()) {
        val admin = Party("admin-a3")
        val p = pid()
        val ch = challenge(PopPurpose.PAIRING_CREATE, null)
        val good = createJson(admin, p, com.nexlink.relay.pairing.EnrollmentCode.hash(newCode()), ch)
        connectCount.set(0)

        val bad = listOf(
            "not json",
            "{}",
            good.replace("\"pairingId\"", "\"pairingId2\""),
            good.dropLast(1) + ",\"extra\":\"x\"}",
            good.replace(Regex("\"nonce\":\"[^\"]*\""), "\"nonce\":\"AAAA\""),
            good.replace(Regex("\"codeHash\":\"([^\"]*)\""), "\"codeHash\":\"\$1 \""),
            good.replace(Regex("\"pop\":\"[^\"]*\""), "\"pop\":\"AAAA\""),
            good.replace(Regex("\"adminSigningKeyset\":\"[^\"]*\""), "\"adminSigningKeyset\":\"AAAAAAAA\""),
            good.replace(Regex("\"pairingId\":\"[^\"]*\""), "\"pairingId\":\"short\""),
            "x".repeat(9000)
        )
        for (b in bad) {
            val r = postJson("/v1/pairings", b)
            assertEquals(HttpStatusCode.BadRequest, r.status, b.take(80))
            assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText())
        }
        // URL-safe / unpadded Base64 is not accepted
        val urlSafe = good.replace(Regex("\"nonce\":\"[^\"]*\""), "\"nonce\":\"${b64(ch.nonce).trimEnd('=').replace('+', '-')}\"")
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/pairings", urlSafe).status)

        assertEquals(HttpStatusCode.UnsupportedMediaType, postJson("/v1/pairings", good, type = ContentType.Text.Plain).status)
        assertEquals(HttpStatusCode.UnsupportedMediaType, postJson("/v1/pairings", good, type = null).status)

        for (path in listOf("/v1/pairings/short/activate", "/v1/pairings/short/confirm")) {
            assertEquals(HttpStatusCode.BadRequest, postJson(path, "{}").status)
        }
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/auth/challenges", "{\"purpose\":\"CODE_REISSUE\"}").status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\",\"pairingId\":\"pairing-for-http-test-00001\"}").status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_ACTIVATE\"}").status)

        assertEquals(0, connectCount.get(), "no database access for schema failures")
    }

    @Test
    fun everyRejectReasonMapsToTheUniformStatus() {
        for (reason in RejectReason.values()) {
            val expected = if (reason == RejectReason.MALFORMED) HttpStatusCode.BadRequest else HttpStatusCode.Unauthorized
            assertEquals(expected, HttpRules.rejectStatus(reason), reason.name)
        }
    }

    @Test
    fun engineRejectionsAreOneIdenticalResponse() = withApp(deps()) {
        val admin = Party("admin-a4")
        val linked = Party("linked-a4")
        val p = pid()
        val code = newCode()
        createOverHttp(admin, p, code)

        val responses = mutableListOf<HttpResponse>()
        // PROOF_INVALID: signed by another key
        run {
            val ch = challenge(PopPurpose.PAIRING_CREATE, null)
            responses += postJson("/v1/pairings", createJson(admin, pid(), com.nexlink.relay.pairing.EnrollmentCode.hash(newCode()), ch, signer = Party("imposter")))
        }
        // CHALLENGE_INVALID: made-up challenge id
        run {
            val ch = challenge(PopPurpose.PAIRING_ACTIVATE, p)
            responses += postJson("/v1/pairings/$p/activate", activateJson(p, linked, admin, code, Challenge("A".repeat(24), ch.nonce, ch.expiresAtMillis)))
        }
        // CODE_INVALID: wrong code
        responses += activateOverHttp(p, linked, admin, newCode())
        // CONFLICT: create again with another code hash
        responses += createOverHttp(admin, p, newCode())
        // wrong state: confirm before activation
        responses += confirmOverHttp(p, admin, linked.fp)
        // unknown pairing
        responses += activateOverHttp("pairing-that-does-not-exist-0002", linked, admin, code)

        val bodies = responses.map { it.bodyAsText() }
        for ((i, r) in responses.withIndex()) {
            assertEquals(HttpStatusCode.Unauthorized, r.status, "case $i")
            assertEquals(HttpRules.REJECTED_BODY, bodies[i], "case $i")
            assertNull(r.headers[HttpHeaders.RetryAfter])
        }
    }

    /** A5: the engine's throttle becomes 429 and changes no rows. */
    @Test
    fun throttleBecomes429WithRetryAfterAndLeavesRowsUnchanged() = withApp(deps(engine = engine(throttle = FailureThrottle(2, Duration.ofMinutes(10), clock)))) {
        val admin = Party("admin-a5")
        val linked = Party("linked-a5")
        val p = pid()
        val code = newCode()
        createOverHttp(admin, p, code)

        val statuses = (1..5).map { activateOverHttp(p, linked, admin, newCode()) }
        val codes = statuses.map { it.status.value }
        val first429 = codes.indexOf(429)
        assertTrue(first429 in 1..2, codes.toString())
        assertTrue(codes.take(first429).all { it == 401 }, codes.toString())
        assertTrue(codes.drop(first429).all { it == 429 }, codes.toString())
        assertEquals("600", statuses[first429].headers[HttpHeaders.RetryAfter])
        assertEquals(HttpRules.REJECTED_BODY, statuses[first429].bodyAsText())

        // even the right code is refused while throttled, and nothing changed
        assertEquals(HttpStatusCode.TooManyRequests, activateOverHttp(p, linked, admin, code).status)
        assertEquals("PENDING", pairingStatus(p))
        assertEquals("1", scalar("SELECT count(*) FROM enrollment_codes WHERE pairing_id='$p' AND consumed_at IS NULL AND invalidated_at IS NULL"))
    }
}
