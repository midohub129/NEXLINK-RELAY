package com.nexlink.relay.http

import com.nexlink.relay.pairing.EnrollmentCode
import com.nexlink.relay.pairing.PopPurpose
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Paths
import java.util.Base64

class PairingHttpFlowTest : HttpTestBase() {

    @Test
    fun fullPairingFlowOverHttp() = withApp(deps()) {
        val admin = Party("admin-a1")
        val linked = Party("linked-a1")
        val p = pid()
        val code = newCode()

        val created = createOverHttp(admin, p, code)
        assertEquals(HttpStatusCode.Created, created.status)
        val c = parse(created.bodyAsText())
        assertEquals("PENDING", c["status"]!!.jsonPrimitive.content)
        assertEquals(clock.instant().plusSeconds(600).toEpochMilli(), c["expiresAtMillis"]!!.jsonPrimitive.content.toLong())
        assertEquals("PENDING", pairingStatus(p))

        val activated = activateOverHttp(p, linked, admin, code)
        assertEquals(HttpStatusCode.OK, activated.status)
        assertEquals("AWAITING_CONFIRMATION", parse(activated.bodyAsText())["status"]!!.jsonPrimitive.content)
        assertEquals("AWAITING_CONFIRMATION", pairingStatus(p))

        val confirmed = confirmOverHttp(p, admin, linked.fp)
        assertEquals(HttpStatusCode.OK, confirmed.status)
        assertEquals("ACTIVE", parse(confirmed.bodyAsText())["status"]!!.jsonPrimitive.content)
        assertEquals("ACTIVE", pairingStatus(p))
        assertEquals("2", scalar("SELECT count(*) FROM pairing_keys WHERE pairing_id='$p' AND status='ACTIVE'"))
    }

    /** A2: the keyset of the Android D0 fixture is accepted at the HTTP boundary (not a 400). */
    @Test
    fun androidFixtureKeysetIsAcceptedAtTheHttpBoundary() = withApp(deps()) {
        val fixture = parse(String(Files.readAllBytes(Paths.get("app/src/test/resources/interop/android-v3-public-fixture.json")), Charsets.UTF_8))
        val keyset = fixture["senderSigningPublicKeysetBase64"]!!.jsonPrimitive.content
        // Only this one public value and the envelope signature are used.
        val sig = fixture["envelope"]!!.let { (it as kotlinx.serialization.json.JsonObject)["signature"]!!.jsonPrimitive.content }
        val p = pid()
        val ch = challenge(PopPurpose.PAIRING_CREATE, null)
        val body = kotlinx.serialization.json.buildJsonObject {
            put("pairingId", kotlinx.serialization.json.JsonPrimitive(p))
            put("adminDeviceId", kotlinx.serialization.json.JsonPrimitive("android-test-sender"))
            put("adminSigningKeyset", kotlinx.serialization.json.JsonPrimitive(keyset))
            put("codeHash", kotlinx.serialization.json.JsonPrimitive(b64(EnrollmentCode.hash(newCode()))))
            put("challengeId", kotlinx.serialization.json.JsonPrimitive(ch.id))
            put("nonce", kotlinx.serialization.json.JsonPrimitive(b64(ch.nonce)))
            put("pop", kotlinx.serialization.json.JsonPrimitive(sig))
        }.toString()
        val r = postJson("/v1/pairings", body)
        // Keyset parsed (no 400). The signature is not over this challenge, so the engine rejects uniformly.
        assertEquals(HttpStatusCode.Unauthorized, r.status, "keyset must pass the boundary; got ${r.status}")
        assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText())
        assertNull(pairingStatus(p))
    }

    @Test
    fun createReplayGivesTheSameAnswerWithoutNewRows() = withApp(deps()) {
        val admin = Party("admin-a6")
        val p = pid()
        val code = newCode()
        val first = createOverHttp(admin, p, code)
        val again = createOverHttp(admin, p, code)
        assertEquals(HttpStatusCode.Created, first.status)
        assertEquals(HttpStatusCode.Created, again.status)
        assertEquals(first.bodyAsText(), again.bodyAsText())
        assertEquals("1", scalar("SELECT count(*) FROM pairings WHERE pairing_id='$p'"))
        assertEquals("1", scalar("SELECT count(*) FROM enrollment_codes WHERE pairing_id='$p'"))
        // a different code hash is a conflict, reported like every other rejection
        val other = createOverHttp(admin, p, newCode())
        assertEquals(HttpStatusCode.Unauthorized, other.status)
    }

    @Test
    fun unknownPairingGetsADecoyChallengeOfTheSameShape() = withApp(deps()) {
        val admin = Party("admin-a7")
        val p = pid()
        createOverHttp(admin, p, newCode())
        val real = challenge(PopPurpose.PAIRING_ACTIVATE, p)
        val decoy = challenge(PopPurpose.PAIRING_ACTIVATE, "pairing-that-does-not-exist-0001")
        assertEquals(real.id.length, decoy.id.length)
        assertEquals(32, decoy.nonce.size)
        assertTrue(HttpRules.validChallengeId(decoy.id))
        assertEquals(60_000L, decoy.expiresAtMillis - clock.instant().toEpochMilli())
        assertEquals(60_000L, real.expiresAtMillis - clock.instant().toEpochMilli())
        // the decoy is not stored
        assertNull(scalar("SELECT id FROM auth_challenges WHERE id='${decoy.id}'"))
        assertNotNull(scalar("SELECT id FROM auth_challenges WHERE id='${real.id}'"))
        // and cannot be used
        val linked = Party("linked-a7")
        val body = activateJson("pairing-that-does-not-exist-0001", linked, admin, newCode(), decoy)
        assertEquals(HttpStatusCode.Unauthorized, postJson("/v1/pairings/pairing-that-does-not-exist-0001/activate", body).status)
    }

    @Test
    fun failuresNeverLeakSecretsToTheLogOrTheResponse() {
        val lines = mutableListOf<String>()
        val boom = engine(beforeCommit = { throw IllegalStateException("secret detail should not appear") })
        val d = deps(engine = boom, log = { lines += it })
        withApp(d) {
            val admin = Party("admin-a8")
            val code = newCode()
            val ch = challenge(PopPurpose.PAIRING_CREATE, null)
            val body = createJson(admin, pid(), EnrollmentCode.hash(code), ch)
            val r = postJson("/v1/pairings", body)
            assertEquals(HttpStatusCode.InternalServerError, r.status)
            assertEquals(HttpRules.UNAVAILABLE_BODY, r.bodyAsText())
            assertTrue(lines.isNotEmpty())
            val all = lines.joinToString("\n")
            for (secret in listOf(b64(admin.keyset), b64(ch.nonce), ch.id, b64(EnrollmentCode.hash(code)), "secret detail")) {
                assertFalse(all.contains(secret), "log must not contain request material")
            }
            assertFalse(all.contains(Base64.getEncoder().encodeToString(code)))
        }
    }

    /** A9: an exception after the writes rolls everything back and leaves the challenge usable. */
    @Test
    fun exceptionRollsBackAndLeavesTheNonceUnconsumed() {
        val boom = engine(beforeCommit = { throw IllegalStateException("x") })
        val good = engine()
        val admin = Party("admin-a9")
        val p = pid()
        val code = newCode()
        var body = ""
        var chId = ""
        withApp(deps(engine = boom)) {
            val ch = challenge(PopPurpose.PAIRING_CREATE, null)
            chId = ch.id
            body = createJson(admin, p, EnrollmentCode.hash(code), ch)
            assertEquals(HttpStatusCode.InternalServerError, postJson("/v1/pairings", body).status)
        }
        assertNull(pairingStatus(p))
        assertNull(scalar("SELECT consumed_at FROM auth_challenges WHERE id='$chId'"))
        withApp(deps(engine = good)) {
            assertEquals(HttpStatusCode.Created, postJson("/v1/pairings", body).status)
        }
        assertEquals("PENDING", pairingStatus(p))
    }
}
