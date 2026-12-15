package com.nexlink.relay.http

import com.nexlink.relay.pairing.PairingRole
import io.ktor.http.HttpStatusCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

/**
 * The relay is configured with the raw RELAY_PUBLIC_ORIGIN. The engine and the sessions must derive the very same server id
 * from it (ServerId.normalize), so proofs signed over the canonical origin are accepted by both, and proofs for another
 * origin are not.
 */
class SessionOriginTest : HttpTestBase() {

    private val rawOrigin = "https://Relay.Example.TEST:443/"
    private val admin = Party("dev-admin-origin")
    private val linked = Party("dev-linked-origin")

    @Test
    fun aRawNonCanonicalOriginGivesTheSameServerIdInTheEngineAndInTheSessions() = withApp(deps(engine = engine(origin = rawOrigin), origin = rawOrigin)) {
        // enrollment proofs are signed over the canonical origin; the engine (built from the raw one) accepts them
        val pid = enrollActive(admin, linked)
        // and so do the session proofs, checked by PairingSessions (built from the same raw one)
        assertEquals(HttpStatusCode.Created, issueSession(admin, listOf(pid to PairingRole.ADMIN)).status)
        assertEquals(HttpStatusCode.Created, issueSession(linked, listOf(pid to PairingRole.LINKED)).status)
        assertEquals("2", scalar("SELECT count(*) FROM device_sessions"))
    }

    @Test
    fun aProofSignedForAnotherOriginIsRefused() = withApp(deps(engine = engine(origin = rawOrigin), origin = rawOrigin)) {
        val pid = enrollActive(admin, linked)
        val ch = sessionChallenge()
        val other = sessionPop(pid, admin, PairingRole.ADMIN, ch, signOrigin = "https://other.example.test")
        val r = postJson("/v1/sessions", sessionJson(admin.id, ch, listOf(pid to other)))
        assertEquals(HttpStatusCode.Unauthorized, r.status)
        assertEquals("0", scalar("SELECT count(*) FROM device_sessions"))
        // the same challenge cannot be retried with the right origin: it was consumed
        val right = sessionPop(pid, admin, PairingRole.ADMIN, ch)
        assertEquals(HttpStatusCode.Unauthorized, postJson("/v1/sessions", sessionJson(admin.id, ch, listOf(pid to right))).status)
        // a fresh one works
        assertEquals(HttpStatusCode.Created, issueSession(admin, listOf(pid to PairingRole.ADMIN)).status)
    }

    @Test
    fun theDefaultPortAndTheExplicitOneAreTheSameOrigin() = withApp(deps(engine = engine(origin = "https://relay.example.test:443"), origin = "HTTPS://RELAY.example.test/")) {
        val pid = enrollActive(admin, linked)
        assertEquals(HttpStatusCode.Created, issueSession(admin, listOf(pid to PairingRole.ADMIN)).status)
    }
}
