package com.nexlink.relay.http

import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.PublicKeyMaterial
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Base64

/** H2 recovery (D-H9): a lost response is recovered by asking for the state, never by repeating activate/confirm. */
class PairingStatusRecoveryTest : HttpTestBase() {

    @Test
    fun lostActivateResponseIsRecoveredByTheLinkedDeviceAndTheAdminCanStillConfirm() = withApp(deps()) {
        val admin = Party("admin-r1")
        val linked = Party("linked-r1")
        val pid = pid()
        val code = newCode()
        createOverHttp(admin, pid, code)
        activateOverHttp(pid, linked, admin, code) // the response is "lost": the result is ignored

        val seen = parse(statusOverHttp(pid, linked, PairingRole.LINKED).bodyAsText())
        assertEquals("AWAITING_CONFIRMATION", seen["status"]!!.jsonPrimitive.content)

        // repeating activate does nothing (the code is used) and changes nothing
        val again = activateOverHttp(pid, linked, admin, code)
        assertEquals(HttpStatusCode.Unauthorized, again.status)
        assertEquals("AWAITING_CONFIRMATION", pairingStatus(pid))

        // the admin learns the linked key from status, fingerprints it itself and confirms
        val adminView = parse(statusOverHttp(pid, admin, PairingRole.ADMIN).bodyAsText())
        val keyset = Base64.getDecoder().decode(adminView["linkedSigningKeyset"]!!.jsonPrimitive.content)
        val fp = PublicKeyMaterial.fromTinkKeyset(keyset).fingerprint
        assertTrue(fp.contentEquals(linked.fp))
        assertEquals(HttpStatusCode.OK, confirmOverHttp(pid, admin, fp).status)
        assertEquals("ACTIVE", pairingStatus(pid))
    }

    @Test
    fun lostConfirmResponseIsRecoveredByBothSides() = withApp(deps()) {
        val admin = Party("admin-r2")
        val linked = Party("linked-r2")
        val pid = pid()
        val code = newCode()
        createOverHttp(admin, pid, code)
        activateOverHttp(pid, linked, admin, code)
        confirmOverHttp(pid, admin, linked.fp) // the response is "lost"

        assertEquals("ACTIVE", parse(statusOverHttp(pid, admin, PairingRole.ADMIN).bodyAsText())["status"]!!.jsonPrimitive.content)
        assertEquals("ACTIVE", parse(statusOverHttp(pid, linked, PairingRole.LINKED).bodyAsText())["status"]!!.jsonPrimitive.content)
        // repeating confirm is refused and changes nothing
        assertEquals(HttpStatusCode.Unauthorized, confirmOverHttp(pid, admin, linked.fp).status)
        assertEquals("ACTIVE", pairingStatus(pid))
    }

    @Test
    fun lostCreateResponseIsRecoveredByTheEquivalentCreateThenStatus() = withApp(deps()) {
        val admin = Party("admin-r3")
        val pid = pid()
        val code = newCode()
        assertEquals(HttpStatusCode.Created, createOverHttp(admin, pid, code).status)
        assertEquals(HttpStatusCode.Created, createOverHttp(admin, pid, code).status)
        assertEquals("1", scalar("SELECT count(*) FROM pairings WHERE pairing_id='$pid'"))
        assertEquals("PENDING", parse(statusOverHttp(pid, admin, PairingRole.ADMIN).bodyAsText())["status"]!!.jsonPrimitive.content)
    }
}
