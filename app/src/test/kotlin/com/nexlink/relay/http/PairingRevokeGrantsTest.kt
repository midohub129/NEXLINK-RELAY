package com.nexlink.relay.http

import com.nexlink.relay.pairing.PairingRole
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.ApplicationTestBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.sql.SQLException

/** H3 and sessions: a revocation removes the session grants of that pairing only; the device session itself stays. */
class PairingRevokeGrantsTest : HttpTestBase() {

    private class Flow(val pid: String, val admin: Party, val linked: Party)

    private suspend fun ApplicationTestBuilder.activePairing(adminLabel: String): Flow {
        val f = Flow(pid(), Party(adminLabel), Party("linked-$adminLabel-${pid()}"))
        val code = newCode()
        assertEquals(HttpStatusCode.Created, createOverHttp(f.admin, f.pid, code).status)
        assertEquals(HttpStatusCode.OK, activateOverHttp(f.pid, f.linked, f.admin, code).status)
        assertEquals(HttpStatusCode.OK, confirmOverHttp(f.pid, f.admin, f.linked.fp).status)
        return f
    }

    private fun grant(session: String, device: String, pid: String) = inOneTransaction(
        "INSERT INTO session_pairings(session_id, device_id, pairing_id, key_id) " +
            "VALUES ('$session', '$device', '$pid', (SELECT id FROM pairing_keys WHERE pairing_id = '$pid' AND device_id = '$device' ORDER BY id DESC LIMIT 1))"
    )

    @Test
    fun revokingOnePairingRemovesItsGrantsAndKeepsTheOthersAndTheSession() = withApp(deps()) {
        // the same device is the admin of two active pairings and holds one session with a grant for each
        val a = activePairing("dev-grants")
        val b = Flow(pid(), Party("dev-grants"), Party("linked-b-grants"))
        val code = newCode()
        assertEquals(HttpStatusCode.Created, createOverHttp(b.admin, b.pid, code).status)
        assertEquals(HttpStatusCode.OK, activateOverHttp(b.pid, b.linked, b.admin, code).status)
        assertEquals(HttpStatusCode.OK, confirmOverHttp(b.pid, b.admin, b.linked.fp).status)

        inOneTransaction(
            "INSERT INTO device_sessions(id, device_id, token_hash, issued_at, expires_at) " +
                "VALUES ('sess-1', 'dev-grants', decode(repeat('ab', 32), 'hex'), '${clock.instant()}', '${clock.instant().plusSeconds(1800)}')"
        )
        grant("sess-1", "dev-grants", a.pid)
        grant("sess-1", "dev-grants", b.pid)
        assertEquals("2", scalar("SELECT count(*) FROM session_pairings WHERE session_id='sess-1'"))

        assertEquals(HttpStatusCode.OK, revokeOverHttp(a.pid, a.admin, PairingRole.ADMIN).status)

        assertEquals("0", scalar("SELECT count(*) FROM session_pairings WHERE pairing_id='${a.pid}'"))
        assertEquals("1", scalar("SELECT count(*) FROM session_pairings WHERE pairing_id='${b.pid}'"))
        assertEquals("1", scalar("SELECT count(*) FROM device_sessions WHERE id='sess-1' AND revoked_at IS NULL"))
        assertEquals("ACTIVE", pairingStatus(b.pid))
    }

    @Test
    fun theDatabaseRefusesANewGrantForARevokedPairing() = withApp(deps()) {
        val a = activePairing("dev-grants-2")
        inOneTransaction(
            "INSERT INTO device_sessions(id, device_id, token_hash, issued_at, expires_at) " +
                "VALUES ('sess-2', 'dev-grants-2', decode(repeat('cd', 32), 'hex'), '${clock.instant()}', '${clock.instant().plusSeconds(1800)}')"
        )
        assertEquals(HttpStatusCode.OK, revokeOverHttp(a.pid, a.admin, PairingRole.ADMIN).status)
        assertThrows(SQLException::class.java) { grant("sess-2", "dev-grants-2", a.pid) }
        assertEquals("0", scalar("SELECT count(*) FROM session_pairings WHERE pairing_id='${a.pid}'"))
    }
}
