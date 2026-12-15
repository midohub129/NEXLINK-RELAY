package com.nexlink.relay.http

import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.PopPurpose
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * R-HTTP 10.3 B1..B4: status polling at the recommended intervals against the real limits, an injected clock and
 * PostgreSQL. The measured counters are printed so that they can be reported as input for tuning D-H14.
 */
class PairingStatusLoadTest : HttpTestBase() {

    private val limits by lazy { ChallengeLimits(clock) }
    private val t0 = clock.instant()

    private class Flow(val pid: String, val admin: Party, val linked: Party, val code: ByteArray)

    private fun at(seconds: Long) {
        clock.now = t0.plusSeconds(seconds)
    }

    private fun statusOf(text: String) = parse(text)["status"]!!.jsonPrimitive.content

    @Test
    fun b1AdminPollsEveryTenSecondsForTenMinutesAndSeesTheStatesInOrder() = withApp(deps(limits = limits)) {
        val f = Flow(pid(), Party("admin-b1"), Party("linked-b1"), newCode())
        val seen = ArrayList<String>()
        var queries = 0
        for (t in 0L..600L step 10) {
            at(t)
            if (t == 0L) assertEquals(HttpStatusCode.Created, createOverHttp(f.admin, f.pid, f.code, "10.0.0.1").status)
            if (t == 200L) assertEquals(HttpStatusCode.OK, activateOverHttp(f.pid, f.linked, f.admin, f.code, "10.0.0.2").status)
            if (t == 590L) assertEquals(HttpStatusCode.OK, confirmOverHttp(f.pid, f.admin, f.linked.fp, "10.0.0.1").status)
            val r = statusOverHttp(f.pid, f.admin, PairingRole.ADMIN, "10.0.0.1")
            assertEquals(HttpStatusCode.OK, r.status, "t=$t")
            queries++
            seen += statusOf(r.bodyAsText())
        }
        assertEquals(61, queries)
        assertEquals(listOf("PENDING", "AWAITING_CONFIRMATION", "ACTIVE"), seen.distinct())
        assertEquals(seen, seen.sortedBy { listOf("PENDING", "AWAITING_CONFIRMATION", "ACTIVE").indexOf(it) })
        // every status challenge was consumed exactly once
        assertEquals("61", scalar("SELECT count(*) FROM auth_challenges WHERE purpose='PAIRING_STATUS' AND consumed_at IS NOT NULL"))
        assertEquals("0", scalar("SELECT count(*) FROM auth_challenges WHERE purpose='PAIRING_STATUS' AND consumed_at IS NULL"))
        println("B1 L2(admin source)=${limits.countL2("10.0.0.1", f.pid)} L3=${limits.countL3(f.pid)}")
        assertTrue(limits.countL2("10.0.0.1", f.pid) <= 90)
        assertTrue(limits.countL3(f.pid) <= 150)
    }

    @Test
    fun b2AdminTenSecondsAndLinkedThirtySecondsFromOneSourceStayWithinTheLimits() = withApp(deps(limits = limits)) {
        val src = "10.1.1.1"
        val f = Flow(pid(), Party("admin-b2"), Party("linked-b2"), newCode())
        var statuses = 0
        for (t in 0L..600L step 10) {
            at(t)
            if (t == 0L) {
                assertEquals(HttpStatusCode.Created, createOverHttp(f.admin, f.pid, f.code, src).status)
                assertEquals(HttpStatusCode.OK, activateOverHttp(f.pid, f.linked, f.admin, f.code, src).status)
            }
            if (t == 590L) assertEquals(HttpStatusCode.OK, confirmOverHttp(f.pid, f.admin, f.linked.fp, src).status)
            assertEquals(HttpStatusCode.OK, statusOverHttp(f.pid, f.admin, PairingRole.ADMIN, src).status, "admin t=$t")
            statuses++
            if (t % 30L == 0L) {
                assertEquals(HttpStatusCode.OK, statusOverHttp(f.pid, f.linked, PairingRole.LINKED, src).status, "linked t=$t")
                statuses++
            }
        }
        assertEquals(61 + 21, statuses)
        println("B2 L2=${limits.countL2(src, f.pid)} L3=${limits.countL3(f.pid)} L4=${limits.countL4(src)}")
        assertTrue(limits.countL2(src, f.pid) <= 90)
        assertTrue(limits.countL3(f.pid) <= 150)
        assertTrue(limits.countL4(src) <= 600)
    }

    @Test
    fun b3LinkedPollingEveryTenSecondsFromTheSameSourceIsRefusedAndChangesNothing() = withApp(deps(limits = limits)) {
        val src = "10.2.2.2"
        val f = Flow(pid(), Party("admin-b3"), Party("linked-b3"), newCode())
        at(0)
        assertEquals(HttpStatusCode.Created, createOverHttp(f.admin, f.pid, f.code, src).status)
        assertEquals(HttpStatusCode.OK, activateOverHttp(f.pid, f.linked, f.admin, f.code, src).status)
        var refusedAt: Long? = null
        var snapshotBefore = ""
        for (t in 0L..600L step 10) {
            at(t)
            for (who in listOf(f.admin to PairingRole.ADMIN, f.linked to PairingRole.LINKED)) {
                val c = postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_STATUS\",\"pairingId\":\"${f.pid}\"}", src)
                if (c.status == HttpStatusCode.TooManyRequests) {
                    if (refusedAt == null) {
                        refusedAt = t
                        val retry = c.headers[HttpHeaders.RetryAfter]
                        assertNotNull(retry)
                        assertTrue(retry!!.toLong() > 0)
                        assertEquals(HttpRules.REJECTED_BODY, c.bodyAsText())
                    }
                } else {
                    assertEquals(HttpStatusCode.OK, c.status)
                    if (refusedAt == null) snapshotBefore = rows()
                    val o = parse(c.bodyAsText())
                    val ch = Challenge(
                        o["challengeId"]!!.jsonPrimitive.content,
                        java.util.Base64.getDecoder().decode(o["nonce"]!!.jsonPrimitive.content),
                        o["expiresAtMillis"]!!.jsonPrimitive.content.toLong()
                    )
                    val r = postJson("/v1/pairings/${f.pid}/status", statusJson(f.pid, who.first, who.second, ch), src)
                    assertEquals(HttpStatusCode.OK, r.status)
                }
            }
            if (refusedAt != null) break
        }
        println("B3 first 429 at t=$refusedAt L2=${limits.countL2(src, f.pid)}")
        assertNotNull(refusedAt, "two devices polling every 10 s from one source must reach L2")
        assertEquals(90, limits.countL2(src, f.pid))
        // the refusal wrote nothing about the pairing
        assertEquals(snapshotBefore, rows())
    }

    @Test
    fun b4SevenPairingsBehindOneSourceFitAndTheCeilingIsEnforced() = withApp(deps(limits = limits)) {
        val src = "10.4.4.4"
        val flows = (1..7).map { Flow(pid(), Party("admin-b4-$it"), Party("linked-b4-$it"), newCode()) }
        var peak = 0
        for (t in 0L..600L step 10) {
            at(t)
            for (f in flows) {
                if (t == 0L) {
                    assertEquals(HttpStatusCode.Created, createOverHttp(f.admin, f.pid, f.code, src).status)
                    assertEquals(HttpStatusCode.OK, activateOverHttp(f.pid, f.linked, f.admin, f.code, src).status)
                }
                if (t == 590L) assertEquals(HttpStatusCode.OK, confirmOverHttp(f.pid, f.admin, f.linked.fp, src).status)
                assertEquals(HttpStatusCode.OK, statusOverHttp(f.pid, f.admin, PairingRole.ADMIN, src).status, "admin t=$t")
                if (t % 30L == 0L) assertEquals(HttpStatusCode.OK, statusOverHttp(f.pid, f.linked, PairingRole.LINKED, src).status, "linked t=$t")
            }
            peak = maxOf(peak, limits.countL4(src))
        }
        println("B4 peak L4 for 7 pairings behind one source = $peak (limit 600); L1=${limits.countL1(src)}")
        assertTrue(peak <= 600)
        flows.forEach { assertEquals("ACTIVE", pairingStatus(it.pid)) }

        // the L4 ceiling itself still holds under this load: further requests from the source are refused at 600
        val before = limits.countL4(src)
        var allowed = 0
        while (allowed <= 600 && limits.tryAcquire(PopPurpose.CODE_REISSUE, null, src) == 0L) allowed++
        assertEquals(600 - before, allowed)
        assertTrue(limits.tryAcquire(PopPurpose.CODE_REISSUE, null, src) > 0)
    }

    private fun rows(): String = scalar(
        "SELECT coalesce((SELECT string_agg(pairing_id || status || coalesce(expires_at::text, '-'), ',' ORDER BY pairing_id) FROM pairings), '') || '/' || " +
            "coalesce((SELECT string_agg(status, ',' ORDER BY id) FROM pairing_keys), '') || '/' || (SELECT count(*) FROM audit_events)"
    )!!
}
