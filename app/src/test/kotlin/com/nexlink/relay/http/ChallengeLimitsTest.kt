package com.nexlink.relay.http

import com.nexlink.relay.pairing.PopPurpose
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.Duration
import java.time.Instant

/** A13: limit boundaries with an injected clock (no database, no HTTP). */
class ChallengeLimitsTest {
    private val clock = MutableClock(Instant.parse("2026-12-01T10:00:00Z"))
    private val limits = ChallengeLimits(clock)

    @Test
    fun defaultsMatchTheApprovedSpec() {
        assertEquals(60, ChallengeLimits.DEFAULT_L1)
        assertEquals(90, ChallengeLimits.DEFAULT_L2)
        assertEquals(150, ChallengeLimits.DEFAULT_L3)
        assertEquals(600, ChallengeLimits.DEFAULT_L4)
        assertEquals(5000, ChallengeLimits.DEFAULT_L5)
        assertEquals(Duration.ofMinutes(10), ChallengeLimits.DEFAULT_WINDOW)
    }

    @Test
    fun l1AllowsSixtyThenRefusesAndRecordsNothingMore() {
        repeat(60) { assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_CREATE, null, "a"), "request ${it + 1}") }
        val retry = limits.tryAcquire(PopPurpose.PAIRING_CREATE, null, "a")
        assertTrue(retry in 1..601, retry.toString())
        assertEquals(60, limits.countL1("a"))
        assertEquals(60, limits.countL4("a"))
        // another source is unaffected
        assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_CREATE, null, "b"))
    }

    @Test
    fun createAndActivateShareL1() {
        repeat(30) { limits.tryAcquire(PopPurpose.PAIRING_CREATE, null, "a") }
        repeat(30) { assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_ACTIVATE, "p$it-aaaaaaaaaaaaaaaaaaaa", "a")) }
        assertTrue(limits.tryAcquire(PopPurpose.PAIRING_ACTIVATE, "px-aaaaaaaaaaaaaaaaaaaaaa", "a") > 0)
    }

    @Test
    fun windowSlidesAtExactlyTenMinutes() {
        repeat(60) { limits.tryAcquire(PopPurpose.PAIRING_CREATE, null, "a") }
        clock.now = clock.now.plusSeconds(599)
        assertTrue(limits.tryAcquire(PopPurpose.PAIRING_CREATE, null, "a") > 0)
        clock.now = clock.now.plusSeconds(1)
        assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_CREATE, null, "a"))
    }

    @Test
    fun l2CountsConfirmPerSourceAndPairing() {
        val p = "pairing-for-limits-test-0001"
        repeat(90) { assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_CONFIRM, p, "a"), "request ${it + 1}") }
        assertTrue(limits.tryAcquire(PopPurpose.PAIRING_CONFIRM, p, "a") > 0)
        assertEquals(90, limits.countL2("a", p))
        // same source, another pairing: fine
        assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_CONFIRM, "pairing-for-limits-test-0002", "a"))
    }

    @Test
    fun l3CountsAllSourcesForOnePairing() {
        val p = "pairing-for-limits-test-0003"
        repeat(150) { assertEquals(0L, limits.tryAcquire(PopPurpose.PAIRING_CONFIRM, p, "src-$it"), "request ${it + 1}") }
        assertTrue(limits.tryAcquire(PopPurpose.PAIRING_CONFIRM, p, "src-new") > 0)
        assertEquals(150, limits.countL3(p))
    }

    @Test
    fun l4CountsEverythingFromOneSource() {
        val small = ChallengeLimits(clock, l1 = 1000, l2 = 1000, l3 = 1000, l4 = 600)
        repeat(600) { assertEquals(0L, small.tryAcquire(PopPurpose.PAIRING_CONFIRM, "pairing-for-limits-test-%04d".format(it), "a")) }
        assertTrue(small.tryAcquire(PopPurpose.PAIRING_CONFIRM, "pairing-for-limits-test-9999", "a") > 0)
    }

    @Test
    fun cachedSchemaCheckReevaluatesOnlyAfterTheTtl() {
        var calls = 0
        var healthy = false
        val cached = CachedSchemaCheck({ calls++; healthy }, clock)
        assertEquals(false, cached.isHealthy())
        healthy = true
        assertEquals(false, cached.isHealthy())
        assertEquals(1, calls)
        clock.now = clock.now.plusSeconds(60)
        assertEquals(true, cached.isHealthy())
        assertEquals(2, calls)
    }
}
