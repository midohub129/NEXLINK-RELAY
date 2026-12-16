package com.nexlink.relay.http

import com.nexlink.relay.pairing.PopPurpose
import java.sql.Connection
import java.sql.Timestamp
import java.time.Clock
import java.time.Duration
import java.time.Instant

/** In-memory sliding window, single relay instance only (documented limit of this phase). */
class SlidingWindowLimiter(private val limit: Int, private val window: Duration, private val clock: Clock) {
    private val events = HashMap<String, ArrayDeque<Instant>>()

    /** 0 when one more event is allowed now, otherwise the seconds until the oldest event leaves the window. */
    @Synchronized
    fun retryAfterSeconds(key: String): Long {
        val q = events[key] ?: return 0
        prune(q)
        if (q.size < limit) return 0
        val wait = Duration.between(clock.instant(), q.first().plus(window)).seconds + 1
        return if (wait < 1) 1 else wait
    }

    @Synchronized
    fun record(key: String) {
        val q = events.getOrPut(key) { ArrayDeque() }
        prune(q)
        q.addLast(clock.instant())
        if (events.size > MAX_KEYS) sweep()
    }

    @Synchronized
    fun count(key: String): Int {
        val q = events[key] ?: return 0
        prune(q)
        return q.size
    }

    private fun prune(q: ArrayDeque<Instant>) {
        val cutoff = clock.instant().minus(window)
        while (q.isNotEmpty() && !q.first().isAfter(cutoff)) q.removeFirst()
    }

    private fun sweep() {
        val it = events.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            prune(e.value)
            if (e.value.isEmpty()) it.remove()
        }
    }

    private companion object {
        const val MAX_KEYS = 50_000
    }
}

/**
 * Challenge-issuance limits (R-HTTP 13.1), counted per 10-minute sliding window:
 *  L1 per source: PAIRING_CREATE + PAIRING_ACTIVATE.
 *  L2 per (source, pairing): PAIRING_CONFIRM + PAIRING_STATUS.
 *  L3 per pairing across all sources: every pairing-bound purpose.
 *  L4 per source: every purpose.
 *  L6 per source: PAIRING_REVOKE only, counted nowhere else (not in L2, L3 or L4).
 *  L7 per source: SESSION only, counted nowhere else (not in L1-L4 or L6).
 *  L5 (open-challenge cap) is not counted here: it is decided atomically in the database by [OpenChallengeGate].
 */
class ChallengeLimits(
    clock: Clock,
    val l1: Int = DEFAULT_L1,
    val l2: Int = DEFAULT_L2,
    val l3: Int = DEFAULT_L3,
    val l4: Int = DEFAULT_L4,
    val openCap: Int = DEFAULT_L5,
    val window: Duration = DEFAULT_WINDOW,
    val revokeLimit: Int = DEFAULT_REVOKE,
    val sessionLimit: Int = DEFAULT_SESSION
) {
    private val perSourceUnbound = SlidingWindowLimiter(l1, window, clock)
    private val perSourcePairing = SlidingWindowLimiter(l2, window, clock)
    private val perPairing = SlidingWindowLimiter(l3, window, clock)
    private val perSource = SlidingWindowLimiter(l4, window, clock)
    private val perSourceRevoke = SlidingWindowLimiter(revokeLimit, window, clock)
    private val perSourceSession = SlidingWindowLimiter(sessionLimit, window, clock)

    private class Slot(val limiter: SlidingWindowLimiter, val key: String)

    /** Returns 0 and records the event when allowed; otherwise the Retry-After seconds and records nothing. */
    @Synchronized
    fun tryAcquire(purpose: PopPurpose, pairingId: String?, source: String): Long {
        if (purpose == PopPurpose.PAIRING_REVOKE) {
            // L6: its own bucket, outside L2/L3/L4, so that polling by other devices behind the same source can never
            // starve a revocation, and a flood of revoke challenges cannot use up the budget of any other purpose.
            val r = perSourceRevoke.retryAfterSeconds("s:$source")
            if (r > 0) return r
            perSourceRevoke.record("s:$source")
            return 0
        }
        if (purpose == PopPurpose.SESSION) {
            // L7: its own bucket (session renewals), outside L1-L4 and L6: pairing traffic behind the same source cannot
            // starve a renewal, and a flood of session challenges cannot use up the budget of any other purpose.
            val r = perSourceSession.retryAfterSeconds("s:$source")
            if (r > 0) return r
            perSourceSession.record("s:$source")
            return 0
        }
        val slots = ArrayList<Slot>(3)
        when (purpose) {
            PopPurpose.PAIRING_CREATE, PopPurpose.PAIRING_ACTIVATE -> slots.add(Slot(perSourceUnbound, "s:$source"))
            PopPurpose.PAIRING_CONFIRM, PopPurpose.PAIRING_STATUS -> slots.add(Slot(perSourcePairing, "sp:$source|$pairingId"))
            else -> {}
        }
        if (pairingId != null) slots.add(Slot(perPairing, "p:$pairingId"))
        slots.add(Slot(perSource, "s:$source"))

        var retry = 0L
        for (s in slots) {
            val r = s.limiter.retryAfterSeconds(s.key)
            if (r > retry) retry = r
        }
        if (retry > 0) return retry
        for (s in slots) s.limiter.record(s.key)
        return 0
    }

    // Counters for tests and diagnostics (never exposed over HTTP).
    fun countL1(source: String): Int = perSourceUnbound.count("s:$source")
    fun countL2(source: String, pairingId: String): Int = perSourcePairing.count("sp:$source|$pairingId")
    fun countL3(pairingId: String): Int = perPairing.count("p:$pairingId")
    fun countL4(source: String): Int = perSource.count("s:$source")
    fun countL6(source: String): Int = perSourceRevoke.count("s:$source")
    fun countL7(source: String): Int = perSourceSession.count("s:$source")

    companion object {
        const val DEFAULT_L1 = 60
        const val DEFAULT_L2 = 90
        const val DEFAULT_L3 = 150
        const val DEFAULT_L4 = 600
        const val DEFAULT_L5 = 5000
        const val DEFAULT_REVOKE = 20
        const val DEFAULT_SESSION = 120
        val DEFAULT_WINDOW: Duration = Duration.ofMinutes(10)
    }
}

/** Housekeeping for `auth_challenges`: the open-challenge count (L5) and the purge of long-expired rows. */
object ChallengeMaintenance {
    val PURGE_AFTER: Duration = Duration.ofMinutes(10)
    const val PURGE_BATCH = 1000

    fun countOpen(connect: () -> Connection, now: Instant): Int =
        connect().use { c ->
            c.prepareStatement("SELECT count(*) FROM auth_challenges WHERE consumed_at IS NULL AND expires_at > ?").use { ps ->
                ps.setTimestamp(1, Timestamp.from(now))
                ps.executeQuery().use { rs ->
                    rs.next()
                    rs.getInt(1)
                }
            }
        }

    /** Deletes at most [batch] challenges that expired more than [PURGE_AFTER] ago. Returns how many. */
    fun purgeExpired(connect: () -> Connection, now: Instant, batch: Int = PURGE_BATCH): Int =
        connect().use { c ->
            c.prepareStatement(
                "DELETE FROM auth_challenges WHERE id IN " +
                    "(SELECT id FROM auth_challenges WHERE expires_at < ? ORDER BY expires_at LIMIT ?)"
            ).use { ps ->
                ps.setTimestamp(1, Timestamp.from(now.minus(PURGE_AFTER)))
                ps.setInt(2, batch)
                ps.executeUpdate()
            }
        }
}

/** Result of [OpenChallengeGate.issueIfRoom]. */
sealed class GateOutcome<out T> {
    /** The open-challenge cap (L5) is reached: nothing was issued. */
    object Full : GateOutcome<Nothing>()

    /** There was room and [issue] ran; [value] is whatever it returned (null when it issued nothing). */
    class Done<T>(val value: T?) : GateOutcome<T>()
}

/**
 * L5 (open-challenge cap) as one atomic decision: "is there room?" and "issue" happen while a PostgreSQL
 * transaction-scoped advisory lock is held, so concurrent requests, including requests handled by other relay
 * instances on the same database, cannot both see 4999 and both issue.
 *
 * - Nothing is reserved: capacity is consumed only by a committed `auth_challenges` row, so a failed
 *   issuance leaves nothing behind and there is nothing to release.
 * - "Open" means not consumed and not expired ([ChallengeMaintenance.countOpen]); consuming or expiring a challenge
 *   frees capacity at once, purging is only housekeeping.
 * - The lock is released by the end of the lock transaction (always rolled back here, it writes nothing), including when
 *   the connection is lost. A bounded `lock_timeout` turns a stuck holder into an SQLException (503), not a hang.
 * - Inside one instance a JVM lock admits one waiter at a time, so waiters never hold more than one pooled connection
 *   each while [issue] needs another one.
 */
class OpenChallengeGate(
    private val connect: () -> Connection,
    private val clock: Clock,
    val cap: Int
) {
    private val jvmLock = java.util.concurrent.locks.ReentrantLock()

    /** Blocking. Call from a worker dispatcher. */
    fun <T> issueIfRoom(issue: () -> T?): GateOutcome<T> {
        jvmLock.lock()
        try {
            val outcome: GateOutcome<T> = connect().use { c ->
                c.autoCommit = false
                try {
                    c.createStatement().use { it.execute("SET LOCAL lock_timeout = '$LOCK_TIMEOUT_MS'") }
                    c.prepareStatement("SELECT pg_advisory_xact_lock(?)").use { ps ->
                        ps.setLong(1, LOCK_KEY)
                        ps.executeQuery().use { it.next() }
                    }
                    val open = c.prepareStatement(
                        "SELECT count(*) FROM auth_challenges WHERE consumed_at IS NULL AND expires_at > ?"
                    ).use { ps ->
                        ps.setTimestamp(1, Timestamp.from(clock.instant()))
                        ps.executeQuery().use { rs ->
                            rs.next()
                            rs.getInt(1)
                        }
                    }
                    if (open >= cap) {
                        GateOutcome.Full
                    } else {
                        val issued: T? = issue()
                        GateOutcome.Done(issued)
                    }
                } finally {
                    try {
                        c.rollback()
                    } finally {
                        c.autoCommit = true
                    }
                }
            }
            return outcome
        } finally {
            jvmLock.unlock()
        }
    }

    companion object {
        /** Arbitrary constant namespace for this lock ("NXL5"). */
        const val LOCK_KEY: Long = 0x4E584C35L
        const val LOCK_TIMEOUT_MS = "3s"
    }
}
