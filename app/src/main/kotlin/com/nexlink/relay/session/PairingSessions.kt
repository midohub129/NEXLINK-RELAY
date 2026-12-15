package com.nexlink.relay.session

import com.nexlink.relay.pairing.PairingEngine
import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.Pop
import com.nexlink.relay.pairing.PopPurpose
import com.nexlink.relay.pairing.ServerId
import java.security.MessageDigest
import java.security.SecureRandom
import java.sql.Connection
import java.sql.PreparedStatement
import java.sql.ResultSet
import java.sql.SQLException
import java.sql.Timestamp
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import kotlin.coroutines.cancellation.CancellationException

/** One proof of possession for one pairing. */
class SessionProof(val pairingId: String, val pop: ByteArray)

class SessionRequest(
    val deviceId: String,
    val challengeId: String,
    val nonce: ByteArray,
    val proofs: List<SessionProof>
)

sealed interface SessionIssueResult {
    /** [expiresAtMillis] is the expiry the database wrote (database clock). */
    class Issued(val token: SessionToken, val expiresAtMillis: Long, val grants: List<String>) : SessionIssueResult

    /** Every refusal looks the same to the outside; there is no reason code on purpose. */
    data object Rejected : SessionIssueResult
}

/**
 * The outcome of the challenge COMMIT is unknown (the statement failed while or after it was sent). The challenge may or
 * may not be consumed. Nothing is issued, nothing is retried and the challenge is not read again: the client must ask for a
 * fresh challenge. It is an [SQLException] so the HTTP layer answers 503 without any detail.
 */
class CommitOutcomeUnknownException(cause: Throwable) : SQLException("commit outcome unknown", cause)

/** The COMMIT of the challenge transaction. A seam so tests can fail around the real commit; production just commits. */
fun interface CommitStep {
    fun run(c: Connection)
}

/**
 * Per-pairing session grants (H4).
 *
 * Issuing is two transactions on purpose:
 *  1. consume the challenge and COMMIT (a refused issue must still burn the challenge);
 *  2. take the pairing rows FOR SHARE, verify every proof against the member key stored in the database, insert the session
 *     and its grants, COMMIT. Any failure rolls the whole second transaction back; the challenge stays consumed.
 *
 * Session time is the database clock (`now()`); the 60 s challenge validity uses the application clock like every other
 * operation. The raw token is never stored or logged; only its SHA-256 bytes are.
 */
class PairingSessions(
    private val connect: () -> Connection,
    serverOrigin: String,
    private val clock: Clock = Clock.systemUTC(),
    private val random: SecureRandom = SecureRandom(),
    private val ttl: Duration = DEFAULT_TTL,
    /** Test seam: the COMMIT of the challenge transaction. */
    private val consumeCommit: CommitStep = CommitStep { it.commit() },
    /** Test seam: between the two transactions. */
    private val afterConsume: (() -> Unit)? = null,
    /** Test seam: after the session and grants are written, before their COMMIT. */
    private val beforeIssueCommit: (() -> Unit)? = null
) {
    // The very same normalisation the pairing engine applies to the same raw origin.
    private val serverId = ServerId.normalize(serverOrigin)

    init {
        require(!ttl.isNegative && !ttl.isZero && ttl <= MAX_TTL) { "session ttl must be in (0, 1h]" }
    }

    companion object {
        val DEFAULT_TTL: Duration = Duration.ofMinutes(15)
        val MAX_TTL: Duration = Duration.ofHours(1)
        const val MAX_PROOFS = 8
    }

    // ---- issue ---------------------------------------------------------------------------------

    fun issue(req: SessionRequest): SessionIssueResult {
        if (!PairingEngine.validDeviceId(req.deviceId) || req.nonce.size != 32) return SessionIssueResult.Rejected
        if (req.proofs.isEmpty() || req.proofs.size > MAX_PROOFS) return SessionIssueResult.Rejected
        if (req.proofs.any { !PairingEngine.validPairingId(it.pairingId) }) return SessionIssueResult.Rejected
        if (req.proofs.map { it.pairingId }.toSet().size != req.proofs.size) return SessionIssueResult.Rejected

        val challengeExpiry = consumeChallenge(req) ?: return SessionIssueResult.Rejected
        afterConsume?.invoke()
        return issueTx(req, challengeExpiry)
    }

    /** Transaction 1. Returns the challenge expiry, or null when the challenge is not valid (nothing was written). */
    private fun consumeChallenge(req: SessionRequest): Instant? {
        val c = connect()
        try {
            c.autoCommit = false
            val now = clock.instant().truncatedTo(ChronoUnit.MILLIS)
            val row = c.queryOne(
                "SELECT nonce_hash, purpose, pairing_id, expires_at, consumed_at FROM auth_challenges WHERE id = ? FOR UPDATE",
                req.challengeId
            ) { rs ->
                arrayOf<Any?>(rs.getBytes(1), rs.getString(2), rs.getString(3), rs.getTimestamp(4).toInstant(), rs.getTimestamp(5))
            }
            if (row == null) {
                runCatching { c.rollback() }
                return null
            }
            val expiresAt = row[3] as Instant
            val valid = row[4] == null &&
                expiresAt.isAfter(now) &&
                row[1] == PopPurpose.SESSION.name &&
                row[2] == null &&
                MessageDigest.isEqual(row[0] as ByteArray, MessageDigest.getInstance("SHA-256").digest(req.nonce))
            if (!valid) {
                runCatching { c.rollback() }
                return null
            }
            c.update("UPDATE auth_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL", now, req.challengeId)
            try {
                consumeCommit.run(c)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                // The COMMIT may or may not have taken effect: never continue as if the challenge were still usable.
                throw CommitOutcomeUnknownException(e)
            }
            return expiresAt
        } catch (e: Throwable) {
            runCatching { c.rollback() }
            throw e
        } finally {
            runCatching { c.close() }
        }
    }

    private class Verified(val pairingId: String, val keyId: Long)

    /** Transaction 2. */
    private fun issueTx(req: SessionRequest, challengeExpiry: Instant): SessionIssueResult {
        val c = connect()
        try {
            c.autoCommit = false
            // Ascending order so two issues over overlapping sets can never wait on each other; FOR SHARE so concurrent
            // issues do not serialise, while a revoke (FOR UPDATE) waits for us or is seen by us.
            for (id in req.proofs.map { it.pairingId }.sorted()) {
                val status = c.queryOne("SELECT status FROM pairings WHERE pairing_id = ? FOR SHARE", id) { it.getString(1) }
                if (status != "ACTIVE") {
                    c.rollback()
                    return SessionIssueResult.Rejected
                }
            }
            val verified = ArrayList<Verified>(req.proofs.size)
            for (proof in req.proofs) {
                val m = c.queryOne(
                    "SELECT m.role, k.id, k.raw_public_key, k.fingerprint, k.tink_key_id, k.status " +
                        "FROM pairing_members m JOIN pairing_keys k " +
                        "ON k.pairing_id = m.pairing_id AND k.role = m.role AND k.device_id = m.device_id " +
                        "WHERE m.pairing_id = ? AND m.device_id = ? ORDER BY k.key_generation DESC LIMIT 1",
                    proof.pairingId, req.deviceId
                ) { rs ->
                    Member(PairingRole.valueOf(rs.getString(1)), rs.getLong(2), rs.getBytes(3), rs.getBytes(4), rs.getLong(5), rs.getString(6))
                }
                if (m == null || m.status != "ACTIVE") {
                    c.rollback()
                    return SessionIssueResult.Rejected
                }
                val pre = Pop.preimage(
                    PopPurpose.SESSION, serverId, proof.pairingId, req.deviceId, m.role,
                    req.nonce, challengeExpiry.toEpochMilli(), m.fingerprint, ByteArray(0)
                )
                if (!Pop.verify(m.raw, m.tinkKeyId, pre, proof.pop)) {
                    c.rollback()
                    return SessionIssueResult.Rejected
                }
                verified.add(Verified(proof.pairingId, m.keyId))
            }

            val token = SessionToken.generate(random)
            val sessionId = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(18).also(random::nextBytes))
            // issued_at and expires_at come from the database clock, in this transaction.
            val expiresAt = c.queryOne(
                "INSERT INTO device_sessions (id, device_id, token_hash, issued_at, expires_at) " +
                    "VALUES (?, ?, ?, now(), now() + make_interval(secs => ?::double precision)) RETURNING expires_at",
                sessionId, req.deviceId, hashOf(token.reveal()), ttl.seconds.toDouble()
            ) { it.getTimestamp(1).toInstant() } ?: throw SQLException("session insert returned no row")
            for (v in verified) {
                c.update(
                    "INSERT INTO session_pairings (session_id, device_id, pairing_id, key_id) VALUES (?, ?, ?, ?)",
                    sessionId, req.deviceId, v.pairingId, v.keyId
                )
            }
            beforeIssueCommit?.invoke()
            c.commit()
            return SessionIssueResult.Issued(token, expiresAt.toEpochMilli(), verified.map { it.pairingId })
        } catch (e: Throwable) {
            runCatching { c.rollback() }
            throw e
        } finally {
            runCatching { c.close() }
        }
    }

    private class Member(
        val role: PairingRole, val keyId: Long, val raw: ByteArray, val fingerprint: ByteArray, val tinkKeyId: Long, val status: String
    )

    // ---- per-request authorisation -------------------------------------------------------------

    /**
     * ONE statement, no cache: the session is not revoked and not expired (database clock), it belongs to [deviceId], it has a
     * grant for [pairingId], the pairing is ACTIVE and the granted key is ACTIVE. Returns the member's role, or null.
     */
    fun authorize(token: String, deviceId: String, pairingId: String): PairingRole? {
        if (token.isBlank() || token.length > SessionToken.MAX_CHARS) return null
        if (!PairingEngine.validDeviceId(deviceId) || !PairingEngine.validPairingId(pairingId)) return null
        val c = connect()
        try {
            c.autoCommit = true
            return c.queryOne(
                "SELECT m.role FROM device_sessions s " +
                    "JOIN session_pairings g ON g.session_id = s.id AND g.device_id = s.device_id " +
                    "JOIN pairings p ON p.pairing_id = g.pairing_id " +
                    "JOIN pairing_keys k ON k.id = g.key_id " +
                    "JOIN pairing_members m ON m.pairing_id = g.pairing_id AND m.device_id = g.device_id AND m.role = k.role " +
                    "WHERE s.token_hash = ? AND s.device_id = ? AND g.pairing_id = ? " +
                    "AND s.revoked_at IS NULL AND s.expires_at > now() AND p.status = 'ACTIVE' AND k.status = 'ACTIVE'",
                hashOf(token), deviceId, pairingId
            ) { PairingRole.valueOf(it.getString(1)) }
        } finally {
            runCatching { c.close() }
        }
    }

    private fun hashOf(token: String): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(token.toByteArray(Charsets.UTF_8))
}

private fun Connection.bind(sql: String, args: Array<out Any?>): PreparedStatement {
    val ps = prepareStatement(sql)
    args.forEachIndexed { i, a ->
        when (a) {
            is Instant -> ps.setTimestamp(i + 1, Timestamp.from(a))
            is ByteArray -> ps.setBytes(i + 1, a)
            else -> ps.setObject(i + 1, a)
        }
    }
    return ps
}

private fun Connection.update(sql: String, vararg args: Any?): Int = bind(sql, args).use { it.executeUpdate() }

private fun <T> Connection.queryOne(sql: String, vararg args: Any?, map: (ResultSet) -> T): T? =
    bind(sql, args).use { ps -> ps.executeQuery().use { rs -> if (rs.next()) map(rs) else null } }
