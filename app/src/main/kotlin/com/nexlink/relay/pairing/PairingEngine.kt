package com.nexlink.relay.pairing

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

/**
 * Public key as the relay stores it. The only way to build one is from a serialized Tink public keyset:
 * the raw key and the Tink key id are derived from that keyset, never supplied separately.
 */
class PublicKeyMaterial private constructor(
    val keysetPublic: ByteArray,
    val rawPublicKey: ByteArray,
    val tinkKeyId: Long,
    val keyFormatVersion: Int
) {
    init {
        // Holds for every construction path, including the synthetic accessor the compiler generates:
        // the raw key and key id must be exactly what the keyset says.
        val fromKeyset = TinkPublicKeyset.parse(keysetPublic)
        require(MessageDigest.isEqual(fromKeyset.rawPublicKey, rawPublicKey)) { "raw key does not match the keyset" }
        require(fromKeyset.tinkKeyId == tinkKeyId) { "key id does not match the keyset" }
        require(fromKeyset.keyFormatVersion == keyFormatVersion) { "format version does not match the keyset" }
    }

    val fingerprint: ByteArray get() = KeyFingerprint.of(rawPublicKey)

    companion object {
        /** @throws IllegalArgumentException when the keyset is not exactly one ENABLED Ed25519/TINK public key. */
        fun fromTinkKeyset(keyset: ByteArray): PublicKeyMaterial {
            val parsed = TinkPublicKeyset.parse(keyset)
            return PublicKeyMaterial(keyset.copyOf(), parsed.rawPublicKey, parsed.tinkKeyId, parsed.keyFormatVersion)
        }
    }
}

class IssuedChallenge(val id: String, val nonce: ByteArray, val expiresAt: Instant)

enum class RejectReason { MALFORMED, CHALLENGE_INVALID, CODE_INVALID, PROOF_INVALID, CONFLICT, EXPIRED, NOT_ALLOWED, KEY_UNAVAILABLE }

sealed interface EnrollmentResult {
    /** `expiresAt` is the deadline of the new state. */
    data class Success(val expiresAt: Instant?) : EnrollmentResult
    /** An equivalent create request was already applied; same answer, no new rows. */
    data class Replayed(val expiresAt: Instant?) : EnrollmentResult
    /** All rejections look the same to the outside; the reason is for tests and internal logs only. */
    data class Rejected(val reason: RejectReason) : EnrollmentResult
    /** Too many wrong codes; nothing was read or changed. */
    data object Throttled : EnrollmentResult
}

/** Status query by a member of the pairing. The key is never sent: it is read from the pairing's own membership. */
/** Revocation by a member of the pairing (same shape as a status query). */
class RevokeRequest(
    val pairingId: String, val deviceId: String,
    val challengeId: String, val nonce: ByteArray, val signature: ByteArray
)

class StatusRequest(
    val pairingId: String, val deviceId: String,
    val challengeId: String, val nonce: ByteArray, val signature: ByteArray
)

/**
 * What a member may learn. [linkedDeviceId] and [linkedKeyset] are set only for the ADMIN while the pairing awaits
 * confirmation. [expiresAt] is set only while the pairing is waiting (PENDING / AWAITING_CONFIRMATION).
 */
class StatusView(
    val status: String, val role: PairingRole, val expiresAt: Instant?,
    val linkedDeviceId: String?, val linkedKeyset: ByteArray?
)

sealed interface StatusResult {
    data class Found(val view: StatusView) : StatusResult
    /** Every rejection looks the same to the outside; the reason is for tests and internal logs only. */
    data class Rejected(val reason: RejectReason) : StatusResult
}

class CreateRequest(
    val pairingId: String, val adminDeviceId: String, val admin: PublicKeyMaterial, val codeHash: ByteArray,
    val challengeId: String, val nonce: ByteArray, val signature: ByteArray
)

class ActivateRequest(
    val pairingId: String, val linkedDeviceId: String, val linked: PublicKeyMaterial, val code: ByteArray,
    val challengeId: String, val nonce: ByteArray, val signature: ByteArray, val source: String
)

class ConfirmRequest(
    val pairingId: String, val adminDeviceId: String, val linkedFingerprint: ByteArray,
    val challengeId: String, val nonce: ByteArray, val signature: ByteArray
)

/** In-memory sliding-window counter. Single relay instance only (documented limit of this phase). */
class FailureThrottle(private val limit: Int, private val window: Duration, private val clock: Clock) {
    private val events = HashMap<String, ArrayDeque<Instant>>()

    @Synchronized
    fun blocked(key: String): Boolean {
        val q = events[key] ?: return false
        prune(q)
        return q.size >= limit
    }

    @Synchronized
    fun record(key: String) {
        val q = events.getOrPut(key) { ArrayDeque() }
        prune(q)
        q.addLast(clock.instant())
    }

    private fun prune(q: ArrayDeque<Instant>) {
        val cutoff = clock.instant().minus(window)
        while (q.isNotEmpty() && !q.first().isAfter(cutoff)) q.removeFirst()
    }
}

/**
 * Pairing enrollment: challenges, create, activate, confirm. No HTTP here.
 *
 * Transaction rule: a request that passed the challenge checks ALWAYS consumes its nonce and commits
 * that, whatever the outcome. Success writes happen under a savepoint. An unexpected exception rolls
 * everything back (nothing consumed, the client retries with a fresh challenge).
 */
class PairingEngine(
    private val connect: () -> Connection,
    serverOrigin: String,
    private val clock: Clock = Clock.systemUTC(),
    private val random: SecureRandom = SecureRandom(),
    private val throttle: FailureThrottle = FailureThrottle(10, Duration.ofMinutes(10), clock),
    private val sourceThrottle: FailureThrottle = FailureThrottle(30, Duration.ofMinutes(10), clock),
    /** Test seam: called after the success writes, before commit. */
    private val beforeCommit: (() -> Unit)? = null
) {
    private val serverId = ServerId.normalize(serverOrigin)

    companion object {
        val CHALLENGE_TTL: Duration = Duration.ofSeconds(60)
        val PENDING_TTL: Duration = Duration.ofMinutes(10)
        val CONFIRM_TTL: Duration = Duration.ofMinutes(10)
        private val ID_RE = Regex("^[A-Za-z0-9._:-]+$")
        fun validPairingId(s: String) = s.length in 22..256 && ID_RE.matches(s)
        fun validDeviceId(s: String) = s.length in 1..256 && ID_RE.matches(s)
    }

    // ---- challenges -------------------------------------------------------------------------

    /** Returns null when the pairing is unknown (the caller answers with a generic decoy). */
    fun issueChallenge(purpose: PopPurpose, pairingId: String?): IssuedChallenge? {
        val bound = purpose != PopPurpose.PAIRING_CREATE && purpose != PopPurpose.SESSION
        if (bound != (pairingId != null)) return null
        val nonce = ByteArray(32).also(random::nextBytes)
        val id = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(18).also(random::nextBytes))
        val now = clock.instant().truncatedTo(ChronoUnit.MILLIS)
        val expires = now.plus(CHALLENGE_TTL)
        return try {
            transaction { c ->
                c.update(
                    "INSERT INTO auth_challenges(id,nonce_hash,purpose,pairing_id,created_at,expires_at) VALUES (?,?,?,?,?,?)",
                    id, sha256(nonce), purpose.name, pairingId, now, expires
                )
            }
            IssuedChallenge(id, nonce, expires)
        } catch (e: SQLException) {
            if (e.sqlState == "23503") null else throw e
        }
    }

    // ---- create -----------------------------------------------------------------------------

    fun createPairing(req: CreateRequest): EnrollmentResult {
        if (!validPairingId(req.pairingId) || !validDeviceId(req.adminDeviceId) || req.codeHash.size != 32) {
            return EnrollmentResult.Rejected(RejectReason.MALFORMED)
        }
        return transaction { c -> createTx(c, req) }
    }

    private fun createTx(c: Connection, req: CreateRequest): EnrollmentResult {
        val now = clock.instant().truncatedTo(ChronoUnit.MILLIS)
        val ch = consumeChallenge(c, req.challengeId, req.nonce, PopPurpose.PAIRING_CREATE, null, now)
            ?: return rejected(RejectReason.CHALLENGE_INVALID)
        val pre = Pop.preimage(
            PopPurpose.PAIRING_CREATE, serverId, req.pairingId, req.adminDeviceId, PairingRole.ADMIN,
            req.nonce, ch.expiresAt.toEpochMilli(), req.admin.fingerprint, req.codeHash
        )
        if (!Pop.verify(req.admin.rawPublicKey, req.admin.tinkKeyId, pre, req.signature)) {
            return rejected(RejectReason.PROOF_INVALID)
        }
        val existing = lockPairing(c, req.pairingId)
        if (existing != null) return replayOrConflict(c, req, existing, now)
        val expires = now.plus(PENDING_TTL)
        val sp = c.setSavepoint()
        try {
            c.update("INSERT INTO devices(device_id) VALUES (?) ON CONFLICT DO NOTHING", req.adminDeviceId)
            c.update(
                "INSERT INTO pairings(pairing_id,status,created_at,updated_at,expires_at) VALUES (?,'PENDING',?,?,?)",
                req.pairingId, now, now, expires
            )
            c.update("INSERT INTO pairing_members(pairing_id,role,device_id) VALUES (?, 'ADMIN', ?)", req.pairingId, req.adminDeviceId)
            insertKey(c, req.pairingId, PairingRole.ADMIN, req.adminDeviceId, req.admin)
            c.update(
                "INSERT INTO enrollment_codes(pairing_id,code_hash,created_at,expires_at) VALUES (?,?,?,?)",
                req.pairingId, req.codeHash, now, expires
            )
            audit(c, now, "PAIRING_CREATED", req.pairingId, req.adminDeviceId, PairingRole.ADMIN, req.admin.fingerprint)
            audit(c, now, "CODE_ISSUED", req.pairingId, req.adminDeviceId, PairingRole.ADMIN, null)
        } catch (e: SQLException) {
            if (e.sqlState != "23505") throw e
            c.rollback(sp)
            // Either a concurrent equivalent create committed first (pairing_id collision) or the key is
            // registered elsewhere. Re-read under lock: an equivalent request gets the same answer.
            val winner = lockPairing(c, req.pairingId) ?: return rejected(RejectReason.CONFLICT)
            return replayOrConflict(c, req, winner, now)
        }
        beforeCommit?.invoke()
        return EnrollmentResult.Success(expires)
    }

    /** An existing pairing answers an equivalent create again; anything else is a conflict. */
    private fun replayOrConflict(c: Connection, req: CreateRequest, existing: PairingRow, now: Instant): EnrollmentResult {
        if (expireIfDue(c, req.pairingId, existing, now)) return rejected(RejectReason.CONFLICT)
        val adminKey = activeKey(c, req.pairingId, PairingRole.ADMIN)
        val liveCode = liveCode(c, req.pairingId)
        val same = existing.status == "PENDING" && adminKey != null && liveCode != null &&
            adminKey.deviceId == req.adminDeviceId &&
            MessageDigest.isEqual(adminKey.fingerprint, req.admin.fingerprint) &&
            MessageDigest.isEqual(liveCode.hash, req.codeHash)
        return if (same) EnrollmentResult.Replayed(existing.expiresAt) else rejected(RejectReason.CONFLICT)
    }

    // ---- activate (linked device proves the code and its own key) ---------------------------

    fun activate(req: ActivateRequest): EnrollmentResult {
        if (!validPairingId(req.pairingId) || !validDeviceId(req.linkedDeviceId) || req.code.size < EnrollmentCode.MIN_BYTES) {
            return EnrollmentResult.Rejected(RejectReason.MALFORMED)
        }
        val pairingKey = "pairing:" + req.pairingId
        val sourceKey = "source:" + req.source
        if (throttle.blocked(pairingKey) || sourceThrottle.blocked(sourceKey)) return EnrollmentResult.Throttled
        val result = transaction { c -> activateTx(c, req) }
        if (result is EnrollmentResult.Rejected && result.reason == RejectReason.CODE_INVALID) {
            throttle.record(pairingKey)
            sourceThrottle.record(sourceKey)
        }
        return result
    }

    private fun activateTx(c: Connection, req: ActivateRequest): EnrollmentResult {
        val now = clock.instant().truncatedTo(ChronoUnit.MILLIS)
        val ch = consumeChallenge(c, req.challengeId, req.nonce, PopPurpose.PAIRING_ACTIVATE, req.pairingId, now)
            ?: return rejected(RejectReason.CHALLENGE_INVALID)
        val pairing = lockPairing(c, req.pairingId) ?: return rejected(RejectReason.CODE_INVALID)
        if (expireIfDue(c, req.pairingId, pairing, now)) return rejected(RejectReason.EXPIRED)
        if (pairing.status != "PENDING") return rejected(RejectReason.CONFLICT)
        val code = liveCode(c, req.pairingId) ?: return rejected(RejectReason.CODE_INVALID)
        if (!code.expiresAt.isAfter(now)) return rejected(RejectReason.CODE_INVALID)
        if (!MessageDigest.isEqual(sha256(req.code), code.hash)) return rejected(RejectReason.CODE_INVALID)
        // From here the sender holds the real code: a failed proof counts against the code itself.
        val admin = activeKey(c, req.pairingId, PairingRole.ADMIN) ?: return rejected(RejectReason.CONFLICT)
        if (admin.deviceId == req.linkedDeviceId) return rejected(RejectReason.CONFLICT)
        val pre = Pop.preimage(
            PopPurpose.PAIRING_ACTIVATE, serverId, req.pairingId, req.linkedDeviceId, PairingRole.LINKED,
            req.nonce, ch.expiresAt.toEpochMilli(), req.linked.fingerprint, code.hash + admin.fingerprint
        )
        if (!Pop.verify(req.linked.rawPublicKey, req.linked.tinkKeyId, pre, req.signature)) {
            c.update(
                "UPDATE enrollment_codes SET failed_attempts = failed_attempts + 1, " +
                    "invalidated_at = CASE WHEN failed_attempts + 1 >= max_attempts THEN ?::timestamptz ELSE NULL END WHERE id = ?",
                now, code.id
            )
            audit(c, now, "ENROLLMENT_REJECTED", req.pairingId, req.linkedDeviceId, PairingRole.LINKED, req.linked.fingerprint, "PROOF_INVALID")
            return rejected(RejectReason.PROOF_INVALID)
        }
        val sp = c.setSavepoint()
        val deadline = now.plus(CONFIRM_TTL)
        try {
            c.update("INSERT INTO devices(device_id) VALUES (?) ON CONFLICT DO NOTHING", req.linkedDeviceId)
            val used = c.update(
                "UPDATE enrollment_codes SET consumed_at = ?, consumed_by_device_id = ? " +
                    "WHERE id = ? AND consumed_at IS NULL AND superseded_at IS NULL AND invalidated_at IS NULL",
                now, req.linkedDeviceId, code.id
            )
            check(used == 1) { "code was not live under lock" }
            c.update("INSERT INTO pairing_members(pairing_id,role,device_id) VALUES (?, 'LINKED', ?)", req.pairingId, req.linkedDeviceId)
            insertKey(c, req.pairingId, PairingRole.LINKED, req.linkedDeviceId, req.linked)
            c.update(
                "UPDATE pairings SET status = 'AWAITING_CONFIRMATION', updated_at = ?, " +
                    "expires_at = LEAST(?::timestamptz, created_at + INTERVAL '40 minutes') WHERE pairing_id = ?",
                now, deadline, req.pairingId
            )
            audit(c, now, "CODE_CONSUMED", req.pairingId, req.linkedDeviceId, PairingRole.LINKED, req.linked.fingerprint)
            audit(c, now, "PAIRING_ACTIVATED", req.pairingId, req.linkedDeviceId, PairingRole.LINKED, req.linked.fingerprint)
        } catch (e: SQLException) {
            if (e.sqlState != "23505") throw e
            c.rollback(sp)
            return rejected(RejectReason.KEY_UNAVAILABLE)
        }
        beforeCommit?.invoke()
        return EnrollmentResult.Success(deadline)
    }

    // ---- confirm (admin accepts the linked key it fingerprinted itself) ---------------------

    fun confirm(req: ConfirmRequest): EnrollmentResult {
        if (!validPairingId(req.pairingId) || !validDeviceId(req.adminDeviceId) || req.linkedFingerprint.size != 32) {
            return EnrollmentResult.Rejected(RejectReason.MALFORMED)
        }
        return transaction { c -> confirmTx(c, req) }
    }

    private fun confirmTx(c: Connection, req: ConfirmRequest): EnrollmentResult {
        val now = clock.instant().truncatedTo(ChronoUnit.MILLIS)
        val ch = consumeChallenge(c, req.challengeId, req.nonce, PopPurpose.PAIRING_CONFIRM, req.pairingId, now)
            ?: return rejected(RejectReason.CHALLENGE_INVALID)
        val pairing = lockPairing(c, req.pairingId) ?: return rejected(RejectReason.NOT_ALLOWED)
        if (expireIfDue(c, req.pairingId, pairing, now)) return rejected(RejectReason.EXPIRED)
        if (pairing.status != "AWAITING_CONFIRMATION") return rejected(RejectReason.CONFLICT)
        val admin = activeKey(c, req.pairingId, PairingRole.ADMIN) ?: return rejected(RejectReason.CONFLICT)
        val linked = activeKey(c, req.pairingId, PairingRole.LINKED) ?: return rejected(RejectReason.CONFLICT)
        if (admin.deviceId != req.adminDeviceId) return rejected(RejectReason.NOT_ALLOWED)
        // Only the key the admin actually fingerprinted may be confirmed; a swap in between fails here.
        if (!MessageDigest.isEqual(linked.fingerprint, req.linkedFingerprint)) return rejected(RejectReason.CONFLICT)
        val pre = Pop.preimage(
            PopPurpose.PAIRING_CONFIRM, serverId, req.pairingId, req.adminDeviceId, PairingRole.ADMIN,
            req.nonce, ch.expiresAt.toEpochMilli(), admin.fingerprint, req.linkedFingerprint
        )
        if (!Pop.verify(admin.raw, admin.tinkKeyId, pre, req.signature)) return rejected(RejectReason.PROOF_INVALID)
        c.update(
            "UPDATE pairings SET status = 'ACTIVE', activated_at = ?, updated_at = ?, expires_at = NULL WHERE pairing_id = ?",
            now, now, req.pairingId
        )
        audit(c, now, "PAIRING_CONFIRMED", req.pairingId, req.adminDeviceId, PairingRole.ADMIN, admin.fingerprint)
        beforeCommit?.invoke()
        return EnrollmentResult.Success(null)
    }

    // ---- status (a member proves itself and reads the state; recovery after a lost response) -------

    fun status(req: StatusRequest): StatusResult {
        if (!validPairingId(req.pairingId) || !validDeviceId(req.deviceId)) {
            return StatusResult.Rejected(RejectReason.MALFORMED)
        }
        return transaction { c -> statusTx(c, req) }
    }

    /**
     * Same lock order as activate/confirm: challenge row, then pairing row. The nonce is consumed and committed
     * once the challenge checks pass (like every other proof); the only other write is the time-driven lazy expiry.
     * No other state is ever changed here.
     */
    private fun statusTx(c: Connection, req: StatusRequest): StatusResult {
        val now = clock.instant().truncatedTo(ChronoUnit.MILLIS)
        val ch = consumeChallenge(c, req.challengeId, req.nonce, PopPurpose.PAIRING_STATUS, req.pairingId, now)
            ?: return statusRejected(RejectReason.CHALLENGE_INVALID)
        val pairing = lockPairing(c, req.pairingId) ?: return statusRejected(RejectReason.NOT_ALLOWED)
        val expired = expireIfDue(c, req.pairingId, pairing, now)
        val status = if (expired) "EXPIRED" else pairing.status
        val waiting = status == "PENDING" || status == "AWAITING_CONFIRMATION"
        val expiresAt = if (waiting) pairing.expiresAt else null

        // The member's key comes from the membership in the database, never from the request.
        val member = memberKey(c, req.pairingId, req.deviceId) ?: return statusRejected(RejectReason.NOT_ALLOWED)
        // A revoked key may read the final state of its own pairing, nothing else. In every other state the key must be active.
        val terminal = status == "EXPIRED" || status == "REVOKED"
        if (member.keyStatus != "ACTIVE" && !terminal) return statusRejected(RejectReason.NOT_ALLOWED)

        val pre = Pop.preimage(
            PopPurpose.PAIRING_STATUS, serverId, req.pairingId, req.deviceId, member.role,
            req.nonce, ch.expiresAt.toEpochMilli(), member.fingerprint, ByteArray(0)
        )
        if (!Pop.verify(member.raw, member.tinkKeyId, pre, req.signature)) return statusRejected(RejectReason.PROOF_INVALID)

        var linkedDevice: String? = null
        var linkedKeyset: ByteArray? = null
        if (member.role == PairingRole.ADMIN && status == "AWAITING_CONFIRMATION") {
            val other = c.queryOne(
                "SELECT device_id, keyset_public FROM pairing_keys WHERE pairing_id = ? AND role = 'LINKED' AND status = 'ACTIVE'",
                req.pairingId
            ) { rs -> Pair(rs.getString(1), rs.getBytes(2)) }
            if (other != null) {
                linkedDevice = other.first
                linkedKeyset = other.second
            }
        }
        return StatusResult.Found(StatusView(status, member.role, expiresAt, linkedDevice, linkedKeyset))
    }

    private fun memberKey(c: Connection, pairingId: String, deviceId: String): MemberKey? = c.queryOne(
        "SELECT m.role, k.raw_public_key, k.fingerprint, k.tink_key_id, k.status " +
            "FROM pairing_members m JOIN pairing_keys k " +
            "ON k.pairing_id = m.pairing_id AND k.role = m.role AND k.device_id = m.device_id " +
            "WHERE m.pairing_id = ? AND m.device_id = ? ORDER BY k.key_generation DESC LIMIT 1",
        pairingId, deviceId
    ) { rs -> MemberKey(PairingRole.valueOf(rs.getString(1)), rs.getBytes(2), rs.getBytes(3), rs.getLong(4), rs.getString(5)) }

    private class MemberKey(val role: PairingRole, val raw: ByteArray, val fingerprint: ByteArray, val tinkKeyId: Long, val keyStatus: String)

    private fun statusRejected(r: RejectReason): StatusResult = StatusResult.Rejected(r)

    // ---- revoke (either member ends the pairing for good) ------------------------------------------

    fun revoke(req: RevokeRequest): EnrollmentResult {
        if (!validPairingId(req.pairingId) || !validDeviceId(req.deviceId)) {
            return EnrollmentResult.Rejected(RejectReason.MALFORMED)
        }
        return transaction { c -> revokeTx(c, req) }
    }

    /**
     * Same lock order as activate/confirm/status: challenge row, then pairing row. Everything the revocation changes is one
     * transaction: pairing, keys, live code, session grants, audit. A failed challenge or proof changes nothing except the
     * consumed nonce (and the time-driven lazy expiry). A pairing that is already REVOKED answers a member's repeat with
     * Replayed (no second audit event); an EXPIRED one is refused.
     */
    private fun revokeTx(c: Connection, req: RevokeRequest): EnrollmentResult {
        val now = clock.instant().truncatedTo(ChronoUnit.MILLIS)
        val ch = consumeChallenge(c, req.challengeId, req.nonce, PopPurpose.PAIRING_REVOKE, req.pairingId, now)
            ?: return rejected(RejectReason.CHALLENGE_INVALID)
        val pairing = lockPairing(c, req.pairingId) ?: return rejected(RejectReason.NOT_ALLOWED)
        val status = if (expireIfDue(c, req.pairingId, pairing, now)) "EXPIRED" else pairing.status

        val member = memberKey(c, req.pairingId, req.deviceId) ?: return rejected(RejectReason.NOT_ALLOWED)
        // A revoked key may only repeat a revocation that already happened (or learn that the pairing expired).
        val final = status == "REVOKED" || status == "EXPIRED"
        if (member.keyStatus != "ACTIVE" && !final) return rejected(RejectReason.NOT_ALLOWED)
        val pre = Pop.preimage(
            PopPurpose.PAIRING_REVOKE, serverId, req.pairingId, req.deviceId, member.role,
            req.nonce, ch.expiresAt.toEpochMilli(), member.fingerprint, ByteArray(0)
        )
        if (!Pop.verify(member.raw, member.tinkKeyId, pre, req.signature)) return rejected(RejectReason.PROOF_INVALID)

        if (status == "REVOKED") return EnrollmentResult.Replayed(null)
        if (status == "EXPIRED") return rejected(RejectReason.CONFLICT)

        c.update(
            "UPDATE pairings SET status = 'REVOKED', expires_at = NULL, revoked_at = ?, revoked_by_role = ?, updated_at = ? WHERE pairing_id = ?",
            now, member.role.name, now, req.pairingId
        )
        c.update("UPDATE pairing_keys SET status = 'REVOKED', revoked_at = ? WHERE pairing_id = ? AND status = 'ACTIVE'", now, req.pairingId)
        c.update(
            "UPDATE enrollment_codes SET invalidated_at = ? WHERE pairing_id = ? " +
                "AND consumed_at IS NULL AND superseded_at IS NULL AND invalidated_at IS NULL", now, req.pairingId
        )
        // The grant row is the authorisation; the device session itself belongs to the device and stays.
        c.update("DELETE FROM session_pairings WHERE pairing_id = ?", req.pairingId)
        audit(c, now, "PAIRING_REVOKED", req.pairingId, req.deviceId, member.role, member.fingerprint)
        beforeCommit?.invoke()
        return EnrollmentResult.Success(null)
    }

    // ---- shared building blocks -------------------------------------------------------------

    private fun rejected(r: RejectReason): EnrollmentResult = EnrollmentResult.Rejected(r)

    private class ChallengeRow(val expiresAt: Instant)

    /**
     * Locks the challenge, validates it and consumes its nonce. Returns null (and writes nothing) when
     * the challenge is unknown, used, expired, for another purpose/pairing, or the nonce is not the issued one.
     */
    private fun consumeChallenge(
        c: Connection, id: String, nonce: ByteArray, purpose: PopPurpose, pairingId: String?, now: Instant
    ): ChallengeRow? {
        if (nonce.size != 32) return null
        val row = c.queryOne(
            "SELECT nonce_hash, purpose, pairing_id, expires_at, consumed_at FROM auth_challenges WHERE id = ? FOR UPDATE", id
        ) { rs ->
            arrayOf<Any?>(rs.getBytes(1), rs.getString(2), rs.getString(3), rs.getTimestamp(4).toInstant(), rs.getTimestamp(5))
        } ?: return null
        val storedHash = row[0] as ByteArray
        val expiresAt = row[3] as Instant
        if (row[4] != null) return null
        if (!expiresAt.isAfter(now)) return null
        if (row[1] != purpose.name || row[2] != pairingId) return null
        if (!MessageDigest.isEqual(storedHash, sha256(nonce))) return null
        c.update("UPDATE auth_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL", now, id)
        return ChallengeRow(expiresAt)
    }

    private class PairingRow(val status: String, val expiresAt: Instant?)

    private fun lockPairing(c: Connection, id: String): PairingRow? =
        c.queryOne("SELECT status, expires_at FROM pairings WHERE pairing_id = ? FOR UPDATE", id) { rs ->
            PairingRow(rs.getString(1), rs.getTimestamp(2)?.toInstant())
        }

    /** Lazy expiry: a waiting pairing past its deadline becomes EXPIRED here, in the touching transaction. */
    private fun expireIfDue(c: Connection, id: String, p: PairingRow, now: Instant): Boolean {
        val waiting = p.status == "PENDING" || p.status == "AWAITING_CONFIRMATION"
        val due = p.expiresAt != null && !p.expiresAt.isAfter(now)
        if (!waiting || !due) return false
        c.update("UPDATE pairing_keys SET status = 'REVOKED', revoked_at = ? WHERE pairing_id = ? AND status = 'ACTIVE'", now, id)
        c.update(
            "UPDATE enrollment_codes SET invalidated_at = ? WHERE pairing_id = ? " +
                "AND consumed_at IS NULL AND superseded_at IS NULL AND invalidated_at IS NULL", now, id
        )
        c.update("UPDATE pairings SET status = 'EXPIRED', expires_at = NULL, updated_at = ? WHERE pairing_id = ?", now, id)
        audit(c, now, "PAIRING_EXPIRED", id, null, null, null)
        return true
    }

    private class KeyRow(val deviceId: String, val raw: ByteArray, val fingerprint: ByteArray, val tinkKeyId: Long)

    private fun activeKey(c: Connection, id: String, role: PairingRole): KeyRow? =
        c.queryOne(
            "SELECT device_id, raw_public_key, fingerprint, tink_key_id FROM pairing_keys WHERE pairing_id = ? AND role = ? AND status = 'ACTIVE'",
            id, role.name
        ) { rs -> KeyRow(rs.getString(1), rs.getBytes(2), rs.getBytes(3), rs.getLong(4)) }

    private class CodeRow(val id: Long, val hash: ByteArray, val expiresAt: Instant)

    private fun liveCode(c: Connection, id: String): CodeRow? =
        c.queryOne(
            "SELECT id, code_hash, expires_at FROM enrollment_codes WHERE pairing_id = ? " +
                "AND consumed_at IS NULL AND superseded_at IS NULL AND invalidated_at IS NULL FOR UPDATE", id
        ) { rs -> CodeRow(rs.getLong(1), rs.getBytes(2), rs.getTimestamp(3).toInstant()) }

    private fun insertKey(c: Connection, pairingId: String, role: PairingRole, deviceId: String, k: PublicKeyMaterial) {
        c.update(
            "INSERT INTO pairing_keys(pairing_id,role,device_id,algorithm,key_format_version,tink_key_id,key_generation," +
                "output_prefix,keyset_public,raw_public_key,fingerprint,status) " +
                "VALUES (?,?,?,'ED25519',?,?,1,'TINK',?,?,?,'ACTIVE')",
            pairingId, role.name, deviceId, k.keyFormatVersion, k.tinkKeyId, k.keysetPublic, k.rawPublicKey, k.fingerprint
        )
    }

    private fun audit(
        c: Connection, at: Instant, event: String, pairingId: String?, deviceId: String?,
        role: PairingRole?, fingerprint: ByteArray?, result: String? = null
    ) {
        c.update(
            "INSERT INTO audit_events(at,event,pairing_id,device_id,role,result_code,key_fingerprint) VALUES (?,?,?,?,?,?,?)",
            at, event, pairingId, deviceId, role?.name, result, fingerprint
        )
    }

    private fun <T> transaction(block: (Connection) -> T): T {
        val c = connect()
        try {
            c.autoCommit = false
            val r = block(c)
            c.commit()
            return r
        } catch (e: Throwable) {
            runCatching { c.rollback() }
            throw e
        } finally {
            runCatching { c.close() }
        }
    }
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
