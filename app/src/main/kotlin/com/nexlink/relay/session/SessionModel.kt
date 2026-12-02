package com.nexlink.relay.session

import java.util.concurrent.ConcurrentHashMap

data class SessionRecord(
    val id: String,
    val deviceId: String,
    val tokenHash: String,
    val issuedAtMillis: Long,
    val expiresAtMillis: Long,
    val revokedAtMillis: Long? = null
)

/**
 * Persistence boundary for sessions. Phase 2A ships only the in-memory implementation: the
 * database schema is not approved yet, so no SQL implementation exists.
 */
interface SessionStore {
    fun save(record: SessionRecord)
    fun findByTokenHash(tokenHash: String): SessionRecord?
    /** Returns true only if the session existed and was not already revoked. */
    fun revoke(sessionId: String, atMillis: Long): Boolean
    /** Returns how many previously live sessions of the device were revoked. */
    fun revokeAllForDevice(deviceId: String, atMillis: Long): Int
}

/** Test and local-development store. Not durable: sessions vanish on restart. */
class InMemorySessionStore : SessionStore {
    private val byId = ConcurrentHashMap<String, SessionRecord>()
    private val idByHash = ConcurrentHashMap<String, String>()

    override fun save(record: SessionRecord) {
        byId[record.id] = record
        idByHash[record.tokenHash] = record.id
    }

    override fun findByTokenHash(tokenHash: String): SessionRecord? =
        idByHash[tokenHash]?.let { byId[it] }

    override fun revoke(sessionId: String, atMillis: Long): Boolean {
        var changed = false
        byId.computeIfPresent(sessionId) { _, current ->
            if (current.revokedAtMillis == null) {
                changed = true
                current.copy(revokedAtMillis = atMillis)
            } else {
                current
            }
        }
        return changed
    }

    override fun revokeAllForDevice(deviceId: String, atMillis: Long): Int {
        var count = 0
        for (id in byId.keys.toList()) {
            byId.computeIfPresent(id) { _, current ->
                if (current.deviceId == deviceId && current.revokedAtMillis == null) {
                    count++
                    current.copy(revokedAtMillis = atMillis)
                } else {
                    current
                }
            }
        }
        return count
    }

    /** Test helper: everything the store holds, to prove no raw token is kept. */
    fun snapshot(): List<SessionRecord> = byId.values.toList()
}

/** Whether a device is currently allowed to hold sessions (ACTIVE in the device registry). */
fun interface DeviceDirectory {
    fun isActive(deviceId: String): Boolean
}

enum class RejectReason {
    MALFORMED,
    UNKNOWN_TOKEN,
    EXPIRED,
    REVOKED,
    DEVICE_NOT_ACTIVE,
    DEVICE_MISMATCH
}

sealed interface AuthResult {
    data class Authenticated(
        val deviceId: String,
        val sessionId: String,
        val expiresAtMillis: Long
    ) : AuthResult

    data class Rejected(val reason: RejectReason) : AuthResult
}

class DeviceNotActiveException(message: String) : Exception(message)
