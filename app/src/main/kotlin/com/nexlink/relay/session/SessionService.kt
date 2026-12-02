package com.nexlink.relay.session

import java.security.SecureRandom
import java.util.UUID

/**
 * Session lifecycle for devices the registry already vouches for. How a device first proves
 * its identity (enrollment) is deliberately NOT here: that contract is undecided.
 *
 * Identity of a connection comes from the token, never from a client-sent device id. The
 * claimed id is only checked for consistency.
 */
class SessionService(
    private val store: SessionStore,
    private val devices: DeviceDirectory,
    private val clock: () -> Long = System::currentTimeMillis,
    private val ttlMillis: Long = DEFAULT_TTL_MILLIS,
    private val random: SecureRandom = SecureRandom()
) {
    init {
        require(ttlMillis in 1..MAX_TTL_MILLIS) { "Session lifetime must be within 1 ms and 1 hour" }
    }

    class IssuedSession(
        val token: SessionToken,
        val sessionId: String,
        val deviceId: String,
        val expiresAtMillis: Long
    )

    fun issue(deviceId: String): IssuedSession {
        require(isAcceptableDeviceId(deviceId)) { "Invalid device id" }
        if (!devices.isActive(deviceId)) {
            throw DeviceNotActiveException("Device is not active")
        }
        val now = clock()
        val token = SessionToken.generate(random)
        val record = SessionRecord(
            id = UUID.randomUUID().toString(),
            deviceId = deviceId,
            tokenHash = TokenHasher.hash(token.reveal()),
            issuedAtMillis = now,
            expiresAtMillis = now + ttlMillis
        )
        store.save(record)
        return IssuedSession(token, record.id, deviceId, record.expiresAtMillis)
    }

    fun authenticate(token: String?, claimedDeviceId: String?): AuthResult {
        if (token.isNullOrBlank() || token.length > SessionToken.MAX_CHARS) return reject(RejectReason.MALFORMED)
        if (claimedDeviceId == null || !isAcceptableDeviceId(claimedDeviceId)) return reject(RejectReason.MALFORMED)

        val record = store.findByTokenHash(TokenHasher.hash(token)) ?: return reject(RejectReason.UNKNOWN_TOKEN)
        if (record.revokedAtMillis != null) return reject(RejectReason.REVOKED)
        if (clock() >= record.expiresAtMillis) return reject(RejectReason.EXPIRED)
        if (record.deviceId != claimedDeviceId) return reject(RejectReason.DEVICE_MISMATCH)
        if (!devices.isActive(record.deviceId)) return reject(RejectReason.DEVICE_NOT_ACTIVE)

        return AuthResult.Authenticated(record.deviceId, record.id, record.expiresAtMillis)
    }

    fun revokeSession(sessionId: String): Boolean = store.revoke(sessionId, clock())

    fun revokeDevice(deviceId: String): Int = store.revokeAllForDevice(deviceId, clock())

    private fun reject(reason: RejectReason): AuthResult = AuthResult.Rejected(reason)

    private fun isAcceptableDeviceId(id: String): Boolean =
        id.isNotBlank() && id.length <= MAX_DEVICE_ID_CHARS && id.none { it.isISOControl() }

    companion object {
        const val DEFAULT_TTL_MILLIS = 15 * 60 * 1000L
        const val MAX_TTL_MILLIS = 60 * 60 * 1000L
        const val MAX_DEVICE_ID_CHARS = 256
    }
}
