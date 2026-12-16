package com.nexlink.relay.pairing

import java.io.ByteArrayOutputStream
import java.net.IDN
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

enum class PopPurpose { PAIRING_CREATE, PAIRING_ACTIVATE, PAIRING_CONFIRM, CODE_REISSUE, PAIRING_REVOKE, SESSION, PAIRING_STATUS }

enum class PairingRole { ADMIN, LINKED }

internal fun sha256(vararg parts: ByteArray): ByteArray {
    val md = MessageDigest.getInstance("SHA-256")
    parts.forEach { md.update(it) }
    return md.digest()
}

internal fun int32(v: Int): ByteArray = ByteBuffer.allocate(4).putInt(v).array()

internal fun int64(v: Long): ByteArray = ByteBuffer.allocate(8).putLong(v).array()

/** length-prefixed: int32 big-endian length, then the bytes. */
internal fun lp(b: ByteArray): ByteArray = int32(b.size) + b

internal fun lp(s: String): ByteArray = lp(s.toByteArray(Charsets.UTF_8))

/** Key fingerprint: SHA-256( lp("NEXLINK-KEY-FP") || int32(1) || lp("ED25519") || lp(raw32) ). */
object KeyFingerprint {
    fun of(rawPublicKey: ByteArray): ByteArray {
        require(rawPublicKey.size == 32) { "raw Ed25519 key must be 32 bytes" }
        return sha256(lp("NEXLINK-KEY-FP"), int32(1), lp("ED25519"), lp(rawPublicKey))
    }
}

/** Proof-of-possession encoding and verification. Never shares bytes with the envelope signingBytes. */
object Pop {
    fun preimage(
        purpose: PopPurpose,
        serverId: String,
        pairingId: String,
        deviceId: String,
        role: PairingRole,
        nonce: ByteArray,
        challengeExpiresAtMillis: Long,
        signerFingerprint: ByteArray,
        extra: ByteArray
    ): ByteArray {
        require(nonce.size == 32) { "nonce must be 32 bytes" }
        require(signerFingerprint.size == 32) { "fingerprint must be 32 bytes" }
        val out = ByteArrayOutputStream()
        out.write(lp("NEXLINK-RELAY-POP"))
        out.write(int32(1))
        out.write(lp(purpose.name))
        out.write(lp(serverId))
        out.write(lp(pairingId))
        out.write(lp(deviceId))
        out.write(lp(role.name))
        out.write(lp(nonce))
        out.write(int64(challengeExpiresAtMillis))
        out.write(lp(signerFingerprint))
        out.write(lp(extra))
        return out.toByteArray()
    }

    private val ed25519X509Prefix = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)

    /**
     * Accepts a plain 64-byte Ed25519 signature, or the Tink TINK-prefixed form
     * (0x01 || int32 tinkKeyId || 64 bytes) whose key id must match the registered key.
     */
    fun verify(rawPublicKey: ByteArray, tinkKeyId: Long, message: ByteArray, signature: ByteArray): Boolean {
        if (rawPublicKey.size != 32) return false
        val sig = when (signature.size) {
            64 -> signature
            69 -> {
                if (signature[0] != 1.toByte()) return false
                val id = ByteBuffer.wrap(signature, 1, 4).int.toLong() and 0xffffffffL
                if (id != (tinkKeyId and 0xffffffffL)) return false
                signature.copyOfRange(5, 69)
            }
            else -> return false
        }
        return try {
            val pub = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(ed25519X509Prefix + rawPublicKey))
            Signature.getInstance("Ed25519").run {
                initVerify(pub)
                update(message)
                verify(sig)
            }
        } catch (e: Exception) {
            false
        }
    }
}

/** Canonical form of the relay origin used inside every proof: https://host[:port], nothing else. */
object ServerId {
    private val origin = Regex("^(https|wss)://([^/:?#@\\[\\]\\s]+)(?::([0-9]{1,5}))?/?$", RegexOption.IGNORE_CASE)

    fun normalize(input: String): String {
        val m = origin.matchEntire(input.trim()) ?: throw IllegalArgumentException("invalid serverId")
        val host = IDN.toASCII(m.groupValues[2], IDN.ALLOW_UNASSIGNED).lowercase()
        require(host.isNotEmpty()) { "serverId needs a host" }
        val portText = m.groupValues[3]
        val port = if (portText.isEmpty()) 443 else portText.toInt()
        require(port in 1..65535) { "invalid port" }
        return if (port == 443) "https://$host" else "https://$host:$port"
    }
}

/** Enrollment codes: 128-bit random, only the SHA-256 is ever stored. */
object EnrollmentCode {
    const val MIN_BYTES = 16

    fun generate(random: java.security.SecureRandom): ByteArray = ByteArray(MIN_BYTES).also(random::nextBytes)

    fun hash(code: ByteArray): ByteArray = sha256(code)
}
