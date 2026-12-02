package com.nexlink.relay.session

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** An opaque bearer token. The raw value exists only in memory and is never logged. */
class SessionToken private constructor(private val raw: String) {
    fun reveal(): String = raw
    override fun toString(): String = "SessionToken([REDACTED])"

    companion object {
        const val RANDOM_BYTES = 32
        // Base64url of 32 bytes without padding is 43 chars; anything much longer is not ours.
        const val MAX_CHARS = 128

        fun generate(random: SecureRandom): SessionToken {
            val bytes = ByteArray(RANDOM_BYTES).also { random.nextBytes(it) }
            return SessionToken(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes))
        }
    }
}

/** Only this hash is stored; a leaked store cannot be replayed as tokens. */
object TokenHasher {
    fun hash(token: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(token.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
}
