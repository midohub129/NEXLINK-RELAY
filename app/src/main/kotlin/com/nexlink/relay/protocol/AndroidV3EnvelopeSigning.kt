package com.nexlink.relay.protocol

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.charset.StandardCharsets

/**
 * Byte-for-byte implementation of Android RelayEnvelope.signingBytes() for Protocol v3.
 *
 * This is a compatibility primitive only; key parsing and Ed25519 verification are
 * deliberately separate so they can be implemented against the authenticated Tink
 * public keyset stored for the sender's pairing.
 */
object AndroidV3EnvelopeSigning {
    const val PROTOCOL_VERSION = 3
    private const val SIGNING_DOMAIN = "NEXLINK-RELAY-ENVELOPE"

    fun signingBytes(
        messageId: String,
        pairingId: String,
        keyEpoch: Int,
        senderDeviceId: String,
        recipientDeviceId: String,
        messageType: String,
        sentAt: Long,
        ciphertext: String
    ): ByteArray {
        require(messageId.isNotBlank())
        require(pairingId.isNotBlank())
        require(keyEpoch > 0)
        require(senderDeviceId.isNotBlank())
        require(recipientDeviceId.isNotBlank())
        require(messageType.isNotBlank())
        require(sentAt > 0L)
        require(ciphertext.isNotBlank())

        return ByteArrayOutputStream().use { bytes ->
            DataOutputStream(bytes).use { output ->
                writeString(output, SIGNING_DOMAIN)
                output.writeInt(PROTOCOL_VERSION)
                writeString(output, messageId)
                writeString(output, pairingId)
                output.writeInt(keyEpoch)
                writeString(output, senderDeviceId)
                writeString(output, recipientDeviceId)
                writeString(output, messageType)
                output.writeLong(sentAt)
                writeString(output, ciphertext)
                output.flush()
            }
            bytes.toByteArray()
        }
    }

    private fun writeString(output: DataOutputStream, value: String) {
        val encoded = value.toByteArray(StandardCharsets.UTF_8)
        output.writeInt(encoded.size)
        output.write(encoded)
    }
}
