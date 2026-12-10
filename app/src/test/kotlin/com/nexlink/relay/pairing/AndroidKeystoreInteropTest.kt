package com.nexlink.relay.pairing

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Base64

/**
 * Consumes the public-only fixture emitted by Android's real AndroidPairingKeyVault
 * instrumentation test. This is the cross-runtime proof: no Tink JVM key generation
 * is involved in the input keyset or signature.
 */
class AndroidKeystoreInteropTest {
    private val fixture by lazy {
        val stream = javaClass.getResourceAsStream("/g2a-android-relay-interop.json")
            ?: error("Missing Android-generated G2-A interoperability fixture")
        Json.parseToJsonElement(stream.bufferedReader().use { it.readText() }).jsonObject
    }

    private fun text(name: String) = fixture.getValue(name).jsonPrimitive.content
    private fun bytes(name: String) = Base64.getDecoder().decode(text(name))

    @Test
    fun parsesAndroidCleartextKeysetAndVerifiesAndroidTinkPopSignature() {
        assertEquals(1, fixture.getValue("formatVersion").jsonPrimitive.content.toInt())
        assertEquals("ED25519", text("keyTemplate"))

        val material = PublicKeyMaterial.fromTinkKeyset(bytes("encodedKeyset"))
        assertEquals(32, material.rawPublicKey.size)
        assertArrayEquals(bytes("fingerprint"), material.fingerprint)

        val expectedPreimage = Pop.preimage(
            purpose = PopPurpose.PAIRING_CREATE,
            serverId = text("serverId"),
            pairingId = text("pairingId"),
            deviceId = text("deviceId"),
            role = PairingRole.ADMIN,
            nonce = bytes("nonce"),
            challengeExpiresAtMillis = fixture.getValue("challengeExpiresAtMillis").jsonPrimitive.long,
            signerFingerprint = material.fingerprint,
            extra = bytes("codeHash")
        )
        assertArrayEquals(expectedPreimage, bytes("preimage"), "Android and Relay must construct identical PoP bytes")

        val signature = bytes("signature")
        assertEquals(69, signature.size, "Android Tink ED25519 must emit the TINK-prefixed signature")
        assertTrue(Pop.verify(material.rawPublicKey, material.tinkKeyId, expectedPreimage, signature))
    }

    @Test
    fun rejectsChangedMessageSignatureAndTinkKeyIdForAndroidFixture() {
        val material = PublicKeyMaterial.fromTinkKeyset(bytes("encodedKeyset"))
        val message = bytes("preimage")
        val signature = bytes("signature")

        assertFalse(Pop.verify(material.rawPublicKey, material.tinkKeyId, message + byteArrayOf(0), signature))

        val changedSignature = signature.copyOf().also {
            it[it.lastIndex] = (it.last().toInt() xor 1).toByte()
        }
        assertFalse(Pop.verify(material.rawPublicKey, material.tinkKeyId, message, changedSignature))

        assertFalse(Pop.verify(material.rawPublicKey, material.tinkKeyId xor 1L, message, signature))
    }
}
