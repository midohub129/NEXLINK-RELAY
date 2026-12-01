package com.nexlink.relay.protocol

import com.google.crypto.tink.BinaryKeysetReader
import com.google.crypto.tink.CleartextKeysetHandle
import com.google.crypto.tink.HybridDecrypt
import com.google.crypto.tink.PublicKeyVerify
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.signature.SignatureConfig
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.util.Base64

/**
 * Cross-platform proof: consumes a fixture emitted by the real Android instrumentation
 * test using the app's Tink key templates, HPKE context and RelayEnvelope signing bytes.
 *
 * The fixture intentionally contains a disposable recipient private key so the Relay
 * test can decrypt Android-produced ciphertext. It is test-only material and MUST NOT
 * be used by the application or any production environment.
 */
class AndroidV3InteropFixtureTest {
    private val fixture by lazy {
        val stream = javaClass.classLoader.getResourceAsStream("interop/android-v3-interop-fixture.json")
            ?: error("Android-generated interoperability fixture is missing")
        stream.bufferedReader(StandardCharsets.UTF_8).use { Json.parseToJsonElement(it.readText()).jsonObject }
    }

    private val envelope by lazy { fixture.getValue("envelope").jsonObject }

    @Test
    fun verifiesAndroidTinkEd25519SignatureFromExportedPublicKeyset() {
        val publicKeyset = Base64.getDecoder().decode(
            fixture.getValue("senderSigningPublicKeysetBase64").jsonPrimitive.content
        )
        val verifier = CleartextKeysetHandle.read(BinaryKeysetReader.withBytes(publicKeyset))
            .getPrimitive(PublicKeyVerify::class.java)

        verifier.verify(signatureBytes(), signingBytes())
    }

    @Test
    fun decryptsAndroidTinkHpkeCiphertextUsingExactV3Context() {
        val privateKeyset = Base64.getDecoder().decode(
            fixture.getValue("recipientHpkePrivateKeysetBase64").jsonPrimitive.content
        )
        val decryptor = CleartextKeysetHandle.read(BinaryKeysetReader.withBytes(privateKeyset))
            .getPrimitive(HybridDecrypt::class.java)
        val plaintext = fixture.getValue("plaintextUtf8").jsonPrimitive.content
            .toByteArray(StandardCharsets.UTF_8)

        val decrypted = decryptor.decrypt(
            Base64.getDecoder().decode(envelope.getValue("ciphertext").jsonPrimitive.content),
            hpkeContextInfo()
        )

        assertArrayEquals(plaintext, decrypted)
    }

    @Test
    fun rejectsTamperedSignedEnvelopeField() {
        val publicKeyset = Base64.getDecoder().decode(
            fixture.getValue("senderSigningPublicKeysetBase64").jsonPrimitive.content
        )
        val verifier = CleartextKeysetHandle.read(BinaryKeysetReader.withBytes(publicKeyset))
            .getPrimitive(PublicKeyVerify::class.java)

        assertThrows(GeneralSecurityException::class.java) {
            verifier.verify(
                signatureBytes(),
                signingBytes(messageType = envelope.getValue("messageType").jsonPrimitive.content + "-TAMPERED")
            )
        }
    }

    @Test
    fun rejectsTamperedHpkeContext() {
        val privateKeyset = Base64.getDecoder().decode(
            fixture.getValue("recipientHpkePrivateKeysetBase64").jsonPrimitive.content
        )
        val decryptor = CleartextKeysetHandle.read(BinaryKeysetReader.withBytes(privateKeyset))
            .getPrimitive(HybridDecrypt::class.java)

        assertThrows(GeneralSecurityException::class.java) {
            decryptor.decrypt(
                Base64.getDecoder().decode(envelope.getValue("ciphertext").jsonPrimitive.content),
                hpkeContextInfo(messageId = envelope.getValue("messageId").jsonPrimitive.content + "-TAMPERED")
            )
        }
    }

    @Test
    fun fixtureUsesAndroidV3EnvelopeSchema() {
        assertEquals(1, fixture.getValue("fixtureFormatVersion").jsonPrimitive.int)
        assertEquals(3, envelope.getValue("protocolVersion").jsonPrimitive.int)
        assertEquals("TEST-ONLY PRIVATE KEY. NEVER USE IN PRODUCTION.", fixture.getValue("warning").jsonPrimitive.content)
        assertEquals(4, envelope.getValue("keyEpoch").jsonPrimitive.int)
    }

    private fun signatureBytes(): ByteArray =
        Base64.getDecoder().decode(envelope.getValue("signature").jsonPrimitive.content)

    private fun signingBytes(
        messageType: String = envelope.getValue("messageType").jsonPrimitive.content
    ): ByteArray = AndroidV3EnvelopeSigning.signingBytes(
        messageId = envelope.getValue("messageId").jsonPrimitive.content,
        pairingId = envelope.getValue("pairingId").jsonPrimitive.content,
        keyEpoch = envelope.getValue("keyEpoch").jsonPrimitive.int,
        senderDeviceId = envelope.getValue("senderDeviceId").jsonPrimitive.content,
        recipientDeviceId = envelope.getValue("recipientDeviceId").jsonPrimitive.content,
        messageType = messageType,
        sentAt = envelope.getValue("sentAt").jsonPrimitive.long,
        ciphertext = envelope.getValue("ciphertext").jsonPrimitive.content
    )

    private fun hpkeContextInfo(
        messageId: String = envelope.getValue("messageId").jsonPrimitive.content
    ): ByteArray = ByteArrayOutputStream().use { bytes ->
        DataOutputStream(bytes).use { output ->
            output.writeInt(3) // Android HPKE context format version
            output.writeInt(3) // Relay protocol version
            writeString(output, messageId)
            writeString(output, envelope.getValue("pairingId").jsonPrimitive.content)
            output.writeInt(envelope.getValue("keyEpoch").jsonPrimitive.int)
            writeString(output, envelope.getValue("senderDeviceId").jsonPrimitive.content)
            writeString(output, envelope.getValue("recipientDeviceId").jsonPrimitive.content)
            writeString(output, envelope.getValue("messageType").jsonPrimitive.content)
            output.writeLong(envelope.getValue("sentAt").jsonPrimitive.long)
            output.flush()
        }
        bytes.toByteArray()
    }

    private fun writeString(output: DataOutputStream, value: String) {
        val encoded = value.toByteArray(StandardCharsets.UTF_8)
        output.writeInt(encoded.size)
        output.write(encoded)
    }

    companion object {
        @JvmStatic
        @BeforeAll
        fun registerTinkPrimitives() {
            HybridConfig.register()
            SignatureConfig.register()
        }
    }
}
