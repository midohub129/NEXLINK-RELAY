package com.nexlink.relay.interop

import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.Pop
import com.nexlink.relay.pairing.PopPurpose
import com.nexlink.relay.pairing.PublicKeyMaterial
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.MessageDigest
import java.util.Base64

/**
 * E0 (Relay side): the signatures that the REAL Android vault key produced over the fixed Relay PoP vectors
 * (Android commit 62d11f1, PopSignatureInteropTest) are verified here with the production `Pop.verify`,
 * after the production `PublicKeyMaterial.fromTinkKeyset` derived the raw key and key id from the public keyset
 * and the production `Pop.preimage` rebuilt the preimage.
 *
 * Scope: signature format and preimage compatibility only. The preimages carry the fixed vector fingerprint, not the
 * fingerprint of the Android key, and nothing goes through PairingEngine. Public data only.
 */
class AndroidPopSignatureInteropTest {
    private val root: JsonObject =
        Json.parseToJsonElement(
            javaClass.getResourceAsStream("/interop/android-pop-signatures-fixture.json")!!.use { it.readBytes() }
                .toString(Charsets.UTF_8)
        ).jsonObject
    private val b64 = Base64.getDecoder()
    private val keyset = b64.decode(root.getValue("signingPublicKeysetBase64").jsonPrimitive.content)
    private val material = PublicKeyMaterial.fromTinkKeyset(keyset)
    private val entries = root.getValue("signatures").jsonArray.map { it.jsonObject }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun seq(from: Int) = ByteArray(32) { (from + it).toByte() }
    private fun sha256Hex(b: ByteArray) = hex(MessageDigest.getInstance("SHA-256").digest(b))

    private fun preimageOf(e: JsonObject): ByteArray = Pop.preimage(
        PopPurpose.valueOf(e.getValue("purpose").jsonPrimitive.content),
        "https://relay.example.test", "pairing-001",
        e.getValue("deviceId").jsonPrimitive.content,
        PairingRole.valueOf(e.getValue("role").jsonPrimitive.content),
        seq(0x00), 1700000060000L, seq(0xa0),
        unhex(e.getValue("extraHex").jsonPrimitive.content)
    )

    private fun entry(purpose: PopPurpose) = entries.single { it.getValue("purpose").jsonPrimitive.content == purpose.name }
    private fun signatureOf(e: JsonObject) = b64.decode(e.getValue("signatureBase64").jsonPrimitive.content)

    private fun verifyReal(purpose: PopPurpose) {
        val e = entry(purpose)
        val pre = preimageOf(e)
        assertEquals(e.getValue("preimageLength").jsonPrimitive.long.toInt(), pre.size, "$purpose preimage length")
        assertEquals(e.getValue("preimageSha256").jsonPrimitive.content, sha256Hex(pre), "$purpose preimage sha256")
        val sig = signatureOf(e)
        assertEquals(69, sig.size)
        assertTrue(Pop.verify(material.rawPublicKey, material.tinkKeyId, pre, sig), "$purpose: Pop.verify must accept the Android signature")
    }

    @Test
    fun keyMaterialIsDerivedFromTheAndroidPublicKeyset() {
        assertEquals(115, keyset.size)
        assertArrayEquals(b64.decode(root.getValue("rawPublicKeyBase64").jsonPrimitive.content), material.rawPublicKey)
        assertEquals(root.getValue("tinkKeyIdUnsigned").jsonPrimitive.long, material.tinkKeyId)
        assertEquals(0, material.keyFormatVersion)
    }

    @Test
    fun androidSignatureForPairingCreateVerifies() = verifyReal(PopPurpose.PAIRING_CREATE)

    @Test
    fun androidSignatureForPairingActivateVerifies() = verifyReal(PopPurpose.PAIRING_ACTIVATE)

    @Test
    fun androidSignatureForPairingConfirmVerifies() = verifyReal(PopPurpose.PAIRING_CONFIRM)

    @Test
    fun androidSignatureForPairingStatusVerifies() = verifyReal(PopPurpose.PAIRING_STATUS)

    @Test
    fun androidSignatureForPairingRevokeVerifies() = verifyReal(PopPurpose.PAIRING_REVOKE)

    @Test
    fun androidSignatureForSessionVerifies() = verifyReal(PopPurpose.SESSION)

    @Test
    fun aFlippedSignatureBitIsRejected() {
        val e = entry(PopPurpose.SESSION)
        val sig = signatureOf(e)
        sig[40] = (sig[40].toInt() xor 0x01).toByte()
        assertFalse(Pop.verify(material.rawPublicKey, material.tinkKeyId, preimageOf(e), sig))
    }

    @Test
    fun aSignatureIsBoundToItsPurpose() {
        // each signature must fail on the preimage of every other purpose (and device/role/extra differ with it)
        for (signed in entries) {
            val sig = signatureOf(signed)
            for (other in entries) {
                if (other === signed) continue
                assertFalse(
                    Pop.verify(material.rawPublicKey, material.tinkKeyId, preimageOf(other), sig),
                    "${signed.getValue("purpose").jsonPrimitive.content} signature accepted for ${other.getValue("purpose").jsonPrimitive.content}"
                )
            }
        }
    }

    @Test
    fun aDifferentTinkKeyIdIsRejected() {
        val e = entry(PopPurpose.PAIRING_STATUS)
        assertFalse(Pop.verify(material.rawPublicKey, material.tinkKeyId xor 1L, preimageOf(e), signatureOf(e)))
    }

    @Test
    fun aDifferentOriginInThePreimageIsRejected() {
        val e = entry(PopPurpose.PAIRING_REVOKE)
        val other = Pop.preimage(
            PopPurpose.PAIRING_REVOKE, "https://other.example.test", "pairing-001",
            e.getValue("deviceId").jsonPrimitive.content, PairingRole.LINKED, seq(0x00), 1700000060000L, seq(0xa0), ByteArray(0)
        )
        assertFalse(Pop.verify(material.rawPublicKey, material.tinkKeyId, other, signatureOf(e)))
    }

    @Test
    fun theFixtureHoldsPublicDataOnly() {
        assertEquals(
            setOf(
                "fixtureFormatVersion", "note", "generatedBy", "androidCommit", "androidCiRun", "signingPublicKeysetBase64",
                "rawPublicKeyBase64", "tinkKeyIdSigned", "tinkKeyIdUnsigned", "vectorInputs", "signatures"
            ),
            root.keys
        )
        assertEquals(6, entries.size)
        entries.forEach {
            assertEquals(
                setOf("purpose", "deviceId", "role", "extraHex", "preimageLength", "preimageSha256", "signatureBase64"),
                it.keys
            )
        }
        // the keyset parser only accepts a PUBLIC Tink key (material type ASYMMETRIC_PUBLIC); a private one throws
        assertEquals(32, material.rawPublicKey.size)
    }
}
