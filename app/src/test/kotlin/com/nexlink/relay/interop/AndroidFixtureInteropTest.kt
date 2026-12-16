package com.nexlink.relay.interop

import com.nexlink.relay.pairing.KeyFingerprint
import com.nexlink.relay.pairing.Pop
import com.nexlink.relay.pairing.PublicKeyMaterial
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64

/**
 * D0: the relay's strict Tink-keyset parser and Ed25519 verifier against REAL public data produced by the
 * Android app (Tink 1.18.0). Public values only; the fixture file contains no private key material.
 *
 * Scope: this is a test over the unmerged 2B-B development branch. It does not prove that `main` is
 * compatible, does not register the Android key through the engine (no PoP private key is available),
 * and covers neither HPKE nor transport nor Android-side PoP.
 */
class AndroidFixtureInteropTest {
    private val resourcePath = "/interop/android-v3-public-fixture.json"
    private val fileBytes: ByteArray =
        javaClass.getResourceAsStream(resourcePath)!!.use { it.readBytes() }
    private val root: JsonObject = Json.parseToJsonElement(String(fileBytes, Charsets.UTF_8)).jsonObject
    private val env: JsonObject = root.getValue("envelope").jsonObject

    private val keyset: ByteArray =
        Base64.getDecoder().decode(root.getValue("senderSigningPublicKeysetBase64").jsonPrimitive.content)
    private val signature: ByteArray = Base64.getDecoder().decode(env.getValue("signature").jsonPrimitive.content)

    private val expectedRaw = "7d45fd8bdc5e7b90c92735baa21f5b1a22957f6edf39f56bae226f79e2db172c"
    private val expectedFingerprint = "650f40ced0a1fb994b25136b1ee12cba76aa7eb2d4ee69fccca853c0e248dd36"
    private val expectedKeyId = 2273071780L

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun sha256Hex(b: ByteArray) = hex(MessageDigest.getInstance("SHA-256").digest(b))
    private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    // ---- signingBytes builder (test only; the algorithm of the v3 contract) ----
    private fun lp(s: String): ByteArray {
        val b = s.toByteArray(Charsets.UTF_8)
        return ByteBuffer.allocate(4).putInt(b.size).array() + b
    }

    private fun signingBytes(
        messageId: String, pairingId: String, keyEpoch: Int, sender: String, recipient: String,
        messageType: String, sentAt: Long, ciphertext: String
    ): ByteArray = ByteArrayOutputStream().apply {
        write(lp("NEXLINK-RELAY-ENVELOPE"))
        write(ByteBuffer.allocate(4).putInt(3).array())
        write(lp(messageId)); write(lp(pairingId))
        write(ByteBuffer.allocate(4).putInt(keyEpoch).array())
        write(lp(sender)); write(lp(recipient)); write(lp(messageType))
        write(ByteBuffer.allocate(8).putLong(sentAt).array())
        write(lp(ciphertext))
    }.toByteArray()

    private val fixtureSigningBytes: ByteArray = signingBytes(
        env.getValue("messageId").jsonPrimitive.content,
        env.getValue("pairingId").jsonPrimitive.content,
        env.getValue("keyEpoch").jsonPrimitive.int,
        env.getValue("senderDeviceId").jsonPrimitive.content,
        env.getValue("recipientDeviceId").jsonPrimitive.content,
        env.getValue("messageType").jsonPrimitive.content,
        env.getValue("sentAt").jsonPrimitive.long,
        env.getValue("ciphertext").jsonPrimitive.content
    )

    private fun rawKeyOffset(ks: ByteArray): Int {
        val raw = unhex(expectedRaw)
        val hits = (0..ks.size - raw.size).filter { i -> raw.indices.all { ks[i + it] == raw[it] } }
        assertEquals(1, hits.size, "raw key must occur exactly once in the keyset")
        return hits[0]
    }

    // ---- T1 ----
    @Test
    fun t1_androidKeysetIsAccepted() {
        assertEquals(115, keyset.size)
        val m = PublicKeyMaterial.fromTinkKeyset(keyset)
        assertEquals(expectedRaw, hex(m.rawPublicKey))
        assertEquals(expectedKeyId, m.tinkKeyId)
        assertEquals(0, m.keyFormatVersion)
        assertEquals(expectedFingerprint, hex(m.fingerprint))
        assertEquals(expectedFingerprint, hex(KeyFingerprint.of(unhex(expectedRaw))))
        // The parser requires key_material_type == 3 (ASYMMETRIC_PUBLIC), so acceptance implies it. Pin the bytes too.
        val i = rawKeyOffset(keyset)
        assertEquals("1803", hex(keyset.copyOfRange(i + 32, i + 34)))
    }

    private fun mutateMaterial(newValue: Int): ByteArray {
        val i = rawKeyOffset(keyset)
        assertEquals(0x18, keyset[i + 32].toInt()); assertEquals(0x03, keyset[i + 33].toInt())
        return keyset.copyOf().also { it[i + 33] = newValue.toByte() }
    }

    @Test
    fun t1b_privateMaterialTypeIsRejected() {
        assertThrows(IllegalArgumentException::class.java) { PublicKeyMaterial.fromTinkKeyset(mutateMaterial(2)) }
    }

    @Test
    fun t1c_remoteMaterialTypeIsRejected() {
        assertThrows(IllegalArgumentException::class.java) { PublicKeyMaterial.fromTinkKeyset(mutateMaterial(4)) }
    }

    // ---- T1d ----
    @Test
    fun t1d_rawOutputPrefixIsRejected() {
        assertEquals("2001", hex(keyset.copyOfRange(keyset.size - 2, keyset.size)))
        val mutated = keyset.copyOf().also { it[it.size - 1] = 3 } // RAW
        assertThrows(IllegalArgumentException::class.java) { PublicKeyMaterial.fromTinkKeyset(mutated) }
    }

    private fun varint(v: Int): ByteArray = if (v < 128) byteArrayOf(v.toByte()) else byteArrayOf((v and 0x7f or 0x80).toByte(), (v shr 7).toByte())

    private class R(val b: ByteArray) {
        var p = 0
        fun varint(): Int { var r = 0; var s = 0; while (true) { val x = b[p++].toInt() and 0xff; r = r or ((x and 0x7f) shl s); if (x < 0x80) return r; s += 7 } }
        fun bytes(): ByteArray { val n = varint(); return b.copyOfRange(p, p + n).also { p += n } }
        fun more() = p < b.size
    }

    /** Proper re-serialisation: new type_url with every enclosing length recomputed. */
    private fun withTypeUrl(newUrl: String): ByteArray {
        val top = R(keyset)
        assertEquals(0x08, top.varint()); top.varint()
        val primary = keyset.copyOfRange(0, top.p) // tag byte + primary_key_id varint
        assertEquals(0x12, top.varint()); val key = top.bytes()
        val k = R(key)
        assertEquals(0x0a, k.varint()); val keyData = k.bytes()
        val keyRest = key.copyOfRange(k.p, key.size)
        val d = R(keyData)
        assertEquals(0x0a, d.varint()); d.bytes()
        val dataRest = keyData.copyOfRange(d.p, keyData.size)
        val url = newUrl.toByteArray(Charsets.UTF_8)
        val newKeyData = byteArrayOf(0x0a) + varint(url.size) + url + dataRest
        val newKey = byteArrayOf(0x0a) + varint(newKeyData.size) + newKeyData + keyRest
        return primary + byteArrayOf(0x12) + varint(newKey.size) + newKey
    }

    @Test
    fun t1d_privateKeyTypeUrlIsRejectedAfterProperReserialisation() {
        val publicUrl = "type.googleapis.com/google.crypto.tink.Ed25519PublicKey"
        val privateUrl = "type.googleapis.com/google.crypto.tink.Ed25519PrivateKey"
        // Control: re-serialising with the original URL reproduces the keyset byte for byte and is accepted.
        assertArrayEquals(keyset, withTypeUrl(publicUrl))
        PublicKeyMaterial.fromTinkKeyset(withTypeUrl(publicUrl))
        val mutated = withTypeUrl(privateUrl)
        assertEquals(keyset.size + (privateUrl.length - publicUrl.length), mutated.size)
        assertThrows(IllegalArgumentException::class.java) { PublicKeyMaterial.fromTinkKeyset(mutated) }
    }

    // ---- T2 / T3 / T4 ----
    @Test
    fun t2_androidSignatureVerifies() {
        assertTrue(Pop.verify(unhex(expectedRaw), expectedKeyId, fixtureSigningBytes, signature))
    }

    @Test
    fun t3_signingBytesArePinned() {
        assertEquals(324, fixtureSigningBytes.size)
        assertEquals("9e56a38dcb9cd393b4135140d9a4265b72ad8dee94cab1b21250060d60762715", sha256Hex(fixtureSigningBytes))
    }

    @Test
    fun t4_builderReproducesContractVector() {
        val actual = signingBytes("message-001", "pairing-001", 7, "device-a", "device-b", "TEXT", 1_700_000_000_000L, "Y2lwaGVydGV4")
        val expectedHex =
            "000000164e45584c494e4b2d52454c41592d454e56454c4f504500000003" +
                "0000000b6d6573736167652d3030310000000b70616972696e672d303031" +
                "00000007000000086465766963652d61000000086465766963652d620000" +
                "0004544558540000018bcfe568000000000c59326c776147567964475634"
        assertEquals(120, actual.size)
        assertEquals(expectedHex, hex(actual))
    }

    // ---- T5..T8 ----
    @Test
    fun t5_flippedSignatureBodyByteFails() {
        assertEquals(69, signature.size)
        val bad = signature.copyOf().also { it[5 + 10] = (it[5 + 10].toInt() xor 0x01).toByte() }
        assertFalse(Pop.verify(unhex(expectedRaw), expectedKeyId, fixtureSigningBytes, bad))
    }

    @Test
    fun t6_prefixShape() {
        assertEquals("01877c52a4", hex(signature.copyOfRange(0, 5)))
        assertEquals(expectedKeyId, ByteBuffer.wrap(signature, 1, 4).int.toLong() and 0xffffffffL)
    }

    @Test
    fun t6a_versionByteOnlyIsRejected() {
        val bad = signature.copyOf().also { it[0] = 0x00 }
        assertArrayEquals(signature.copyOfRange(1, 69), bad.copyOfRange(1, 69))
        assertFalse(Pop.verify(unhex(expectedRaw), expectedKeyId, fixtureSigningBytes, bad))
    }

    @Test
    fun t6b_keyIdByte0OnlyIsRejected() = keyIdByte(1)

    @Test
    fun t6b_keyIdByte1OnlyIsRejected() = keyIdByte(2)

    @Test
    fun t6b_keyIdByte2OnlyIsRejected() = keyIdByte(3)

    @Test
    fun t6b_keyIdByte3OnlyIsRejected() = keyIdByte(4)

    /** T6c: exactly one byte differs from the genuine signature, and nothing else is touched. */
    private fun keyIdByte(position: Int) {
        val bad = signature.copyOf().also { it[position] = (it[position].toInt() xor 0x01).toByte() }
        val diffs = signature.indices.filter { signature[it] != bad[it] }
        assertEquals(listOf(position), diffs)
        assertEquals(1, bad[0].toInt())
        assertArrayEquals(signature.copyOfRange(5, 69), bad.copyOfRange(5, 69))
        assertFalse(Pop.verify(unhex(expectedRaw), expectedKeyId, fixtureSigningBytes, bad))
    }

    @Test
    fun t7_flippedMessageByteFails() {
        val bad = fixtureSigningBytes.copyOf().also { it[100] = (it[100].toInt() xor 0x01).toByte() }
        assertFalse(Pop.verify(unhex(expectedRaw), expectedKeyId, bad, signature))
    }

    @Test
    fun t8_signatureLengths() {
        val raw = unhex(expectedRaw)
        assertFalse(Pop.verify(raw, expectedKeyId, fixtureSigningBytes, signature.copyOfRange(0, 68)))
        assertFalse(Pop.verify(raw, expectedKeyId, fixtureSigningBytes, signature + byteArrayOf(0)))
        assertTrue(Pop.verify(raw, expectedKeyId, fixtureSigningBytes, signature.copyOfRange(5, 69)))
    }

    // ---- T9..T11 ----
    @Test
    fun t9_exactFieldAllowlist() {
        assertEquals(
            setOf("envelope", "fixtureFormatVersion", "generatedBy", "plaintextUtf8", "senderSigningPublicKeysetBase64", "warning"),
            root.keys
        )
        assertEquals(
            setOf("protocolVersion", "messageId", "pairingId", "keyEpoch", "senderDeviceId", "recipientDeviceId", "messageType", "sentAt", "ciphertext", "signature"),
            env.keys
        )
        assertEquals(1, root.getValue("fixtureFormatVersion").jsonPrimitive.int)
        assertEquals(3, env.getValue("protocolVersion").jsonPrimitive.int)
        assertEquals(4, env.getValue("keyEpoch").jsonPrimitive.int)
        assertEquals(1796145057452L, env.getValue("sentAt").jsonPrimitive.long)
    }

    @Test
    fun t10a_fileIdentity() {
        assertEquals(1041, fileBytes.size)
        assertEquals("9594ca5ba5001e036ca38e949cbcc0d757f5c69af942365295110bf84c8587ed", sha256Hex(fileBytes))
    }

    private fun canonical(e: JsonElement, sb: StringBuilder) {
        when (e) {
            is JsonObject -> {
                sb.append('{')
                e.keys.sorted().forEachIndexed { i, k ->
                    if (i > 0) sb.append(',')
                    str(k, sb); sb.append(':'); canonical(e.getValue(k), sb)
                }
                sb.append('}')
            }
            is JsonArray -> { sb.append('['); e.forEachIndexed { i, x -> if (i > 0) sb.append(','); canonical(x, sb) }; sb.append(']') }
            is JsonPrimitive -> if (e.isString) str(e.content, sb) else sb.append(e.content)
        }
    }

    private fun str(s: String, sb: StringBuilder) {
        sb.append('"')
        for (c in s) when {
            c == '"' -> sb.append("\\\"")
            c == '\\' -> sb.append("\\\\")
            c == '\n' -> sb.append("\\n")
            c == '\r' -> sb.append("\\r")
            c == '\t' -> sb.append("\\t")
            c.code < 0x20 -> sb.append("\\u%04x".format(c.code))
            else -> sb.append(c)
        }
        sb.append('"')
    }

    @Test
    fun t10b_canonicalPublicContentIdentity() {
        val sb = StringBuilder(); canonical(root, sb)
        assertEquals("17ccafa4ea72ce718bf28f212e3d5bd94e7404a7ba4fb1e935ec67b5ebe697ed", sha256Hex(sb.toString().toByteArray(Charsets.UTF_8)))
    }

    private fun allKeys(e: JsonElement): List<String> = when (e) {
        is JsonObject -> e.keys.toList() + e.values.flatMap { allKeys(it) }
        is JsonArray -> e.flatMap { allKeys(it) }
        else -> emptyList()
    }

    @Test
    fun t11_noPrivateMaterialInFile() {
        val text = String(fileBytes, Charsets.UTF_8)
        assertFalse(text.contains("recipientHpkePrivateKeysetBase64"))
        assertTrue(allKeys(root).none { it.contains("private", ignoreCase = true) })
        assertEquals("TEST-ONLY PRIVATE KEY. NEVER USE IN PRODUCTION.", root.getValue("warning").jsonPrimitive.content)
    }
}
