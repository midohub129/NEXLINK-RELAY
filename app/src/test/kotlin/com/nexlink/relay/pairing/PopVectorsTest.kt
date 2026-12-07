package com.nexlink.relay.pairing

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Base64

class PopVectorsTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun seq(from: Int) = ByteArray(32) { (from + it).toByte() }

    private fun pre(purpose: PopPurpose, device: String, role: PairingRole, extra: ByteArray) = Pop.preimage(
        purpose, "https://relay.example.test", "pairing-001", device, role,
        seq(0x00), 1700000060000L, seq(0xa0), extra
    )

    private fun check(purpose: PopPurpose, device: String, role: PairingRole, extra: ByteArray, length: Int, sha: String) {
        val p = pre(purpose, device, role, extra)
        assertEquals(length, p.size, "$purpose/$device length")
        assertEquals(sha, hex(sha256(p)), "$purpose/$device sha256")
    }

    @Test
    fun preimagesMatchTheDocumentedVectors() {
        val codeHash = seq(0x10)
        val adminFp = seq(0x40)
        val linkedFp = seq(0x60)
        check(PopPurpose.PAIRING_CREATE, "device-a", PairingRole.ADMIN, codeHash, 225, "c1f7287491065a34998256900954cf8d8209e6d12f2412ffc961f3696c5dd4ff")
        check(PopPurpose.PAIRING_ACTIVATE, "device-b", PairingRole.LINKED, codeHash + adminFp, 260, "f7a2a7766dc0e29749efa6895540a4bfc73b688369fc06f15226188e95844f36")
        check(PopPurpose.PAIRING_CONFIRM, "device-a", PairingRole.ADMIN, linkedFp, 226, "f6c6cdd7e229e67bcc4907e4e0240ad066963e4c92e17b8a9b8c192f8d861a93")
        check(PopPurpose.CODE_REISSUE, "device-a", PairingRole.ADMIN, codeHash, 223, "b31d8b1452499ac1501690f6120806eded57dc75ed6517b04296e693cdb465ec")
        check(PopPurpose.PAIRING_REVOKE, "device-b", PairingRole.LINKED, ByteArray(0), 194, "53c585a734030807848ec0877043918b0afdef414ed55253f0ea42518f2b87c4")
        check(PopPurpose.SESSION, "device-b", PairingRole.LINKED, ByteArray(0), 187, "d22de57045fc30f34cf5b680a0d451aa0b8814a488a5b9d0191e0877729d0a04")
        check(PopPurpose.PAIRING_STATUS, "device-a", PairingRole.ADMIN, ByteArray(0), 193, "f9dc61d44281b691987fdee570e59c22c25e61df995a244784b2e2fed1866e35")
        check(PopPurpose.PAIRING_STATUS, "device-b", PairingRole.LINKED, ByteArray(0), 194, "8950d4a4f943b5b8d004bfcc08d7be0580f3063f8ef6c0182c082a5520b928d9")
    }

    @Test
    fun popNeverStartsLikeAnEnvelopeSigningInput() {
        // signingBytes starts with a 22-byte label (00000016); the PoP label has length 17 (00000011).
        val p = pre(PopPurpose.SESSION, "device-b", PairingRole.LINKED, ByteArray(0))
        assertEquals("00000011", hex(p.copyOfRange(0, 4)))
    }

    @Test
    fun fingerprintVector() {
        val raw = ByteArray(32) { (it + 1).toByte() }
        val fp = KeyFingerprint.of(raw)
        assertEquals("271ee1a69ac8eb15f151fbe3cee4e3dccdf27fe7d8e76f928cac950ae0f59c84", hex(fp))
        assertEquals("Jx7hpprI6xXxUfvjzuTj3M3yf-fY52-SjKyVCuD1nIQ", Base64.getUrlEncoder().withoutPadding().encodeToString(fp))
    }

    @Test
    fun serverIdNormalisationCollapsesEquivalentOrigins() {
        val same = listOf(
            "https://relay.example.test", "https://Relay.Example.TEST", "https://relay.example.test:443",
            "https://relay.example.test/", "wss://relay.example.test", "wss://RELAY.example.test:443/"
        )
        same.forEach { assertEquals("https://relay.example.test", ServerId.normalize(it), it) }
        assertEquals("https://relay.example.test:8443", ServerId.normalize("https://relay.example.test:8443"))
        assertEquals("https://xn--bcher-kva.example", ServerId.normalize("https://bücher.example"))
    }

    @Test
    fun serverIdNormalisationRejectsAmbiguousInput() {
        listOf(
            "http://relay.example.test", "https://user@relay.example.test", "https://relay.example.test/path",
            "https://relay.example.test?x=1", "https://relay.example.test#f", "relay.example.test", ""
        ).forEach { assertThrows(IllegalArgumentException::class.java, { ServerId.normalize(it) }, it) }
    }

    @Test
    fun enrollmentCodeIsAtLeast128BitsAndOnlyItsHashIsDerived() {
        val code = EnrollmentCode.generate(java.security.SecureRandom())
        assertTrue(code.size >= 16)
        assertEquals(32, EnrollmentCode.hash(code).size)
    }
}
