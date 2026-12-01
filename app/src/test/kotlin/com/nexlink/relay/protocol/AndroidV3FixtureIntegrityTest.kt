package com.nexlink.relay.protocol

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets

/**
 * Diagnostic guard for the Android-generated fixture file itself. It runs before any
 * cryptographic assertion would matter and reports a precise reason when the file is
 * malformed (stray characters, BOM, missing fields), instead of an opaque decoding error.
 */
class AndroidV3FixtureIntegrityTest {
    private val resource = "interop/android-v3-interop-fixture.json"

    private fun rawText(): String {
        val bytes = javaClass.classLoader.getResourceAsStream(resource)?.use { it.readBytes() }
            ?: error("Fixture resource is missing: $resource")
        assertTrue(bytes.isNotEmpty(), "Fixture resource is empty")
        assertFalse(
            bytes.size >= 3 && bytes[0] == 0xEF.toByte() && bytes[1] == 0xBB.toByte() && bytes[2] == 0xBF.toByte(),
            "Fixture must not start with a UTF-8 BOM"
        )
        return String(bytes, StandardCharsets.UTF_8)
    }

    @Test
    fun fixtureIsExactlyOneJsonObjectWithNoTrailingContent() {
        val text = rawText().trim()
        assertTrue(text.startsWith("{") && text.endsWith("}"), "Fixture must be a single JSON object")
        // A strict parse fails on trailing characters such as an extra closing brace.
        val parsed = Json.parseToJsonElement(text).jsonObject
        assertTrue(parsed.isNotEmpty(), "Fixture object is empty")
    }

    @Test
    fun fixtureHasEveryFieldTheInteropTestsRead() {
        val root = Json.parseToJsonElement(rawText()).jsonObject
        listOf(
            "fixtureFormatVersion", "warning", "senderSigningPublicKeysetBase64",
            "recipientHpkePrivateKeysetBase64", "plaintextUtf8", "envelope"
        ).forEach { assertTrue(root.containsKey(it), "Fixture is missing field: $it") }

        val envelope = root.getValue("envelope").jsonObject
        listOf(
            "protocolVersion", "messageId", "pairingId", "keyEpoch", "senderDeviceId",
            "recipientDeviceId", "messageType", "sentAt", "ciphertext", "signature"
        ).forEach { assertTrue(envelope.containsKey(it), "Envelope is missing field: $it") }
        assertEquals(10, envelope.size, "Envelope has unexpected extra fields")
    }
}
