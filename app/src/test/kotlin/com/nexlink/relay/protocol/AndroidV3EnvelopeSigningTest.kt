package com.nexlink.relay.protocol

import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.nio.charset.StandardCharsets.UTF_8
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertFailsWith

class AndroidV3EnvelopeSigningTest {
    @Test
    fun signingBytesMatchAndroidPinnedVector() {
        val actual = AndroidV3EnvelopeSigning.signingBytes(
            messageId = "message-001",
            pairingId = "pairing-001",
            keyEpoch = 7,
            senderDeviceId = "device-a",
            recipientDeviceId = "device-b",
            messageType = "TEXT",
            sentAt = 1_700_000_000_000L,
            ciphertext = "Y2lwaGVydGV4"
        )

        val expectedHex =
            "000000164e45584c494e4b2d52454c41592d454e56454c4f504500000003" +
            "0000000b6d6573736167652d3030310000000b70616972696e672d303031" +
            "00000007000000086465766963652d61000000086465766963652d620000" +
            "0004544558540000018bcfe568000000000c59326c776147567964475634"

        assertEquals(120, actual.size)
        assertEquals(expectedHex, actual.joinToString("") { "%02x".format(it) })
    }

    @Test
    fun everySignedFieldChangesTheSigningBytes() {
        val base = AndroidV3EnvelopeSigning.signingBytes(
            "m", "p", 1, "a", "b", "TEXT", 1L, "Y2lwaGVydGV4"
        )
        val variants = listOf(
            AndroidV3EnvelopeSigning.signingBytes("m2", "p", 1, "a", "b", "TEXT", 1L, "Y2lwaGVydGV4"),
            AndroidV3EnvelopeSigning.signingBytes("m", "p2", 1, "a", "b", "TEXT", 1L, "Y2lwaGVydGV4"),
            AndroidV3EnvelopeSigning.signingBytes("m", "p", 2, "a", "b", "TEXT", 1L, "Y2lwaGVydGV4"),
            AndroidV3EnvelopeSigning.signingBytes("m", "p", 1, "a2", "b", "TEXT", 1L, "Y2lwaGVydGV4"),
            AndroidV3EnvelopeSigning.signingBytes("m", "p", 1, "a", "b2", "TEXT", 1L, "Y2lwaGVydGV4"),
            AndroidV3EnvelopeSigning.signingBytes("m", "p", 1, "a", "b", "IMAGE", 1L, "Y2lwaGVydGV4"),
            AndroidV3EnvelopeSigning.signingBytes("m", "p", 1, "a", "b", "TEXT", 2L, "Y2lwaGVydGV4"),
            AndroidV3EnvelopeSigning.signingBytes("m", "p", 1, "a", "b", "TEXT", 1L, "Y2lwaGVydGV5")
        )

        variants.forEach { assertNotEquals(base.toList(), it.toList()) }
    }

    @Test
    fun utf8ByteLengthIsUsedForNonAsciiStrings() {
        val expected = "رسالة".toByteArray(UTF_8)
        val bytes = AndroidV3EnvelopeSigning.signingBytes(
            "رسالة", "اقتران", 1, "جهاز-أ", "جهاز-ب", "TEXT", 1L, "Y2lwaGVydGV4"
        )

        DataInputStream(ByteArrayInputStream(bytes)).use { input ->
            val domainLength = input.readInt()
            input.skipNBytes(domainLength.toLong())
            assertEquals(AndroidV3EnvelopeSigning.PROTOCOL_VERSION, input.readInt())

            val encodedMessageIdLength = input.readInt()
            assertEquals(expected.size, encodedMessageIdLength)
            assertContentEquals(expected, input.readNBytes(encodedMessageIdLength))
        }
    }

    @Test
    fun invalidRequiredFieldsAreRejected() {
        assertFailsWith<IllegalArgumentException> {
            AndroidV3EnvelopeSigning.signingBytes("", "p", 1, "a", "b", "TEXT", 1L, "Y2lwaGVydGV4")
        }
        assertFailsWith<IllegalArgumentException> {
            AndroidV3EnvelopeSigning.signingBytes("m", "p", 0, "a", "b", "TEXT", 1L, "Y2lwaGVydGV4")
        }
    }
}
