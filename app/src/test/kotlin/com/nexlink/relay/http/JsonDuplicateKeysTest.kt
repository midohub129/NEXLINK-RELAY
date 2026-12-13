package com.nexlink.relay.http

import com.nexlink.relay.pairing.EnrollmentCode
import com.nexlink.relay.pairing.PopPurpose
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** G10: duplicate JSON keys are refused explicitly, whatever their order, before any DTO or engine is involved. */
class JsonDuplicateKeysScannerTest {
    @Test
    fun uniqueKeysPass() {
        assertFalse(JsonDuplicateKeys.found("""{"a":1,"b":{"a":2},"c":[{"a":3},{"a":4}]}"""))
        assertFalse(JsonDuplicateKeys.found("""{"a":"b","b":"a"}"""))
        assertFalse(JsonDuplicateKeys.found("{}"))
        assertFalse(JsonDuplicateKeys.found(""))
    }

    @Test
    fun duplicateKeysAreFoundInEitherOrder() {
        assertTrue(JsonDuplicateKeys.found("""{"a":1,"a":2}"""))
        assertTrue(JsonDuplicateKeys.found("""{"a":2,"b":0,"a":1}"""))
        assertTrue(JsonDuplicateKeys.found("""{"a":"x","a":"x"}"""))
    }

    @Test
    fun escapedSpellingsOfTheSameKeyAreDuplicates() {
        assertTrue(JsonDuplicateKeys.found("{\"nonce\":1,\"\\u006eonce\":2}"))
        assertTrue(JsonDuplicateKeys.found("{\"a/b\":1,\"a\\/b\":2}"))
    }

    @Test
    fun duplicatesInNestedObjectsAndArraysAreFound() {
        assertTrue(JsonDuplicateKeys.found("""{"o":{"k":1,"k":2}}"""))
        assertTrue(JsonDuplicateKeys.found("""{"l":[{"k":1},{"k":1,"k":2}]}"""))
    }

    @Test
    fun aValueEqualToAKeyIsNotAKey() {
        assertFalse(JsonDuplicateKeys.found("""{"a":"a","b":"a"}"""))
        assertFalse(JsonDuplicateKeys.found("""{"a":["a","a"]}"""))
    }

    @Test
    fun tooDeepNestingIsReported() {
        assertTrue(JsonDuplicateKeys.found("[".repeat(JsonDuplicateKeys.MAX_DEPTH + 1)))
        assertFalse(JsonDuplicateKeys.found("[".repeat(JsonDuplicateKeys.MAX_DEPTH) + "]".repeat(JsonDuplicateKeys.MAX_DEPTH)))
    }

    @Test
    fun malformedTextIsLeftToTheDecoder() {
        assertFalse(JsonDuplicateKeys.found("{\"a\":1,\"a"))
        assertFalse(JsonDuplicateKeys.found("not json"))
    }
}

class JsonDuplicateKeysHttpTest : HttpTestBase() {
    private val otherNonce get() = b64(ByteArray(32) { 7 })
    private val otherPop get() = b64(ByteArray(69) { 9 })

    @Test
    fun aRequestWithUniqueKeysIsAccepted() = withApp(deps()) {
        assertEquals(HttpStatusCode.Created, createOverHttp(Party("admin-dk"), pid(), newCode()).status)
    }

    @Test
    fun duplicatedKeysAreRejectedInBothOrdersAndNeverReachTheEngine() = withApp(deps()) {
        val ch = challenge(PopPurpose.PAIRING_CREATE, null)
        val good = createJson(Party("admin-dk"), pid(), EnrollmentCode.hash(newCode()), ch)
        connectCount.set(0)

        val bodies = listOf(
            // later duplicate, harmless key and sensitive keys
            good.dropLast(1) + ",\"adminDeviceId\":\"other\"}",
            good.dropLast(1) + ",\"nonce\":\"$otherNonce\"}",
            good.dropLast(1) + ",\"pop\":\"$otherPop\"}",
            // earlier duplicate
            "{\"nonce\":\"$otherNonce\"," + good.substring(1),
            "{\"pop\":\"$otherPop\"," + good.substring(1),
            // same key, escaped spelling
            good.dropLast(1) + ",\"\\u006eonce\":\"$otherNonce\"}",
            // identical value twice
            good.dropLast(1) + ",\"challengeId\":\"${ch.id}\"}"
        )
        for (b in bodies) {
            val r = postJson("/v1/pairings", b)
            assertEquals(HttpStatusCode.BadRequest, r.status, b.take(60))
            assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText())
        }
        assertEquals(0, connectCount.get(), "the engine must not be reached")

        // the other routes use the same decoder
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\",\"purpose\":\"PAIRING_CREATE\"}").status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/pairings/pairing-for-http-test-00001/activate", "{\"code\":\"x\",\"code\":\"x\"}").status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/pairings/pairing-for-http-test-00001/confirm", "{\"nonce\":\"x\",\"nonce\":\"x\"}").status)
        assertEquals(0, connectCount.get())
    }

    @Test
    fun unknownMissingAndWrongTypedFieldsAreStillRejected() = withApp(deps()) {
        val ch = challenge(PopPurpose.PAIRING_CREATE, null)
        val good = createJson(Party("admin-dk"), pid(), EnrollmentCode.hash(newCode()), ch)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/pairings", good.dropLast(1) + ",\"extra\":1}").status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/pairings", good.replace(Regex("\"nonce\":\"[^\"]*\","), "")).status)
        assertEquals(HttpStatusCode.BadRequest, postJson("/v1/pairings", good.replace(Regex("\"pop\":\"[^\"]*\""), "\"pop\":123")).status)
    }
}
