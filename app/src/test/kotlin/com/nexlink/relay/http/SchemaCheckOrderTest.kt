package com.nexlink.relay.http

import com.nexlink.relay.SCHEMA_STARTUP_THREAD
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicInteger

/** R-HTTP 5.2: the shape of a request is checked before the schema health and before any database access. */
class SchemaCheckOrderTest : HttpTestBase() {

    /** Counts calls made on request threads (the startup check runs on its own named thread and is not counted). */
    private class CountingSchema(private val healthy: Boolean) : SchemaCheck {
        val requestCalls = AtomicInteger()
        override fun isHealthy(): Boolean {
            if (Thread.currentThread().name != SCHEMA_STARTUP_THREAD) requestCalls.incrementAndGet()
            return healthy
        }
    }

    private val pid = "pairing-for-http-test-00001"

    private fun createBody(keyset: ByteArray, codeHashSize: Int = 32) = buildJsonObject {
        put("pairingId", pid)
        put("adminDeviceId", "admin-order")
        put("adminSigningKeyset", b64(keyset))
        put("codeHash", b64(ByteArray(codeHashSize)))
        put("challengeId", "abcdefghijklmnopqrstuvwx")
        put("nonce", b64(ByteArray(32)))
        put("pop", b64(ByteArray(64)))
    }.toString()

    private fun activateBody(keyset: ByteArray) = buildJsonObject {
        put("code", b64(ByteArray(16)))
        put("linkedDeviceId", "linked-order")
        put("linkedSigningKeyset", b64(keyset))
        put("challengeId", "abcdefghijklmnopqrstuvwx")
        put("nonce", b64(ByteArray(32)))
        put("pop", b64(ByteArray(64)))
    }.toString()

    private fun confirmBody() = buildJsonObject {
        put("adminDeviceId", "admin-order")
        put("linkedKeyFingerprint", b64(ByteArray(32)))
        put("challengeId", "abcdefghijklmnopqrstuvwx")
        put("nonce", b64(ByteArray(32)))
        put("pop", b64(ByteArray(64)))
    }.toString()

    @Test
    fun malformedRequestsGet400Or415WhateverTheSchemaStateAndTouchNothing() {
        val schema = CountingSchema(healthy = false)
        withApp(deps(schemaCheck = schema)) {
            val goodKeyset = Party("k").keyset
            connectCount.set(0)

            val cases = listOf(
                // challenges
                Triple("/v1/auth/challenges", "not json", HttpStatusCode.BadRequest),
                Triple("/v1/auth/challenges", "{\"purpose\":\"CODE_REISSUE\"}", HttpStatusCode.BadRequest),
                Triple("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\",\"purpose\":\"PAIRING_CREATE\"}", HttpStatusCode.BadRequest),
                Triple("/v1/auth/challenges", "{\"purpose\":\"PAIRING_ACTIVATE\"}", HttpStatusCode.BadRequest),
                // create
                Triple("/v1/pairings", "{}", HttpStatusCode.BadRequest),
                Triple("/v1/pairings", createBody(goodKeyset, codeHashSize = 31), HttpStatusCode.BadRequest),
                Triple("/v1/pairings", createBody(ByteArray(10) { 7 }), HttpStatusCode.BadRequest), // not a Tink keyset
                Triple("/v1/pairings", createBody(goodKeyset).dropLast(1) + ",\"extra\":1}", HttpStatusCode.BadRequest),
                // activate / confirm
                Triple("/v1/pairings/$pid/activate", "{}", HttpStatusCode.BadRequest),
                Triple("/v1/pairings/$pid/activate", activateBody(ByteArray(10) { 7 }), HttpStatusCode.BadRequest),
                Triple("/v1/pairings/short/activate", activateBody(goodKeyset), HttpStatusCode.BadRequest),
                Triple("/v1/pairings/$pid/confirm", "{}", HttpStatusCode.BadRequest),
                Triple("/v1/pairings/short/confirm", confirmBody(), HttpStatusCode.BadRequest)
            )
            for ((path, body, expected) in cases) {
                val r = postJson(path, body)
                assertEquals(expected, r.status, "$path ${body.take(50)}")
                assertEquals(HttpRules.REJECTED_BODY, r.bodyAsText())
            }
            for (path in listOf("/v1/auth/challenges", "/v1/pairings", "/v1/pairings/$pid/activate", "/v1/pairings/$pid/confirm")) {
                assertEquals(HttpStatusCode.UnsupportedMediaType, postJson(path, "{}", type = ContentType.Text.Plain).status, path)
            }

            assertEquals(0, schema.requestCalls.get(), "the schema check must not run for a malformed request")
            assertEquals(0, connectCount.get(), "no database access for a malformed request")
        }
    }

    @Test
    fun wellFormedRequestsGet503WhenTheSchemaIsUnhealthyAndTouchNoDatabase() {
        val schema = CountingSchema(healthy = false)
        withApp(deps(schemaCheck = schema)) {
            val keyset = Party("k").keyset
            connectCount.set(0)
            val requests = listOf(
                "/v1/auth/challenges" to "{\"purpose\":\"PAIRING_CREATE\"}",
                "/v1/pairings" to createBody(keyset),
                "/v1/pairings/$pid/activate" to activateBody(keyset),
                "/v1/pairings/$pid/confirm" to confirmBody()
            )
            for ((path, body) in requests) {
                val r = postJson(path, body)
                assertEquals(HttpStatusCode.ServiceUnavailable, r.status, path)
                assertEquals(HttpRules.UNAVAILABLE_BODY, r.bodyAsText(), path)
            }
            assertEquals(requests.size, schema.requestCalls.get())
            assertEquals(0, connectCount.get())
        }
    }

    @Test
    fun aHealthySchemaChangesNothingForWellFormedRequests() {
        val schema = CountingSchema(healthy = true)
        withApp(deps(schemaCheck = schema)) {
            assertEquals(HttpStatusCode.OK, postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\"}").status)
            assertTrue(schema.requestCalls.get() >= 1)
        }
    }
}
