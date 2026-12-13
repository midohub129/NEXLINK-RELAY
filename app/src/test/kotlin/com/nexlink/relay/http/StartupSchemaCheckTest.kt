package com.nexlink.relay.http

import com.nexlink.relay.SCHEMA_STARTUP_THREAD
import io.ktor.client.request.get
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.delay
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

/** R-HTTP 14.1-b: one initial schema check at startup, read-only, that never fails the startup. */
class StartupSchemaCheckTest : HttpTestBase() {

    private class Recording(private val result: () -> Boolean) : SchemaCheck {
        val startupCalls = AtomicInteger()
        val requestCalls = AtomicInteger()
        override fun isHealthy(): Boolean {
            if (Thread.currentThread().name == SCHEMA_STARTUP_THREAD) startupCalls.incrementAndGet() else requestCalls.incrementAndGet()
            return result()
        }
    }

    private suspend fun waitUntil(condition: () -> Boolean) {
        val deadline = System.nanoTime() + 10_000_000_000L
        while (!condition() && System.nanoTime() < deadline) delay(50)
    }

    @Test
    fun theSchemaIsCheckedOnceAtStartupWithoutAnyRequest() {
        val schema = Recording { true }
        val lines = CopyOnWriteArrayList<String>()
        withApp(deps(schemaCheck = schema, log = { lines += it })) {
            // /health/live never touches the schema; it only makes sure the application has started
            assertEquals(HttpStatusCode.OK, client.get("/health/live").status)
            waitUntil { schema.startupCalls.get() >= 1 && lines.isNotEmpty() }
            assertEquals(1, schema.startupCalls.get())
            assertEquals(0, schema.requestCalls.get())
            assertTrue(lines.any { it.contains("startup schema check: healthy") }, lines.toString())
        }
    }

    @Test
    fun anUnhealthySchemaAtStartupDoesNotFailTheStartup() {
        val schema = Recording { false }
        val lines = CopyOnWriteArrayList<String>()
        withApp(deps(schemaCheck = schema, log = { lines += it })) {
            assertEquals(HttpStatusCode.OK, client.get("/health/live").status)
            waitUntil { lines.isNotEmpty() }
            assertTrue(lines.any { it.contains("NOT healthy") }, lines.toString())
            assertEquals(HttpStatusCode.OK, client.get("/health/live").status)
        }
    }

    @Test
    fun aFailingStartupCheckIsLoggedByClassNameOnly() {
        val schema = Recording { throw IllegalStateException("password=hunter2 jdbc:postgresql://secret-host/db") }
        val lines = CopyOnWriteArrayList<String>()
        withApp(deps(schemaCheck = schema, log = { lines += it })) {
            assertEquals(HttpStatusCode.OK, client.get("/health/live").status)
            waitUntil { lines.any { it.contains("startup schema check:") } }
            assertTrue(lines.any { it.contains("IllegalStateException") }, lines.toString())
            val all = lines.joinToString("\n")
            assertFalse(all.contains("hunter2") || all.contains("secret-host"), all)
        }
    }
}
