package com.nexlink.relay

import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class HealthEndpointsTest {

    private class FakeProbe(var state: DatabaseState) : DatabaseProbe {
        var closed = false
        var calls = 0
        override suspend fun check(): DatabaseState {
            calls++
            return state
        }
        override fun close() {
            closed = true
        }
    }

    @Test
    fun liveIsUpAndNeverTouchesTheDatabase() = testApplication {
        val probe = FakeProbe(DatabaseState.DOWN)
        application { relayModule(probe) }

        val response = client.get("/health/live")

        assertEquals(HttpStatusCode.OK, response.status)
        assertTrue(response.bodyAsText().contains("\"status\":\"UP\""))
        assertEquals(0, probe.calls)
    }

    @Test
    fun readyIsUpWhenDatabaseAnswers() = testApplication {
        application { relayModule(FakeProbe(DatabaseState.UP)) }

        val response = client.get("/health/ready")

        assertEquals(HttpStatusCode.OK, response.status)
        val body = response.bodyAsText()
        assertTrue(body.contains("\"status\":\"UP\""))
        assertTrue(body.contains("\"database\":\"UP\""))
    }

    @Test
    fun readyIs503WhenDatabaseIsDown() = testApplication {
        application { relayModule(FakeProbe(DatabaseState.DOWN)) }

        val response = client.get("/health/ready")

        assertEquals(HttpStatusCode.ServiceUnavailable, response.status)
        assertTrue(response.bodyAsText().contains("\"database\":\"DOWN\""))
    }

    @Test
    fun readyIs503WhenDatabaseIsNotConfigured() = testApplication {
        application { relayModule(UnconfiguredDatabaseProbe) }

        val response = client.get("/health/ready")

        assertEquals(HttpStatusCode.ServiceUnavailable, response.status)
        assertTrue(response.bodyAsText().contains("NOT_CONFIGURED"))
    }

    @Test
    fun readyRecoversWhenDatabaseComesBack() = testApplication {
        val probe = FakeProbe(DatabaseState.DOWN)
        application { relayModule(probe) }

        assertEquals(HttpStatusCode.ServiceUnavailable, client.get("/health/ready").status)
        probe.state = DatabaseState.UP
        assertEquals(HttpStatusCode.OK, client.get("/health/ready").status)
    }

    @Test
    fun probeIsClosedWhenTheApplicationStops() {
        val probe = FakeProbe(DatabaseState.UP)
        testApplication {
            application { relayModule(probe) }
            client.get("/health/live")
        }
        assertTrue(probe.closed)
    }

    @Test
    fun unknownRoutesAreNotFound() = testApplication {
        application { relayModule(FakeProbe(DatabaseState.UP)) }
        assertEquals(HttpStatusCode.NotFound, client.get("/health/unknown").status)
    }

    @Test
    fun configFromEnvironmentNeedsUserPasswordAndDatabase() {
        assertNull(DatabaseProbes.configFromEnvironment(emptyMap()))
        assertNull(DatabaseProbes.configFromEnvironment(mapOf("POSTGRES_USER" to "u", "POSTGRES_PASSWORD" to "p")))
        assertNull(DatabaseProbes.configFromEnvironment(mapOf("POSTGRES_USER" to "u", "POSTGRES_DB" to "d")))
        val built = DatabaseProbes.configFromEnvironment(
            mapOf("POSTGRES_USER" to "u", "POSTGRES_PASSWORD" to "p", "POSTGRES_DB" to "d", "DB_PORT" to "6543")
        )!!
        assertEquals("jdbc:postgresql://localhost:6543/d", built.jdbcUrl)
    }

    @Test
    fun explicitDatabaseUrlWinsAndSecretsAreNotInToString() {
        val config = DatabaseProbes.configFromEnvironment(
            mapOf(
                "DATABASE_URL" to "jdbc:postgresql://db:5432/x",
                "POSTGRES_USER" to "relay-user",
                "POSTGRES_PASSWORD" to "s3cret-value"
            )
        )!!
        assertEquals("jdbc:postgresql://db:5432/x", config.jdbcUrl)
        val text = config.toString()
        assertFalse(text.contains("s3cret-value") || text.contains("relay-user") || text.contains("db:5432"))
    }

    @Test
    fun unreachableDatabaseReportsDownWithoutCrashing() = runBlocking {
        // Port 1 on loopback refuses connections quickly; nothing is listening there.
        val probe = JdbcDatabaseProbe(DatabaseConfig("jdbc:postgresql://127.0.0.1:1/none", "u", "p"))
        try {
            assertEquals(DatabaseState.DOWN, probe.check())
        } finally {
            probe.close()
        }
    }
}
