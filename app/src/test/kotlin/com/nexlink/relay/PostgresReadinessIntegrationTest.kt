package com.nexlink.relay

import io.ktor.client.request.get
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.testApplication
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test

/**
 * Runs against a real PostgreSQL. CI always provides one (RELAY_TEST_DATABASE_URL); locally the
 * check is skipped when the variable is absent. In CI a missing database fails the build
 * instead of silently skipping.
 */
class PostgresReadinessIntegrationTest {
    private val url = System.getenv("RELAY_TEST_DATABASE_URL")

    @Test
    fun ciProvidesARealDatabase() {
        if (System.getenv("CI") == "true") {
            assertNotNull(url, "CI must provide RELAY_TEST_DATABASE_URL")
        }
    }

    @Test
    fun readyIsUpAgainstARealPostgres() {
        assumeTrue(url != null, "RELAY_TEST_DATABASE_URL not set")
        val probe = JdbcDatabaseProbe(
            DatabaseConfig(
                url!!,
                System.getenv("RELAY_TEST_DATABASE_USER") ?: "nexlink",
                System.getenv("RELAY_TEST_DATABASE_PASSWORD") ?: ""
            )
        )
        testApplication {
            application { relayModule(probe) }
            assertEquals(HttpStatusCode.OK, client.get("/health/ready").status)
        }
    }

    @Test
    fun readyIs503WithWrongCredentialsOnARealPostgres() {
        assumeTrue(url != null, "RELAY_TEST_DATABASE_URL not set")
        val probe = JdbcDatabaseProbe(DatabaseConfig(url!!, "no-such-user", "wrong"))
        testApplication {
            application { relayModule(probe) }
            assertEquals(HttpStatusCode.ServiceUnavailable, client.get("/health/ready").status)
        }
    }
}
