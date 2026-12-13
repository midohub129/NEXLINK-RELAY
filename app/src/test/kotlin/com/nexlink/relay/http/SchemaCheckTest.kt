package com.nexlink.relay.http

import com.nexlink.relay.DatabaseProbe
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.testApplication
import com.nexlink.relay.relayModule
import org.flywaydb.core.Flyway
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

/** A16 (schema health S1-S7) and A18 (the service never migrates). */
class SchemaCheckTest : HttpTestBase() {
    private val mainLocation = arrayOf("classpath:db/migration")
    private val extraLocations = arrayOf("classpath:db/migration", "classpath:db/h1_extra")

    private fun flyway(locations: Array<String>): Flyway = FlywaySchemaCheck.newFlyway(url!!, user, password, schema, locations)
    private fun check(locations: Array<String> = mainLocation) = FlywaySchemaCheck(flyway(locations), { connectAs(user, password) })
    private fun exec(sql: String) = connectAs(user, password).use { it.createStatement().use { st -> st.execute(sql) } }

    @Test
    fun healthySchemaPasses() {
        assertTrue(check().isHealthy())
    }

    @Test
    fun missingHistoryTableFails() {
        exec("DROP TABLE flyway_schema_history")
        assertFalse(check().isHealthy())
    }

    @Test
    fun pendingMigrationFails() {
        // the code knows V2, the database only has V1
        assertFalse(check(extraLocations).isHealthy())
    }

    @Test
    fun migrationUnknownToTheCodeFails() {
        flyway(extraLocations).migrate()
        // the database is newer than the code
        assertFalse(check(mainLocation).isHealthy())
        assertTrue(check(extraLocations).isHealthy())
    }

    @Test
    fun checksumMismatchFails() {
        exec("UPDATE flyway_schema_history SET checksum = 12345 WHERE version = '1'")
        assertFalse(check().isHealthy())
    }

    @Test
    fun failedMigrationRecordFails() {
        exec("UPDATE flyway_schema_history SET success = false WHERE version = '1'")
        assertFalse(check().isHealthy())
    }

    @Test
    fun missingCoreTableFails() {
        exec("DROP TABLE audit_events CASCADE")
        assertFalse(check().isHealthy())
    }

    @Test
    fun readyEndpointReports503SchemaMismatchAndPairingIsRefused() = withUnhealthyApp()

    private fun withUnhealthyApp() {
        exec("DROP TABLE audit_events CASCADE")
        val d = deps(schemaCheck = check())
        withApp(d) {
            val ready = client.get("/health/ready")
            assertEquals(HttpStatusCode.ServiceUnavailable, ready.status)
            assertTrue(ready.bodyAsText().contains("\"database\":\"SCHEMA_MISMATCH\""))
            val r = postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\"}")
            assertEquals(HttpStatusCode.ServiceUnavailable, r.status)
            assertEquals(HttpRules.UNAVAILABLE_BODY, r.bodyAsText())
        }
    }

    @Test
    fun readyEndpointIs200WhenHealthy() {
        withApp(deps(schemaCheck = check())) {
            val ready = client.get("/health/ready")
            assertEquals(HttpStatusCode.OK, ready.status)
            assertTrue(ready.bodyAsText().contains("\"database\":\"UP\""))
        }
    }
}

/** A18: starting the service against an empty schema creates nothing. */
class NoMigrationAtStartTest : HttpTestBase() {
    override val migrateSchema: Boolean = false

    @Test
    fun serviceDoesNotMigrateAnEmptySchema() {
        val check = FlywaySchemaCheck(FlywaySchemaCheck.newFlyway(url!!, user, password, schema), connect = { connectAs(user, password) })
        withApp(deps(schemaCheck = check)) {
            val ready = client.get("/health/ready")
            assertEquals(HttpStatusCode.ServiceUnavailable, ready.status)
            assertEquals(HttpStatusCode.ServiceUnavailable, postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\"}").status)
        }
        assertEquals("0", scalar("SELECT count(*) FROM information_schema.tables WHERE table_schema = '$schema'"))
    }

    @Test
    fun serviceSourcesNeverCallMigrate() {
        val files = File("app/src/main/kotlin/com/nexlink/relay").walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        assertTrue(files.isNotEmpty(), "main sources not found from ${File(".").absolutePath}")
        for (f in files) {
            val text = f.readText()
            assertFalse(text.contains(".migrate("), "${f.name} must not migrate")
            assertFalse(text.contains(".clean("), "${f.name} must not clean")
        }
    }
}
