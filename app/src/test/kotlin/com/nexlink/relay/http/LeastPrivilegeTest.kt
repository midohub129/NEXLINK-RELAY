package com.nexlink.relay.http

import io.ktor.http.HttpStatusCode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.sql.DriverManager
import java.sql.SQLException
import java.util.UUID

/**
 * A17: the whole H1 flow and the schema check run as a role that has data access only (no DDL), which is how
 * `relay_app` is provisioned in production (docs/OPERATIONS.md). The role is global to the cluster and is removed in `finally`.
 */
class LeastPrivilegeTest : HttpTestBase() {

    @Test
    fun flowAndSchemaCheckWorkWithoutDdlPrivileges() {
        val role = "h1_app_" + UUID.randomUUID().toString().replace("-", "").take(12)
        val rolePassword = "t" + UUID.randomUUID().toString().replace("-", "")
        DriverManager.getConnection(url, user, password).use { c ->
            c.createStatement().use { st ->
                st.execute("CREATE ROLE $role LOGIN PASSWORD '$rolePassword' NOSUPERUSER NOCREATEDB NOCREATEROLE")
                st.execute("GRANT USAGE ON SCHEMA $schema TO $role")
                st.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA $schema TO $role")
                st.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA $schema TO $role")
            }
        }
        try {
            // the role really cannot change the schema
            connectAs(role, rolePassword).use { c ->
                assertThrows(SQLException::class.java) { c.createStatement().use { it.execute("CREATE TABLE ddl_attempt (x int)") } }
                assertThrows(SQLException::class.java) { c.createStatement().use { it.execute("DROP TABLE pairings") } }
            }
            val asRole: () -> java.sql.Connection = { connectAs(role, rolePassword) }
            val flyway = FlywaySchemaCheck.newFlyway(url!!, role, rolePassword, schema)
            val schemaCheck = FlywaySchemaCheck(flyway, asRole)
            assertTrue(schemaCheck.isHealthy(), "schema check must work read-only")

            withApp(deps(engine = engine(connectFn = asRole), schemaCheck = schemaCheck, connectFn = asRole)) {
                val admin = Party("admin-a17")
                val linked = Party("linked-a17")
                val p = pid()
                val code = newCode()
                assertEquals(HttpStatusCode.Created, createOverHttp(admin, p, code).status)
                assertEquals(HttpStatusCode.OK, activateOverHttp(p, linked, admin, code).status)
                assertEquals(HttpStatusCode.OK, confirmOverHttp(p, admin, linked.fp).status)
                assertEquals("ACTIVE", pairingStatus(p))
            }
        } finally {
            DriverManager.getConnection(url, user, password).use { c ->
                c.createStatement().use { st ->
                    runCatching { st.execute("DROP OWNED BY $role") }
                    runCatching { st.execute("DROP ROLE IF EXISTS $role") }
                }
            }
        }
    }
}
