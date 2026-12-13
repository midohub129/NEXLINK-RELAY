package com.nexlink.relay.http

import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import org.flywaydb.core.Flyway
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * S6 of R-HTTP v2.4 section 14.1-b ("the order of versions is contiguous, without gaps"), as approved: the recorded
 * versions, ordered numerically, miss no whole number between the smallest and the largest. Installation order, the
 * starting version and decimal versions are not part of the rule.
 */
class SchemaHistoryOrderTest : HttpTestBase() {
    override val migrateSchema: Boolean = false

    private val main = "classpath:db/migration"
    private val extra = "classpath:db/h1_extra"
    private val gap = "classpath:db/h1_gap"

    private fun flyway(vararg locations: String): Flyway =
        Flyway.configure().dataSource(url, user, password).schemas(schema).defaultSchema(schema)
            .locations(*locations).cleanDisabled(true).load()

    private fun check(vararg locations: String) =
        FlywaySchemaCheck(FlywaySchemaCheck.newFlyway(url!!, user, password, schema, arrayOf(*locations)), connect = { connectAs(user, password) })

    private fun historyRows() = scalar("SELECT count(*) FROM flyway_schema_history")!!.toInt()
    private fun tables() = scalar("SELECT count(*) FROM information_schema.tables WHERE table_schema = '$schema'")!!.toInt()
    private fun versions(): List<String> {
        val out = ArrayList<String>()
        connectAs(user, password).use { c ->
            c.createStatement().use { st ->
                st.executeQuery("SELECT version FROM flyway_schema_history WHERE version IS NOT NULL").use { rs ->
                    while (rs.next()) out.add(rs.getString(1))
                }
            }
        }
        return out.sortedBy { it.toBigDecimal() }
    }

    @Test
    fun contiguousRuleOnVersionLists() {
        for (ok in listOf(
            listOf("1"), listOf("1", "2", "3"), listOf("2"), listOf("2", "3"), listOf("2", "1"),
            listOf("1", "1.1"), listOf("1", "1.1", "2"), emptyList()
        )) assertTrue(FlywaySchemaCheck.contiguous(ok), ok.toString())
        for (bad in listOf(listOf("1", "3"), listOf("1", "1.1", "3"), listOf("3", "1"), listOf("1", "1.2.3"))) {
            assertFalse(FlywaySchemaCheck.contiguous(bad), bad.toString())
        }
    }

    @Test
    fun contiguousHistoryStaysHealthy() {
        flyway(main, extra).migrate()
        assertEquals(listOf("1", "2"), versions())
        assertTrue(FlywaySchemaCheck.versionsContiguous { connectAs(user, password) })
        assertTrue(check(main, extra).isHealthy())
    }

    @Test
    fun aGapInTheRecordedVersionsIsDetected() {
        flyway(main, gap).migrate()
        assertEquals(listOf("1", "3"), versions())
        assertFalse(FlywaySchemaCheck.versionsContiguous { connectAs(user, password) })
        assertFalse(check(main, gap).isHealthy())
    }

    @Test
    fun aRefusedStateChangesNothingAndPairingIsRefusedWith503() {
        flyway(main, gap).migrate()
        val rows = historyRows()
        val tableCount = tables()
        withApp(deps(schemaCheck = check(main, gap))) {
            assertEquals(HttpStatusCode.ServiceUnavailable, client.get("/health/ready").status)
            val r = postJson("/v1/auth/challenges", "{\"purpose\":\"PAIRING_CREATE\"}")
            assertEquals(HttpStatusCode.ServiceUnavailable, r.status)
            assertEquals(HttpRules.UNAVAILABLE_BODY, r.bodyAsText())
        }
        assertEquals(rows, historyRows())
        assertEquals(tableCount, tables())
        assertEquals("0", scalar("SELECT count(*) FROM auth_challenges"))
        assertEquals(listOf("1", "3"), versions())
    }
}
