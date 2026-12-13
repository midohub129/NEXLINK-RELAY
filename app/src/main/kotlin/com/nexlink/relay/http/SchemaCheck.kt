package com.nexlink.relay.http

import org.flywaydb.core.Flyway
import java.sql.Connection
import java.time.Clock
import java.time.Duration
import java.time.Instant

/**
 * Read-only schema health (R-HTTP 14.1-b). The relay never migrates: a separate deployment step does.
 * Implementations must never throw; any problem means "not healthy".
 */
fun interface SchemaCheck {
    fun isHealthy(): Boolean
}

object AlwaysHealthySchema : SchemaCheck {
    override fun isHealthy(): Boolean = true
}

/**
 * S1: the Flyway history table exists and can be read by the service role.
 * S2-S6: no failed, pending, unknown-to-the-code, checksum-mismatching or out-of-order migration
 *        (delegated to Flyway's read-only `validate`, with no ignore patterns).
 * S6: the versions recorded in the history, ordered numerically, have no missing whole number between the
 *     smallest and the largest ([versionsContiguous]). Installation order, the starting version and decimal
 *     versions are not part of the rule; duplicates and failed rows are left to Flyway and S2.
 * S7: the core tables exist in the current schema (partial drift detection only; constraints and
 *     triggers are covered by the migration step and the schema invariant tests).
 */
class FlywaySchemaCheck(
    private val flyway: Flyway,
    private val connect: () -> Connection,
    private val log: (String) -> Unit = {}
) : SchemaCheck {

    override fun isHealthy(): Boolean = try {
        historyReadable() && versionsContiguous(connect) && coreTablesPresent() && flywayValid()
    } catch (e: Exception) {
        // Class name only: driver messages can echo connection details.
        log("schema check failed: " + e.javaClass.simpleName)
        false
    }

    private fun historyReadable(): Boolean =
        connect().use { c ->
            c.createStatement().use { st ->
                st.executeQuery("SELECT count(*) FROM flyway_schema_history").use { rs -> rs.next() }
            }
        }

    private fun coreTablesPresent(): Boolean {
        val present = HashSet<String>()
        connect().use { c ->
            c.createStatement().use { st ->
                st.executeQuery("SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()").use { rs ->
                    while (rs.next()) present.add(rs.getString(1))
                }
            }
        }
        return present.containsAll(CORE_TABLES)
    }

    private fun flywayValid(): Boolean {
        val result = flyway.validateWithResult()
        return result.validationSuccessful
    }

    companion object {
        /**
         * S6. The versioned rows of `flyway_schema_history`, ordered numerically, must not miss a whole number between
         * the smallest and the largest version (so 1,3 is refused; 2, 2,3, 2,1 and 1,1.1,2 are fine).
         */
        fun versionsContiguous(connect: () -> Connection): Boolean {
            val versions = ArrayList<String>()
            connect().use { c ->
                c.createStatement().use { st ->
                    st.executeQuery("SELECT version FROM flyway_schema_history WHERE version IS NOT NULL").use { rs ->
                        while (rs.next()) versions.add(rs.getString(1))
                    }
                }
            }
            return contiguous(versions)
        }

        /**
         * Pure form of S6. A version that is not a plain number (for example `1.2.3`) has no numeric order defined by the
         * approved rule, so it is refused (fail closed).
         */
        fun contiguous(versions: List<String>): Boolean {
            if (versions.isEmpty()) return true
            val numbers = versions.map { it.toBigDecimalOrNull() ?: return false }
            val first = numbers.min().setScale(0, java.math.RoundingMode.CEILING).toBigInteger()
            val last = numbers.max().setScale(0, java.math.RoundingMode.FLOOR).toBigInteger()
            if (last < first) return true // no whole number lies between them
            val needed = last - first + java.math.BigInteger.ONE
            if (needed > java.math.BigInteger.valueOf(numbers.size.toLong())) return false
            val whole = numbers.filter { it.stripTrailingZeros().scale() <= 0 }.map { it.toBigInteger() }.toSet()
            var n = first
            while (n <= last) {
                if (n !in whole) return false
                n += java.math.BigInteger.ONE
            }
            return true
        }

        val CORE_TABLES: Set<String> = setOf(
            "devices", "pairings", "pairing_members", "pairing_keys", "enrollment_codes",
            "auth_challenges", "device_sessions", "session_pairings", "audit_events"
        )

        /**
         * Flyway configured for validation only. No ignore patterns, so "future" migrations (a database
         * newer than the code) fail validation too. Clean is disabled.
         */
        fun newFlyway(
            url: String,
            user: String,
            password: String,
            schema: String? = null,
            locations: Array<String> = arrayOf("classpath:db/migration")
        ): Flyway {
            val cfg = Flyway.configure()
                .dataSource(url, user, password)
                .locations(*locations)
                .ignoreMigrationPatterns(*arrayOf<String>())
                .cleanDisabled(true)
            if (schema != null) cfg.schemas(schema).defaultSchema(schema)
            return cfg.load()
        }
    }
}

/** Re-evaluates the delegate at most once per [ttl] (60 s by default); a failed check is cached too. */
class CachedSchemaCheck(
    private val delegate: SchemaCheck,
    private val clock: Clock,
    private val ttl: Duration = Duration.ofSeconds(60)
) : SchemaCheck {
    private var checkedAt: Instant? = null
    private var last = false

    @Synchronized
    override fun isHealthy(): Boolean {
        val now = clock.instant()
        val at = checkedAt
        if (at == null || !now.isBefore(at.plus(ttl))) {
            last = delegate.isHealthy()
            checkedAt = now
        }
        return last
    }
}
