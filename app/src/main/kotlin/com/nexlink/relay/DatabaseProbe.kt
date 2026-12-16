package com.nexlink.relay

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import org.slf4j.LoggerFactory

enum class DatabaseState { UP, DOWN, NOT_CONFIGURED }

/** Answers one question: can the relay use its database right now? */
interface DatabaseProbe {
    suspend fun check(): DatabaseState
    fun close() {}
}

data class DatabaseConfig(val jdbcUrl: String, val user: String, val password: String) {
    // Credentials must never reach logs or responses.
    override fun toString(): String = "DatabaseConfig(jdbcUrl=<redacted>, user=<redacted>, password=<redacted>)"
}

object DatabaseProbes {
    /**
     * DATABASE_URL (a JDBC URL) wins; otherwise the URL is built from POSTGRES_DB and optional
     * DB_HOST/DB_PORT. POSTGRES_USER and POSTGRES_PASSWORD are required. Anything missing means
     * NOT_CONFIGURED, never a guessed default.
     */
    fun configFromEnvironment(env: Map<String, String>): DatabaseConfig? {
        val user = env["POSTGRES_USER"]?.takeIf { it.isNotBlank() } ?: return null
        val password = env["POSTGRES_PASSWORD"]?.takeIf { it.isNotBlank() } ?: return null
        val url = env["DATABASE_URL"]?.takeIf { it.isNotBlank() } ?: run {
            val db = env["POSTGRES_DB"]?.takeIf { it.isNotBlank() } ?: return null
            val host = env["DB_HOST"]?.takeIf { it.isNotBlank() } ?: "localhost"
            val port = env["DB_PORT"]?.toIntOrNull() ?: 5432
            "jdbc:postgresql://$host:$port/$db"
        }
        return DatabaseConfig(url, user, password)
    }

    fun fromEnvironment(env: Map<String, String> = System.getenv()): DatabaseProbe =
        configFromEnvironment(env)?.let { JdbcDatabaseProbe(it) } ?: UnconfiguredDatabaseProbe
}

object UnconfiguredDatabaseProbe : DatabaseProbe {
    override suspend fun check(): DatabaseState = DatabaseState.NOT_CONFIGURED
}

/**
 * Pool creation never fails startup (initializationFailTimeout = -1): an unreachable database
 * is reported by readiness instead of crashing the process.
 */
class JdbcDatabaseProbe(config: DatabaseConfig) : DatabaseProbe {
    private val log = LoggerFactory.getLogger(JdbcDatabaseProbe::class.java)

    private val dataSource = HikariDataSource(
        HikariConfig().apply {
            jdbcUrl = config.jdbcUrl
            username = config.user
            password = config.password
            maximumPoolSize = 4
            connectionTimeout = 2_000
            validationTimeout = 1_000
            initializationFailTimeout = -1
            poolName = "relay-health"
        }
    )

    override suspend fun check(): DatabaseState = try {
        dataSource.connection.use { connection ->
            if (connection.isValid(1)) DatabaseState.UP else DatabaseState.DOWN
        }
    } catch (error: Exception) {
        // Class name only: messages from drivers can echo connection details.
        log.warn("Database readiness check failed: {}", error.javaClass.simpleName)
        DatabaseState.DOWN
    }

    override fun close() {
        dataSource.close()
    }
}
