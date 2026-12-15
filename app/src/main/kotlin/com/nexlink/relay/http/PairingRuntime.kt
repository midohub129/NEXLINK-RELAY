package com.nexlink.relay.http

import com.nexlink.relay.DatabaseProbes
import com.nexlink.relay.pairing.PairingEngine
import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import java.time.Clock

/**
 * Builds the production wiring from the environment. The service never runs migrations: the schema is
 * prepared by the separate deployment step (docs/OPERATIONS.md) and only verified here, read-only.
 *
 * Required: POSTGRES_USER / POSTGRES_PASSWORD (+ DATABASE_URL or POSTGRES_DB) - the least-privilege
 * `relay_app` role - and RELAY_PUBLIC_ORIGIN. Optional: TRUSTED_PROXY_CIDRS (comma separated).
 * Without the required values the pairing routes are simply not installed.
 */
object PairingRuntime {
    fun fromEnvironment(env: Map<String, String>): PairingHttpDeps? {
        val config = DatabaseProbes.configFromEnvironment(env) ?: return null
        val origin = env["RELAY_PUBLIC_ORIGIN"]?.takeIf { it.isNotBlank() } ?: return null
        val trusted = TrustedProxies(
            env["TRUSTED_PROXY_CIDRS"].orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }
        )

        val pool = HikariDataSource(
            HikariConfig().apply {
                jdbcUrl = config.jdbcUrl
                username = config.user
                password = config.password
                maximumPoolSize = 8
                connectionTimeout = 2_000
                validationTimeout = 1_000
                initializationFailTimeout = -1
                poolName = "relay-pairing"
            }
        )
        val clock = Clock.systemUTC()
        val connect: () -> java.sql.Connection = { pool.connection }
        val flyway = FlywaySchemaCheck.newFlyway(config.jdbcUrl, config.user, config.password)
        val schema = CachedSchemaCheck(FlywaySchemaCheck(flyway, connect, PairingHttpDeps.DEFAULT_LOG), clock)

        return PairingHttpDeps(
            engine = PairingEngine(connect, origin, clock),
            connect = connect,
            schema = schema,
            limits = ChallengeLimits(clock),
            sourceOf = defaultSourceResolver(trusted),
            clock = clock,
            onStop = { pool.close() },
            serverOrigin = origin
        )
    }
}
