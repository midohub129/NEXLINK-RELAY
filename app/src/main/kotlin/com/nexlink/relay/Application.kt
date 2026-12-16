package com.nexlink.relay

import com.nexlink.relay.http.ChallengeMaintenance
import com.nexlink.relay.http.PairingHttpDeps
import com.nexlink.relay.http.PairingRuntime
import com.nexlink.relay.http.pairingRoutes
import com.nexlink.relay.http.sessionRoutes
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationStarted
import io.ktor.server.application.ApplicationStopped
import io.ktor.server.application.install
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.response.respond
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Name of the background thread that runs the first schema check at startup (also used by tests). */
const val SCHEMA_STARTUP_THREAD = "relay-schema-startup-check"

@Serializable
data class LiveResponse(val status: String, val service: String)

@Serializable
data class ReadyResponse(val status: String, val database: String)

fun main() {
    val port = System.getenv("PORT")?.toIntOrNull() ?: 8080
    embeddedServer(Netty, host = "0.0.0.0", port = port) {
        module()
    }.start(wait = true)
}

/** Production entry point; also the module named in application.conf. */
fun Application.module() {
    relayModule(DatabaseProbes.fromEnvironment(), PairingRuntime.fromEnvironment(System.getenv()))
}

/**
 * Installs the service with an explicit database probe so tests can control readiness.
 * With [pairing] the H1 pairing routes are installed and readiness also requires a healthy schema
 * (read-only check; the service never migrates). Without it only the health routes exist.
 */
fun Application.relayModule(probe: DatabaseProbe, pairing: PairingHttpDeps? = null) {
    install(ContentNegotiation) { json() }
    monitor.subscribe(ApplicationStopped) {
        probe.close()
        pairing?.onStop?.invoke()
    }

    if (pairing != null) {
        // R-HTTP 14.1-b: an initial schema check at startup. Read-only, off the startup path, and it never fails the
        // startup: an unhealthy schema only means pairing requests are refused (503) until it is correct. The result is
        // cached by the schema check, which is then re-evaluated on demand at most every 60 seconds.
        monitor.subscribe(ApplicationStarted) {
            Thread({
                val healthy = try {
                    pairing.schema.isHealthy()
                } catch (e: Exception) {
                    pairing.log("startup schema check failed: " + e.javaClass.simpleName)
                    false
                }
                pairing.log("startup schema check: " + if (healthy) "healthy" else "NOT healthy, pairing requests are refused")
            }, SCHEMA_STARTUP_THREAD).apply { isDaemon = true }.start()
        }
    }

    if (pairing != null && pairing.purgeEveryMinutes > 0) {
        val purge = Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "relay-challenge-purge").apply { isDaemon = true }
        }
        purge.scheduleWithFixedDelay({
            try {
                ChallengeMaintenance.purgeExpired(pairing.connect, pairing.clock.instant())
            } catch (e: Exception) {
                pairing.log("challenge purge failed: " + e.javaClass.simpleName)
            }
        }, pairing.purgeEveryMinutes, pairing.purgeEveryMinutes, TimeUnit.MINUTES)
        monitor.subscribe(ApplicationStopped) { purge.shutdownNow() }
    }

    routing {
        // Process liveness only. Never touches the database.
        get("/health/live") {
            call.respond(LiveResponse(status = "UP", service = "nexlink-relay"))
        }
        // Ready only when the database answers (and, with pairing enabled, the schema is healthy).
        // Failure details are never returned to callers.
        get("/health/ready") {
            when (probe.check()) {
                DatabaseState.UP -> {
                    val schemaOk = pairing == null || withContext(Dispatchers.IO) { pairing.schema.isHealthy() }
                    if (schemaOk) {
                        call.respond(ReadyResponse(status = "UP", database = "UP"))
                    } else {
                        call.respond(
                            HttpStatusCode.ServiceUnavailable,
                            ReadyResponse(status = "DOWN", database = "SCHEMA_MISMATCH")
                        )
                    }
                }
                DatabaseState.NOT_CONFIGURED ->
                    call.respond(
                        HttpStatusCode.ServiceUnavailable,
                        ReadyResponse(status = "DOWN", database = "NOT_CONFIGURED")
                    )
                DatabaseState.DOWN ->
                    call.respond(
                        HttpStatusCode.ServiceUnavailable,
                        ReadyResponse(status = "DOWN", database = "DOWN")
                    )
            }
        }
        if (pairing != null) {
            pairingRoutes(pairing)
            sessionRoutes(pairing)
        }
    }
}
