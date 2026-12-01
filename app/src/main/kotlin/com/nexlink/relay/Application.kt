package com.nexlink.relay

import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationStopped
import io.ktor.server.application.install
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.response.respond
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import kotlinx.serialization.Serializable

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
    relayModule(DatabaseProbes.fromEnvironment())
}

/**
 * Installs the service with an explicit database probe so tests can control readiness.
 * Phase 1 scope: liveness and a real readiness check only. No auth or relay features yet.
 */
fun Application.relayModule(probe: DatabaseProbe) {
    install(ContentNegotiation) { json() }
    monitor.subscribe(ApplicationStopped) { probe.close() }

    routing {
        // Process liveness only. Never touches the database.
        get("/health/live") {
            call.respond(LiveResponse(status = "UP", service = "nexlink-relay"))
        }
        // Ready only when the database answers. Failure details are never returned to callers.
        get("/health/ready") {
            when (probe.check()) {
                DatabaseState.UP ->
                    call.respond(ReadyResponse(status = "UP", database = "UP"))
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
    }
}
