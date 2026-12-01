package com.nexlink.relay

import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

fun main() {
    val port = System.getenv("PORT")?.toIntOrNull() ?: 8080
    embeddedServer(Netty, host = "0.0.0.0", port = port) {
        routing {
            get("/health/live") {
                call.respond(mapOf("status" to "UP", "service" to "nexlink-relay"))
            }
            get("/health/ready") {
                // TODO: replace with a real database readiness check before deployment.
                call.respond(mapOf("status" to "STARTING", "database" to "NOT_CHECKED"))
            }
        }
    }.start(wait = true)
}
