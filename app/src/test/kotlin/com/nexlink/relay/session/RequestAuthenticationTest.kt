package com.nexlink.relay.session

import com.nexlink.relay.UnconfiguredDatabaseProbe
import com.nexlink.relay.relayModule
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test

class RequestAuthenticationTest {
    private var now = 5_000L
    private val active = mutableSetOf("device-a", "device-b")
    private val service = SessionService(InMemorySessionStore(), { it in active }, clock = { now }, ttlMillis = 60_000)
    private val authenticator = RequestAuthenticator(service)

    // A stand-in protected route. The real WebSocket endpoint comes in Phase 3.
    private fun Application.protectedRoute() {
        relayModule(UnconfiguredDatabaseProbe)
        routing {
            get("/test/protected") {
                when (val result = call.authenticateRelayRequest(authenticator)) {
                    is AuthResult.Authenticated -> call.respondText("device=${result.deviceId}")
                    is AuthResult.Rejected -> call.respond(HttpStatusCode.Unauthorized)
                }
            }
        }
    }

    @Test
    fun validTokenAndMatchingDeviceIdIsAccepted() = testApplication {
        application { protectedRoute() }
        val token = service.issue("device-a").token.reveal()

        val response = client.get("/test/protected") {
            header("Authorization", "Bearer $token")
            header(DEVICE_ID_HEADER, "device-a")
        }

        assertEquals(HttpStatusCode.OK, response.status)
        assertEquals("device=device-a", response.bodyAsText())
    }

    @Test
    fun theBearerSchemeIsCaseInsensitive() = testApplication {
        application { protectedRoute() }
        val token = service.issue("device-a").token.reveal()

        val response = client.get("/test/protected") {
            header("Authorization", "bearer $token")
            header(DEVICE_ID_HEADER, "device-a")
        }

        assertEquals(HttpStatusCode.OK, response.status)
    }

    @Test
    fun aDifferentDeviceIdHeaderCannotChangeTheIdentity() = testApplication {
        application { protectedRoute() }
        val token = service.issue("device-a").token.reveal()

        val response = client.get("/test/protected") {
            header("Authorization", "Bearer $token")
            header(DEVICE_ID_HEADER, "device-b")
        }

        assertEquals(HttpStatusCode.Unauthorized, response.status)
        assertFalse(response.bodyAsText().contains("device-b"))
    }

    @Test
    fun everyRejectionIsTheSameGeneric401() = testApplication {
        application { protectedRoute() }
        val valid = service.issue("device-a")
        val revoked = service.issue("device-a").also { service.revokeSession(it.sessionId) }
        val expired = service.issue("device-a")
        now += 61_000

        val bodies = mutableSetOf<String>()
        suspend fun check(auth: String?, device: String?) {
            val response = client.get("/test/protected") {
                if (auth != null) header("Authorization", auth)
                if (device != null) header(DEVICE_ID_HEADER, device)
            }
            assertEquals(HttpStatusCode.Unauthorized, response.status)
            bodies += response.bodyAsText()
        }

        check(null, null)
        check(null, "device-a")
        check("Bearer ${valid.token.reveal()}", null)
        check("Basic abc", "device-a")
        check("Bearer", "device-a")
        check("Bearer a b", "device-a")
        check("Bearer unknown-token", "device-a")
        check("Bearer ${revoked.token.reveal()}", "device-a")
        check("Bearer ${expired.token.reveal()}", "device-a")

        // Nothing in the responses distinguishes the failure reasons.
        assertEquals(1, bodies.size)
    }
}
