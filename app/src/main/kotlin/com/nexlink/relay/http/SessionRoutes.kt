package com.nexlink.relay.http

import com.nexlink.relay.pairing.PairingEngine
import com.nexlink.relay.session.DEVICE_ID_HEADER
import com.nexlink.relay.session.PairingSessions
import com.nexlink.relay.session.SessionIssueResult
import com.nexlink.relay.session.SessionProof
import com.nexlink.relay.session.SessionRequest
import com.nexlink.relay.session.SessionToken
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable

// ---- H4 bodies. Unknown fields are rejected, every field is required. ---------------------------------

@Serializable
class SessionProofBody(val pairingId: String, val pop: String)

@Serializable
class SessionBody(val deviceId: String, val challengeId: String, val nonce: String, val proofs: List<SessionProofBody>)

@Serializable
class SessionResponse(val token: String, val tokenType: String, val expiresAtMillis: Long, val grants: List<String>)

@Serializable
class AccessResponse(val role: String)

private const val NO_STORE = "no-store"

private suspend fun ApplicationCall.shapeSession(): SessionRequest? {
    val bytes = readBody() ?: return null
    val b = decode(bytes, SessionBody.serializer())
    val nonce = b?.let { HttpRules.strictBase64(it.nonce, 32, 32) }
    if (b == null || nonce == null ||
        !PairingEngine.validDeviceId(b.deviceId) || !HttpRules.validChallengeId(b.challengeId) ||
        b.proofs.isEmpty() || b.proofs.size > PairingSessions.MAX_PROOFS ||
        b.proofs.map { it.pairingId }.toSet().size != b.proofs.size ||
        b.proofs.any { !PairingEngine.validPairingId(it.pairingId) }
    ) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    val proofs = ArrayList<SessionProof>(b.proofs.size)
    for (p in b.proofs) {
        val pop = HttpRules.strictProof(p.pop)
        if (pop == null) {
            respondRejected(HttpStatusCode.BadRequest)
            return null
        }
        proofs.add(SessionProof(p.pairingId, pop))
    }
    return SessionRequest(b.deviceId, b.challengeId, nonce, proofs)
}

/** `Authorization: Bearer <token>`: one non-blank token without whitespace, at most [SessionToken.MAX_CHARS] characters. */
private fun bearerToken(header: String?): String? {
    if (header == null) return null
    val prefix = "Bearer "
    if (!header.regionMatches(0, prefix, 0, prefix.length, ignoreCase = true)) return null
    val value = header.substring(prefix.length)
    if (value.isBlank() || value.any { it.isWhitespace() } || value.length > SessionToken.MAX_CHARS) return null
    return value
}

fun Route.sessionRoutes(deps: PairingHttpDeps) {

    post("/v1/sessions") {
        val req = call.shaped(deps) { call.shapeSession() } ?: return@post
        call.guarded(deps) {
            val result = withContext(Dispatchers.IO) { deps.sessions.issue(req) }
            when (result) {
                is SessionIssueResult.Issued -> {
                    call.response.header(HttpHeaders.CacheControl, NO_STORE)
                    call.respondText(
                        strictJson.encodeToString(
                            SessionResponse.serializer(),
                            SessionResponse(result.token.reveal(), "Bearer", result.expiresAtMillis, result.grants)
                        ),
                        ContentType.Application.Json,
                        HttpStatusCode.Created
                    )
                }
                SessionIssueResult.Rejected -> call.respondRejected(HttpStatusCode.Unauthorized)
            }
        }
    }

    get("/v1/pairings/{id}/access") {
        val pairingId = call.parameters["id"]
        if (pairingId == null || !PairingEngine.validPairingId(pairingId)) {
            call.respondRejected(HttpStatusCode.BadRequest)
            return@get
        }
        val token = bearerToken(call.request.headers[HttpHeaders.Authorization])
        val deviceId = call.request.headers[DEVICE_ID_HEADER]
        if (token == null || deviceId == null || !PairingEngine.validDeviceId(deviceId)) {
            call.respondRejected(HttpStatusCode.Unauthorized)
            return@get
        }
        call.guarded(deps) {
            val role = withContext(Dispatchers.IO) { deps.sessions.authorize(token, deviceId, pairingId) }
            if (role == null) {
                call.respondRejected(HttpStatusCode.Unauthorized)
            } else {
                call.response.header(HttpHeaders.CacheControl, NO_STORE)
                call.respondText(
                    strictJson.encodeToString(AccessResponse.serializer(), AccessResponse(role.name)),
                    ContentType.Application.Json,
                    HttpStatusCode.OK
                )
            }
        }
    }
}
