package com.nexlink.relay.session

import io.ktor.server.application.ApplicationCall

const val DEVICE_ID_HEADER = "X-NEXLINK-Device-Id"

/**
 * Reads the two headers the Android client already sends (`Authorization: Bearer <token>` and
 * `X-NEXLINK-Device-Id`). Callers must answer every rejection with the same generic 401 and
 * never expose the reason.
 */
class RequestAuthenticator(private val sessions: SessionService) {
    fun authenticate(authorization: String?, deviceIdHeader: String?): AuthResult {
        val token = bearerToken(authorization)
            ?: return AuthResult.Rejected(RejectReason.MALFORMED)
        return sessions.authenticate(token, deviceIdHeader)
    }

    private fun bearerToken(header: String?): String? {
        if (header == null) return null
        val prefix = "Bearer "
        if (!header.regionMatches(0, prefix, 0, prefix.length, ignoreCase = true)) return null
        val value = header.substring(prefix.length)
        return value.takeIf { it.isNotBlank() && it.none { c -> c.isWhitespace() } }
    }
}

fun ApplicationCall.authenticateRelayRequest(authenticator: RequestAuthenticator): AuthResult =
    authenticator.authenticate(
        request.headers["Authorization"],
        request.headers[DEVICE_ID_HEADER]
    )
