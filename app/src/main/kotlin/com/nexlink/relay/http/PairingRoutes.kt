package com.nexlink.relay.http

import com.nexlink.relay.pairing.ActivateRequest
import com.nexlink.relay.pairing.ConfirmRequest
import com.nexlink.relay.pairing.CreateRequest
import com.nexlink.relay.pairing.EnrollmentResult
import com.nexlink.relay.pairing.IssuedChallenge
import com.nexlink.relay.pairing.PairingEngine
import com.nexlink.relay.pairing.PopPurpose
import com.nexlink.relay.pairing.PublicKeyMaterial
import com.nexlink.relay.pairing.RejectReason
import com.nexlink.relay.pairing.RevokeRequest
import com.nexlink.relay.pairing.StatusRequest
import com.nexlink.relay.pairing.StatusResult
import com.nexlink.relay.session.PairingSessions
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.origin
import io.ktor.server.request.contentType
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.post
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerializationException
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory
import java.security.SecureRandom
import java.sql.Connection
import java.sql.SQLException
import java.time.Clock
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import kotlin.coroutines.cancellation.CancellationException

// ---- request / response bodies (R-HTTP 4). Unknown fields are rejected, every field is required. ---------

@Serializable
class ChallengeBody(val purpose: String, val pairingId: String? = null)

@Serializable
class CreatePairingBody(
    val pairingId: String,
    val adminDeviceId: String,
    val adminSigningKeyset: String,
    val codeHash: String,
    val challengeId: String,
    val nonce: String,
    val pop: String
)

@Serializable
class ActivateBody(
    val code: String,
    val linkedDeviceId: String,
    val linkedSigningKeyset: String,
    val challengeId: String,
    val nonce: String,
    val pop: String
)

@Serializable
class ConfirmBody(
    val adminDeviceId: String,
    val linkedKeyFingerprint: String,
    val challengeId: String,
    val nonce: String,
    val pop: String
)

@Serializable
class StatusBody(val deviceId: String, val challengeId: String, val nonce: String, val pop: String)

/** Optional fields are omitted when null (the JSON encoder does not encode default values). */
@Serializable
class StatusResponse(
    val status: String,
    val expiresAtMillis: Long? = null,
    val linkedDeviceId: String? = null,
    val linkedSigningKeyset: String? = null
)

@Serializable
class ChallengeResponse(val challengeId: String, val nonce: String, val expiresAtMillis: Long)

@Serializable
class PairingStateResponse(val status: String, val expiresAtMillis: Long)

@Serializable
class PairingStatusOnlyResponse(val status: String)

/** Everything the pairing routes need. Tests build it with their own engine, clock and source resolver. */
class PairingHttpDeps(
    val engine: PairingEngine,
    val connect: () -> Connection,
    val schema: SchemaCheck,
    val limits: ChallengeLimits,
    val sourceOf: (ApplicationCall) -> String,
    val clock: Clock = Clock.systemUTC(),
    val log: (String) -> Unit = DEFAULT_LOG,
    val random: SecureRandom = SecureRandom(),
    val purgeEveryMinutes: Long = 5,
    val onStop: () -> Unit = {},
    /** The raw relay origin the engine was built with; normalised by the same [ServerId.normalize] inside the sessions. */
    val serverOrigin: String,
    sessionsOverride: PairingSessions? = null
) {
    /** L5, decided atomically in the database (see [OpenChallengeGate]). */
    val gate = OpenChallengeGate(connect, clock, limits.openCap)

    /** H4: session grants (issue and per-request authorisation). */
    val sessions: PairingSessions = sessionsOverride ?: PairingSessions(connect, serverOrigin, clock, random)

    companion object {
        private val logger = LoggerFactory.getLogger("com.nexlink.relay.http")
        val DEFAULT_LOG: (String) -> Unit = { logger.warn(it) }
    }
}

object HttpRules {
    const val MAX_BODY_BYTES = 8 * 1024
    const val REJECTED_BODY = "{\"error\":\"REQUEST_REJECTED\"}"
    const val UNAVAILABLE_BODY = "{\"error\":\"UNAVAILABLE\"}"

    /** The engine does not expose when the throttle lifts; the window is the upper bound (documented). */
    const val ACTIVATE_THROTTLE_RETRY_SECONDS = 600L
    const val OPEN_CAP_RETRY_SECONDS = 5L

    val CHALLENGE_PURPOSES: Map<String, PopPurpose> = mapOf(
        "PAIRING_CREATE" to PopPurpose.PAIRING_CREATE,
        "PAIRING_ACTIVATE" to PopPurpose.PAIRING_ACTIVATE,
        "PAIRING_CONFIRM" to PopPurpose.PAIRING_CONFIRM,
        "PAIRING_STATUS" to PopPurpose.PAIRING_STATUS,
        "PAIRING_REVOKE" to PopPurpose.PAIRING_REVOKE,
        "SESSION" to PopPurpose.SESSION
    )

    private val challengeId = Regex("^[A-Za-z0-9_-]{1,128}$")
    fun validChallengeId(s: String): Boolean = challengeId.matches(s)

    /**
     * Standard Base64 with padding, strictly decoded (no whitespace, no alphabet mix, canonical form).
     * Returns null when the text is not exactly that or the decoded length is outside [min, max].
     */
    fun strictBase64(text: String, min: Int, max: Int): ByteArray? {
        if (text.length > 4 * ((max + 2) / 3)) return null
        val bytes = try {
            Base64.getDecoder().decode(text)
        } catch (e: IllegalArgumentException) {
            return null
        }
        if (bytes.size < min || bytes.size > max) return null
        if (Base64.getEncoder().encodeToString(bytes) != text) return null
        return bytes
    }

    /**
     * Reads at most [max] bytes from the request stream and stops at the first byte beyond it, so an oversized or
     * chunked body is never buffered whole. Returns null when the body is larger than [max].
     */
    suspend fun readLimited(channel: ByteReadChannel, max: Int): ByteArray? {
        val buf = ByteArray(max + 1)
        var n = 0
        while (n < buf.size) {
            val r = channel.readAvailable(buf, n, buf.size - n)
            if (r < 0) break
            n += r
        }
        return if (n > max) null else buf.copyOf(n)
    }

    /** A proof is a 64-byte Ed25519 signature or the 69-byte Tink TINK form. */
    fun strictProof(text: String): ByteArray? {
        val b = strictBase64(text, 64, 69) ?: return null
        return if (b.size == 64 || b.size == 69) b else null
    }

    /** Engine reason -> HTTP status. MALFORMED never depends on state; every other rejection is one 401. */
    fun rejectStatus(reason: RejectReason): HttpStatusCode =
        if (reason == RejectReason.MALFORMED) HttpStatusCode.BadRequest else HttpStatusCode.Unauthorized
}

internal val strictJson = Json { ignoreUnknownKeys = false; isLenient = false }

internal suspend fun ApplicationCall.respondRejected(status: HttpStatusCode, retryAfterSeconds: Long? = null) {
    if (retryAfterSeconds != null) response.header(HttpHeaders.RetryAfter, retryAfterSeconds.toString())
    respondText(HttpRules.REJECTED_BODY, ContentType.Application.Json, status)
}

internal suspend fun ApplicationCall.respondUnavailable(status: HttpStatusCode) {
    respondText(HttpRules.UNAVAILABLE_BODY, ContentType.Application.Json, status)
}

/** Reads the body once. Wrong content type -> 415, too large -> 400. Both with the generic body. */
internal suspend fun ApplicationCall.readBody(): ByteArray? {
    if (!request.contentType().match(ContentType.Application.Json)) {
        respondRejected(HttpStatusCode.UnsupportedMediaType)
        return null
    }
    val declared = request.headers[HttpHeaders.ContentLength]?.toLongOrNull()
    if (declared != null && declared > HttpRules.MAX_BODY_BYTES) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    // The limit is enforced while the stream is consumed: Content-Length above is only an early check.
    val bytes = HttpRules.readLimited(receiveChannel(), HttpRules.MAX_BODY_BYTES)
    if (bytes == null) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    return bytes
}

internal fun <T> decode(bytes: ByteArray, serializer: kotlinx.serialization.KSerializer<T>): T? = try {
    val text = String(bytes, Charsets.UTF_8)
    // kotlinx.serialization silently keeps the last of two equal keys, so duplicates are refused explicitly first.
    if (JsonDuplicateKeys.found(text)) null else strictJson.decodeFromString(serializer, text)
} catch (e: SerializationException) {
    null
} catch (e: IllegalArgumentException) {
    null
}

private fun jsonOf(response: ChallengeResponse): String = strictJson.encodeToString(ChallengeResponse.serializer(), response)

private fun stateJson(expiresAt: Instant?, status: String): String =
    strictJson.encodeToString(PairingStateResponse.serializer(), PairingStateResponse(status, expiresAt?.toEpochMilli() ?: 0L))

/**
 * Request-shape phase (R-HTTP 5.2): content type, size, JSON, Base64, lengths, identifiers, keyset parsing. It never
 * touches the database, the engine or the schema check, so a malformed request gets 400/415 whatever the server state.
 * [block] answers the caller itself and returns null when the request is not acceptable. An unexpected failure
 * (anything that is not a cancellation) becomes a generic 500; cancellation is always rethrown. Nothing about the
 * failure is returned and only the class name is logged.
 */
internal suspend fun <T : Any> ApplicationCall.shaped(deps: PairingHttpDeps, block: suspend () -> T?): T? =
    try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        deps.log("request shape check failed: " + e.javaClass.simpleName)
        respondUnavailable(HttpStatusCode.InternalServerError)
        null
    }

/** Execution phase: schema health first, then whatever needs the database. Nothing about a failure is ever returned. */
internal suspend fun ApplicationCall.guarded(deps: PairingHttpDeps, block: suspend () -> Unit) {
    val healthy = withContext(Dispatchers.IO) { deps.schema.isHealthy() }
    if (!healthy) {
        respondUnavailable(HttpStatusCode.ServiceUnavailable)
        return
    }
    try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: SQLException) {
        deps.log("pairing request failed: " + e.javaClass.simpleName)
        respondUnavailable(HttpStatusCode.ServiceUnavailable)
    } catch (e: Exception) {
        deps.log("pairing request failed: " + e.javaClass.simpleName)
        respondUnavailable(HttpStatusCode.InternalServerError)
    }
}

private suspend fun ApplicationCall.respondResult(
    result: EnrollmentResult,
    ok: HttpStatusCode,
    body: (Instant?) -> String
) {
    when (result) {
        is EnrollmentResult.Success -> respondText(body(result.expiresAt), ContentType.Application.Json, ok)
        is EnrollmentResult.Replayed -> respondText(body(result.expiresAt), ContentType.Application.Json, ok)
        is EnrollmentResult.Rejected -> respondRejected(HttpRules.rejectStatus(result.reason))
        EnrollmentResult.Throttled -> respondRejected(HttpStatusCode.TooManyRequests, HttpRules.ACTIVATE_THROTTLE_RETRY_SECONDS)
    }
}

/** A challenge for a pairing the relay does not know looks exactly like a real one (R-HTTP 4.1). */
private fun decoyChallenge(deps: PairingHttpDeps): IssuedChallenge {
    val id = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(18).also(deps.random::nextBytes))
    val nonce = ByteArray(32).also(deps.random::nextBytes)
    val expires = deps.clock.instant().truncatedTo(ChronoUnit.MILLIS).plus(PairingEngine.CHALLENGE_TTL)
    return IssuedChallenge(id, nonce, expires)
}

private class ChallengeRequest(val purpose: PopPurpose, val pairingId: String?)

private suspend fun ApplicationCall.shapeChallenge(): ChallengeRequest? {
    val bytes = readBody() ?: return null
    val body = decode(bytes, ChallengeBody.serializer())
    val purpose = body?.let { HttpRules.CHALLENGE_PURPOSES[it.purpose] }
    if (body == null || purpose == null) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    val pairingId = body.pairingId
    // CREATE and SESSION are not bound to a pairing; every other purpose is.
    val shapeOk = if (purpose == PopPurpose.PAIRING_CREATE || purpose == PopPurpose.SESSION) {
        pairingId == null
    } else {
        pairingId != null && PairingEngine.validPairingId(pairingId)
    }
    if (!shapeOk) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    return ChallengeRequest(purpose, pairingId)
}

private suspend fun ApplicationCall.shapeCreate(): CreateRequest? {
    val bytes = readBody() ?: return null
    val b = decode(bytes, CreatePairingBody.serializer())
    val keyset = b?.let { HttpRules.strictBase64(it.adminSigningKeyset, 1, 256) }
    val codeHash = b?.let { HttpRules.strictBase64(it.codeHash, 32, 32) }
    val nonce = b?.let { HttpRules.strictBase64(it.nonce, 32, 32) }
    val pop = b?.let { HttpRules.strictProof(it.pop) }
    if (b == null || keyset == null || codeHash == null || nonce == null || pop == null ||
        !PairingEngine.validPairingId(b.pairingId) || !PairingEngine.validDeviceId(b.adminDeviceId) ||
        !HttpRules.validChallengeId(b.challengeId)
    ) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    val admin = try {
        PublicKeyMaterial.fromTinkKeyset(keyset)
    } catch (e: IllegalArgumentException) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    return CreateRequest(b.pairingId, b.adminDeviceId, admin, codeHash, b.challengeId, nonce, pop)
}

private suspend fun ApplicationCall.shapeActivate(deps: PairingHttpDeps): ActivateRequest? {
    val pairingId = parameters["id"]
    val bytes = readBody() ?: return null
    val b = decode(bytes, ActivateBody.serializer())
    val code = b?.let { HttpRules.strictBase64(it.code, 16, 128) }
    val keyset = b?.let { HttpRules.strictBase64(it.linkedSigningKeyset, 1, 256) }
    val nonce = b?.let { HttpRules.strictBase64(it.nonce, 32, 32) }
    val pop = b?.let { HttpRules.strictProof(it.pop) }
    if (pairingId == null || !PairingEngine.validPairingId(pairingId) ||
        b == null || code == null || keyset == null || nonce == null || pop == null ||
        !PairingEngine.validDeviceId(b.linkedDeviceId) || !HttpRules.validChallengeId(b.challengeId)
    ) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    val linked = try {
        PublicKeyMaterial.fromTinkKeyset(keyset)
    } catch (e: IllegalArgumentException) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    // The source is read from the connection (no I/O); the client never sends it.
    return ActivateRequest(pairingId, b.linkedDeviceId, linked, code, b.challengeId, nonce, pop, deps.sourceOf(this))
}

private suspend fun ApplicationCall.shapeConfirm(): ConfirmRequest? {
    val pairingId = parameters["id"]
    val bytes = readBody() ?: return null
    val b = decode(bytes, ConfirmBody.serializer())
    val fingerprint = b?.let { HttpRules.strictBase64(it.linkedKeyFingerprint, 32, 32) }
    val nonce = b?.let { HttpRules.strictBase64(it.nonce, 32, 32) }
    val pop = b?.let { HttpRules.strictProof(it.pop) }
    if (pairingId == null || !PairingEngine.validPairingId(pairingId) ||
        b == null || fingerprint == null || nonce == null || pop == null ||
        !PairingEngine.validDeviceId(b.adminDeviceId) || !HttpRules.validChallengeId(b.challengeId)
    ) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    return ConfirmRequest(pairingId, b.adminDeviceId, fingerprint, b.challengeId, nonce, pop)
}

private suspend fun ApplicationCall.shapeStatus(): StatusRequest? {
    val pairingId = parameters["id"]
    val bytes = readBody() ?: return null
    val b = decode(bytes, StatusBody.serializer())
    val nonce = b?.let { HttpRules.strictBase64(it.nonce, 32, 32) }
    val pop = b?.let { HttpRules.strictProof(it.pop) }
    if (pairingId == null || !PairingEngine.validPairingId(pairingId) ||
        b == null || nonce == null || pop == null ||
        !PairingEngine.validDeviceId(b.deviceId) || !HttpRules.validChallengeId(b.challengeId)
    ) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    return StatusRequest(pairingId, b.deviceId, b.challengeId, nonce, pop)
}

private suspend fun ApplicationCall.shapeRevoke(): RevokeRequest? {
    val pairingId = parameters["id"]
    val bytes = readBody() ?: return null
    val b = decode(bytes, StatusBody.serializer()) // revoke has the same shape as a status query
    val nonce = b?.let { HttpRules.strictBase64(it.nonce, 32, 32) }
    val pop = b?.let { HttpRules.strictProof(it.pop) }
    if (pairingId == null || !PairingEngine.validPairingId(pairingId) ||
        b == null || nonce == null || pop == null ||
        !PairingEngine.validDeviceId(b.deviceId) || !HttpRules.validChallengeId(b.challengeId)
    ) {
        respondRejected(HttpStatusCode.BadRequest)
        return null
    }
    return RevokeRequest(pairingId, b.deviceId, b.challengeId, nonce, pop)
}

/**
 * Installs the H1, H2 and H3 routes: challenges, create, activate, confirm, status, revoke. Each route first checks the shape of the request
 * ([shaped]: no database, no engine, no schema check), then runs the rest under [guarded].
 */
fun Route.pairingRoutes(deps: PairingHttpDeps) {

    post("/v1/auth/challenges") {
        val req = call.shaped(deps) { call.shapeChallenge() } ?: return@post
        call.guarded(deps) {
            val retry = deps.limits.tryAcquire(req.purpose, req.pairingId, deps.sourceOf(call))
            if (retry > 0) {
                call.respondRejected(HttpStatusCode.TooManyRequests, retry)
                return@guarded
            }
            // L5: the room check and the issuance are one atomic step in the database.
            val outcome = withContext(Dispatchers.IO) { deps.gate.issueIfRoom { deps.engine.issueChallenge(req.purpose, req.pairingId) } }
            if (outcome !is GateOutcome.Done) {
                call.respondRejected(HttpStatusCode.TooManyRequests, HttpRules.OPEN_CAP_RETRY_SECONDS)
                return@guarded
            }
            val issued = outcome.value ?: decoyChallenge(deps)
            call.respondText(
                jsonOf(ChallengeResponse(issued.id, Base64.getEncoder().encodeToString(issued.nonce), issued.expiresAt.toEpochMilli())),
                ContentType.Application.Json,
                HttpStatusCode.OK
            )
        }
    }

    post("/v1/pairings") {
        val req = call.shaped(deps) { call.shapeCreate() } ?: return@post
        call.guarded(deps) {
            val result = withContext(Dispatchers.IO) { deps.engine.createPairing(req) }
            call.respondResult(result, HttpStatusCode.Created) { stateJson(it, "PENDING") }
        }
    }

    post("/v1/pairings/{id}/activate") {
        val req = call.shaped(deps) { call.shapeActivate(deps) } ?: return@post
        call.guarded(deps) {
            val result = withContext(Dispatchers.IO) { deps.engine.activate(req) }
            call.respondResult(result, HttpStatusCode.OK) { stateJson(it, "AWAITING_CONFIRMATION") }
        }
    }

    post("/v1/pairings/{id}/status") {
        val req = call.shaped(deps) { call.shapeStatus() } ?: return@post
        call.guarded(deps) {
            when (val result = withContext(Dispatchers.IO) { deps.engine.status(req) }) {
                is StatusResult.Found -> {
                    val v = result.view
                    val body = StatusResponse(
                        v.status,
                        v.expiresAt?.toEpochMilli(),
                        v.linkedDeviceId,
                        v.linkedKeyset?.let { Base64.getEncoder().encodeToString(it) }
                    )
                    // The answer can carry a public key: never cached by clients or intermediaries.
                    call.response.header(HttpHeaders.CacheControl, "no-store")
                    call.respondText(strictJson.encodeToString(StatusResponse.serializer(), body), ContentType.Application.Json, HttpStatusCode.OK)
                }
                is StatusResult.Rejected -> call.respondRejected(HttpRules.rejectStatus(result.reason))
            }
        }
    }

    post("/v1/pairings/{id}/revoke") {
        val req = call.shaped(deps) { call.shapeRevoke() } ?: return@post
        call.guarded(deps) {
            val result = withContext(Dispatchers.IO) { deps.engine.revoke(req) }
            call.respondResult(result, HttpStatusCode.OK) {
                strictJson.encodeToString(PairingStatusOnlyResponse.serializer(), PairingStatusOnlyResponse("REVOKED"))
            }
        }
    }

    post("/v1/pairings/{id}/confirm") {
        val req = call.shaped(deps) { call.shapeConfirm() } ?: return@post
        call.guarded(deps) {
            val result = withContext(Dispatchers.IO) { deps.engine.confirm(req) }
            call.respondResult(result, HttpStatusCode.OK) {
                strictJson.encodeToString(PairingStatusOnlyResponse.serializer(), PairingStatusOnlyResponse("ACTIVE"))
            }
        }
    }
}

/** Default source: direct peer, or `X-Forwarded-For` only behind a configured trusted proxy. */
fun defaultSourceResolver(trusted: TrustedProxies): (ApplicationCall) -> String = { call ->
    SourceAddress.resolve(call.request.origin.remoteAddress, call.request.headers["X-Forwarded-For"], trusted)
}

