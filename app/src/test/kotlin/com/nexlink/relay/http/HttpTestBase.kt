package com.nexlink.relay.http

import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.PublicKeySign
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.TinkProtoKeysetFormat
import com.google.crypto.tink.signature.SignatureConfig
import com.nexlink.relay.DatabaseProbe
import com.nexlink.relay.DatabaseState
import com.nexlink.relay.pairing.EnrollmentCode
import com.nexlink.relay.pairing.FailureThrottle
import com.nexlink.relay.pairing.PairingEngine
import com.nexlink.relay.pairing.PairingRole
import com.nexlink.relay.pairing.Pop
import com.nexlink.relay.pairing.PopPurpose
import com.nexlink.relay.pairing.PublicKeyMaterial
import com.nexlink.relay.relayModule
import com.nexlink.relay.session.PairingSessions
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.flywaydb.core.Flyway
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeEach
import java.security.SecureRandom
import java.sql.Connection
import java.sql.DriverManager
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

/** Probe that always says the database is up (readiness is not what these tests are about). */
object UpProbe : DatabaseProbe {
    override suspend fun check(): DatabaseState = DatabaseState.UP
    override fun close() {}
}

class MutableClock(var now: Instant) : Clock() {
    override fun getZone(): ZoneId = ZoneId.of("UTC")
    override fun withZone(zone: ZoneId?): Clock = this
    override fun instant(): Instant = now
}

/** A device with its own Ed25519 key, signing the way Tink TINK output does. */
class Party(val id: String) {
    private val handle: KeysetHandle = KeysetHandle.generateNew(KeyTemplates.get("ED25519"))
    private val signer: PublicKeySign = handle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
    val keyset: ByteArray = TinkProtoKeysetFormat.serializeKeysetWithoutSecret(handle.publicKeysetHandle)
    val material: PublicKeyMaterial = PublicKeyMaterial.fromTinkKeyset(keyset)
    val fp: ByteArray get() = material.fingerprint
    fun sign(message: ByteArray): ByteArray = signer.sign(message)
}

class Challenge(val id: String, val nonce: ByteArray, val expiresAtMillis: Long)

/**
 * Shared harness: a throw-away PostgreSQL schema per test (migrated with the real migrations), a controllable
 * clock, and helpers that drive the four H1 routes over HTTP with real signatures.
 */
abstract class HttpTestBase {
    protected val url: String? = System.getenv("RELAY_TEST_DATABASE_URL")
    protected val user: String = System.getenv("RELAY_TEST_DATABASE_USER") ?: "nexlink"
    protected val password: String = System.getenv("RELAY_TEST_DATABASE_PASSWORD") ?: ""
    protected val schema = "h_" + UUID.randomUUID().toString().replace("-", "")
    protected val server = "https://relay.example.test"
    protected val clock = MutableClock(Instant.parse("2026-12-01T10:00:00Z"))
    protected val connectCount = AtomicInteger()
    private val opened = mutableListOf<Connection>()
    private var migrated = false

    init {
        SignatureConfig.register()
    }

    /** Subclasses that need an unmigrated or custom schema set this to false. */
    protected open val migrateSchema: Boolean = true

    protected fun connectAs(dbUser: String, dbPassword: String): Connection =
        DriverManager.getConnection(url, dbUser, dbPassword).also {
            it.createStatement().use { st -> st.execute("SET search_path TO $schema") }
            synchronized(opened) { opened += it }
        }

    protected fun connect(): Connection {
        connectCount.incrementAndGet()
        return connectAs(user, password)
    }

    @BeforeEach
    fun setUpSchema() {
        if (System.getenv("CI") == "true") assertNotNull(url, "CI must provide RELAY_TEST_DATABASE_URL")
        assumeTrue(url != null, "RELAY_TEST_DATABASE_URL not set")
        DriverManager.getConnection(url, user, password).use { it.createStatement().execute("CREATE SCHEMA $schema") }
        migrated = true
        if (migrateSchema) {
            Flyway.configure().dataSource(url, user, password)
                .schemas(schema).defaultSchema(schema).locations("classpath:db/migration").load().migrate()
        }
    }

    @AfterEach
    fun dropSchema() {
        synchronized(opened) { opened.forEach { runCatching { it.close() } } }
        if (migrated) DriverManager.getConnection(url, user, password).use { it.createStatement().execute("DROP SCHEMA $schema CASCADE") }
    }

    protected fun engine(
        throttle: FailureThrottle = FailureThrottle(10, Duration.ofMinutes(10), clock),
        connectFn: () -> Connection = { connect() },
        beforeCommit: (() -> Unit)? = null,
        origin: String = server
    ) = PairingEngine(
        connectFn, origin, clock, SecureRandom(), throttle,
        FailureThrottle(1000, Duration.ofMinutes(10), clock), beforeCommit
    )

    protected fun deps(
        engine: PairingEngine = engine(),
        schemaCheck: SchemaCheck = AlwaysHealthySchema,
        limits: ChallengeLimits = ChallengeLimits(clock),
        connectFn: () -> Connection = { connect() },
        log: (String) -> Unit = {},
        sourceOf: (io.ktor.server.application.ApplicationCall) -> String = { it.request.headers["X-Test-Source"] ?: "10.0.0.1" },
        sessions: PairingSessions? = null,
        origin: String = server
    ) = PairingHttpDeps(
        engine, connectFn, schemaCheck, limits, sourceOf, clock, log, SecureRandom(), 0,
        serverOrigin = origin, sessionsOverride = sessions
    )

    protected fun withApp(d: PairingHttpDeps, block: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        application { relayModule(UpProbe, d) }
        block()
    }

    // ---- HTTP helpers ----------------------------------------------------------------------------

    protected fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    protected suspend fun ApplicationTestBuilder.postJson(
        path: String,
        body: String,
        source: String? = null,
        type: ContentType? = ContentType.Application.Json,
        forwarded: String? = null
    ): HttpResponse = client.post(path) {
        if (source != null) header("X-Test-Source", source)
        if (forwarded != null) header("X-Forwarded-For", forwarded)
        if (type != null) contentType(type)
        setBody(body)
    }

    protected fun parse(text: String): JsonObject = Json.parseToJsonElement(text).jsonObject

    protected suspend fun ApplicationTestBuilder.challenge(purpose: PopPurpose, pairingId: String?, source: String? = null): Challenge {
        val body = buildJsonObject {
            put("purpose", purpose.name)
            if (pairingId != null) put("pairingId", pairingId)
        }.toString()
        val r = postJson("/v1/auth/challenges", body, source)
        check(r.status.value == 200) { "challenge failed: ${r.status}" }
        val o = parse(r.bodyAsText())
        return Challenge(
            o["challengeId"]!!.jsonPrimitive.content,
            Base64.getDecoder().decode(o["nonce"]!!.jsonPrimitive.content),
            o["expiresAtMillis"]!!.jsonPrimitive.content.toLong()
        )
    }

    protected fun createJson(
        admin: Party, pid: String, codeHash: ByteArray, ch: Challenge, signer: Party = admin
    ): String {
        val pre = Pop.preimage(PopPurpose.PAIRING_CREATE, server, pid, admin.id, PairingRole.ADMIN, ch.nonce, ch.expiresAtMillis, admin.fp, codeHash)
        return buildJsonObject {
            put("pairingId", pid)
            put("adminDeviceId", admin.id)
            put("adminSigningKeyset", b64(admin.keyset))
            put("codeHash", b64(codeHash))
            put("challengeId", ch.id)
            put("nonce", b64(ch.nonce))
            put("pop", b64(signer.sign(pre)))
        }.toString()
    }

    protected fun activateJson(
        pid: String, linked: Party, admin: Party, code: ByteArray, ch: Challenge, signCode: ByteArray = code
    ): String {
        val pre = Pop.preimage(
            PopPurpose.PAIRING_ACTIVATE, server, pid, linked.id, PairingRole.LINKED, ch.nonce, ch.expiresAtMillis,
            linked.fp, EnrollmentCode.hash(signCode) + admin.fp
        )
        return buildJsonObject {
            put("code", b64(code))
            put("linkedDeviceId", linked.id)
            put("linkedSigningKeyset", b64(linked.keyset))
            put("challengeId", ch.id)
            put("nonce", b64(ch.nonce))
            put("pop", b64(linked.sign(pre)))
        }.toString()
    }

    protected fun confirmJson(pid: String, admin: Party, linkedFp: ByteArray, ch: Challenge): String {
        val pre = Pop.preimage(PopPurpose.PAIRING_CONFIRM, server, pid, admin.id, PairingRole.ADMIN, ch.nonce, ch.expiresAtMillis, admin.fp, linkedFp)
        return buildJsonObject {
            put("adminDeviceId", admin.id)
            put("linkedKeyFingerprint", b64(linkedFp))
            put("challengeId", ch.id)
            put("nonce", b64(ch.nonce))
            put("pop", b64(admin.sign(pre)))
        }.toString()
    }

    protected suspend fun ApplicationTestBuilder.createOverHttp(admin: Party, pid: String, code: ByteArray, source: String? = null): HttpResponse {
        val ch = challenge(PopPurpose.PAIRING_CREATE, null, source)
        return postJson("/v1/pairings", createJson(admin, pid, EnrollmentCode.hash(code), ch), source)
    }

    protected suspend fun ApplicationTestBuilder.activateOverHttp(pid: String, linked: Party, admin: Party, code: ByteArray, source: String? = null, signCode: ByteArray = code): HttpResponse {
        val ch = challenge(PopPurpose.PAIRING_ACTIVATE, pid, source)
        return postJson("/v1/pairings/$pid/activate", activateJson(pid, linked, admin, code, ch, signCode), source)
    }

    protected suspend fun ApplicationTestBuilder.confirmOverHttp(pid: String, admin: Party, linkedFp: ByteArray, source: String? = null): HttpResponse {
        val ch = challenge(PopPurpose.PAIRING_CONFIRM, pid, source)
        return postJson("/v1/pairings/$pid/confirm", confirmJson(pid, admin, linkedFp, ch), source)
    }

    protected fun statusJson(
        pid: String, who: Party, role: PairingRole, ch: Challenge, signer: Party = who, deviceId: String = who.id
    ): String {
        val pre = Pop.preimage(PopPurpose.PAIRING_STATUS, server, pid, deviceId, role, ch.nonce, ch.expiresAtMillis, who.fp, ByteArray(0))
        return buildJsonObject {
            put("deviceId", deviceId)
            put("challengeId", ch.id)
            put("nonce", b64(ch.nonce))
            put("pop", b64(signer.sign(pre)))
        }.toString()
    }

    protected suspend fun ApplicationTestBuilder.statusOverHttp(
        pid: String, who: Party, role: PairingRole, source: String? = null
    ): HttpResponse {
        val ch = challenge(PopPurpose.PAIRING_STATUS, pid, source)
        return postJson("/v1/pairings/$pid/status", statusJson(pid, who, role, ch), source)
    }

    protected fun revokeJson(
        pid: String, who: Party, role: PairingRole, ch: Challenge, signer: Party = who, deviceId: String = who.id
    ): String {
        val pre = Pop.preimage(PopPurpose.PAIRING_REVOKE, server, pid, deviceId, role, ch.nonce, ch.expiresAtMillis, who.fp, ByteArray(0))
        return buildJsonObject {
            put("deviceId", deviceId)
            put("challengeId", ch.id)
            put("nonce", b64(ch.nonce))
            put("pop", b64(signer.sign(pre)))
        }.toString()
    }

    protected suspend fun ApplicationTestBuilder.revokeOverHttp(
        pid: String, who: Party, role: PairingRole, source: String? = null
    ): HttpResponse {
        val ch = challenge(PopPurpose.PAIRING_REVOKE, pid, source)
        return postJson("/v1/pairings/$pid/revoke", revokeJson(pid, who, role, ch), source)
    }

    /** One transaction: the deferred cross-table invariants are checked at commit, not between statements. */
    protected fun inOneTransaction(vararg sql: String) {
        connectAs(user, password).use { c ->
            c.autoCommit = false
            c.createStatement().use { st -> sql.forEach { st.execute(it) } }
            c.commit()
        }
    }


    // ---- H4 session helpers ----------------------------------------------------------------------

    /** Full enrollment over HTTP: create -> activate -> confirm. Returns the pairing id; the pairing ends ACTIVE. */
    protected suspend fun ApplicationTestBuilder.enrollActive(admin: Party, linked: Party, source: String? = null): String {
        val pid = pid()
        val code = newCode()
        check(createOverHttp(admin, pid, code, source).status.value == 201) { "create failed" }
        check(activateOverHttp(pid, linked, admin, code, source).status.value == 200) { "activate failed" }
        check(confirmOverHttp(pid, admin, linked.fp, source).status.value == 200) { "confirm failed" }
        check(pairingStatus(pid) == "ACTIVE") { "pairing not active" }
        return pid
    }

    protected suspend fun ApplicationTestBuilder.sessionChallenge(source: String? = null): Challenge =
        challenge(PopPurpose.SESSION, null, source)

    /** One SESSION proof for one pairing; [signOrigin] lets a test sign for another relay origin. */
    protected fun sessionPop(
        pid: String, who: Party, role: PairingRole, ch: Challenge,
        signer: Party = who, deviceId: String = who.id, signOrigin: String = server,
        purpose: PopPurpose = PopPurpose.SESSION, pairingForPreimage: String = pid
    ): ByteArray {
        val pre = Pop.preimage(purpose, signOrigin, pairingForPreimage, deviceId, role, ch.nonce, ch.expiresAtMillis, who.fp, ByteArray(0))
        return signer.sign(pre)
    }

    /** pairs of (pairingId, pop bytes) */
    protected fun sessionJson(deviceId: String, ch: Challenge, proofs: List<Pair<String, ByteArray>>, nonce: ByteArray = ch.nonce): String =
        buildJsonObject {
            put("deviceId", deviceId)
            put("challengeId", ch.id)
            put("nonce", b64(nonce))
            put("proofs", buildJsonArray {
                proofs.forEach { (id, pop) ->
                    add(buildJsonObject { put("pairingId", id); put("pop", b64(pop)) })
                }
            })
        }.toString()

    /** Asks for a SESSION challenge and posts one proof per (pairing, role) signed by [who]. */
    protected suspend fun ApplicationTestBuilder.issueSession(
        who: Party, pairings: List<Pair<String, PairingRole>>, source: String? = null
    ): HttpResponse {
        val ch = sessionChallenge(source)
        return postJson("/v1/sessions", sessionJson(who.id, ch, pairings.map { (id, role) -> id to sessionPop(id, who, role, ch) }), source)
    }

    protected fun tokenOf(r: String): String = parse(r)["token"]!!.jsonPrimitive.content

    protected suspend fun ApplicationTestBuilder.access(
        pid: String, token: String?, deviceId: String?, authorization: String? = token?.let { "Bearer $it" }
    ): HttpResponse = client.get("/v1/pairings/$pid/access") {
        if (authorization != null) header("Authorization", authorization)
        if (deviceId != null) header("X-NEXLINK-Device-Id", deviceId)
    }

    protected fun update(sql: String): Int = connectAs(user, password).use { c -> c.createStatement().use { it.executeUpdate(sql) } }

    // ---- database helpers ------------------------------------------------------------------------

    protected fun scalar(sql: String): String? = connectAs(user, password).use { c ->
        c.createStatement().use { st -> st.executeQuery(sql).use { if (it.next()) it.getString(1) else null } }
    }

    protected fun pairingStatus(pid: String) = scalar("SELECT status FROM pairings WHERE pairing_id='$pid'")

    private var pidCounter = 0
    protected fun pid() = "pairing-for-http-test-%05d".format(++pidCounter)
    protected fun newCode(): ByteArray = EnrollmentCode.generate(SecureRandom())
}
