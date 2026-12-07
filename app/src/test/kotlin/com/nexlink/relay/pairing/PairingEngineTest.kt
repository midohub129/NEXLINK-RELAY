package com.nexlink.relay.pairing

import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.PublicKeySign
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.TinkProtoKeysetFormat
import com.google.crypto.tink.signature.SignatureConfig
import org.flywaydb.core.Flyway
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.security.SecureRandom
import java.sql.Connection
import java.sql.DriverManager
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class PairingEngineTest {
    private val url = System.getenv("RELAY_TEST_DATABASE_URL")
    private val user = System.getenv("RELAY_TEST_DATABASE_USER") ?: "nexlink"
    private val password = System.getenv("RELAY_TEST_DATABASE_PASSWORD") ?: ""
    private val schema = "e_" + UUID.randomUUID().toString().replace("-", "")
    private val server = "https://relay.example.test"
    private val opened = mutableListOf<Connection>()
    private var migrated = false

    private class MutableClock(var now: Instant) : Clock() {
        override fun getZone(): ZoneId = ZoneId.of("UTC")
        override fun withZone(zone: ZoneId?): Clock = this
        override fun instant(): Instant = now
    }

    private val clock = MutableClock(Instant.parse("2026-12-01T10:00:00Z"))

    private fun connect(): Connection = DriverManager.getConnection(url, user, password).also {
        it.createStatement().execute("SET search_path TO $schema")
        synchronized(opened) { opened += it }
    }

    private fun engine(
        throttle: FailureThrottle = FailureThrottle(10, Duration.ofMinutes(10), clock),
        beforeCommit: (() -> Unit)? = null
    ) = PairingEngine(
        { connect() }, server, clock, SecureRandom(), throttle,
        FailureThrottle(1000, Duration.ofMinutes(10), clock), beforeCommit
    )

    @BeforeEach
    fun setUp() {
        if (System.getenv("CI") == "true") assertNotNull(url, "CI must provide RELAY_TEST_DATABASE_URL")
        assumeTrue(url != null, "RELAY_TEST_DATABASE_URL not set")
        DriverManager.getConnection(url, user, password).use { it.createStatement().execute("CREATE SCHEMA $schema") }
        Flyway.configure().dataSource(url, user, password)
            .schemas(schema).defaultSchema(schema).locations("classpath:db/migration").load().migrate()
        migrated = true
    }

    @AfterEach
    fun tearDown() {
        synchronized(opened) { opened.forEach { runCatching { it.close() } } }
        if (migrated) DriverManager.getConnection(url, user, password).use { it.createStatement().execute("DROP SCHEMA $schema CASCADE") }
    }

    // ---- test party: a device with its own Ed25519 key, signing the way Tink TINK output does ----

    private inner class Party(val id: String) {
        private val handle: KeysetHandle = KeysetHandle.generateNew(KeyTemplates.get("ED25519"))
        private val signer: PublicKeySign = handle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
        val keyset: ByteArray = TinkProtoKeysetFormat.serializeKeysetWithoutSecret(handle.publicKeysetHandle)
        val material: PublicKeyMaterial = PublicKeyMaterial.fromTinkKeyset(keyset)
        val raw: ByteArray get() = material.rawPublicKey
        val fp: ByteArray get() = material.fingerprint

        /** A real Tink signature (TINK prefix included). */
        fun sign(message: ByteArray): ByteArray = signer.sign(message)
    }

    init {
        SignatureConfig.register()
    }

    private var counter = 0
    private fun pid() = "pairing-for-engine-test-%05d".format(++counter)
    private fun newCode(): ByteArray = EnrollmentCode.generate(SecureRandom())

    private fun create(e: PairingEngine, admin: Party, pid: String, code: ByteArray, signer: Party = admin, codeHash: ByteArray = EnrollmentCode.hash(code)): EnrollmentResult {
        val ch = e.issueChallenge(PopPurpose.PAIRING_CREATE, null)!!
        val pre = Pop.preimage(PopPurpose.PAIRING_CREATE, server, pid, admin.id, PairingRole.ADMIN, ch.nonce, ch.expiresAt.toEpochMilli(), admin.fp, codeHash)
        return e.createPairing(CreateRequest(pid, admin.id, admin.material, codeHash, ch.id, ch.nonce, signer.sign(pre)))
    }

    private fun activate(
        e: PairingEngine, pid: String, linked: Party, admin: Party, code: ByteArray,
        signer: Party = linked, source: String = "src-1", challenge: IssuedChallenge? = null, signCode: ByteArray = code
    ): EnrollmentResult {
        val ch = challenge ?: e.issueChallenge(PopPurpose.PAIRING_ACTIVATE, pid)!!
        val pre = Pop.preimage(
            PopPurpose.PAIRING_ACTIVATE, server, pid, linked.id, PairingRole.LINKED, ch.nonce,
            ch.expiresAt.toEpochMilli(), linked.fp, EnrollmentCode.hash(signCode) + admin.fp
        )
        return e.activate(ActivateRequest(pid, linked.id, linked.material, code, ch.id, ch.nonce, signer.sign(pre), source))
    }

    private fun confirm(e: PairingEngine, pid: String, admin: Party, linkedFp: ByteArray, signer: Party = admin, deviceId: String = admin.id): EnrollmentResult {
        val ch = e.issueChallenge(PopPurpose.PAIRING_CONFIRM, pid)!!
        val pre = Pop.preimage(PopPurpose.PAIRING_CONFIRM, server, pid, deviceId, PairingRole.ADMIN, ch.nonce, ch.expiresAt.toEpochMilli(), admin.fp, linkedFp)
        return e.confirm(ConfirmRequest(pid, deviceId, linkedFp, ch.id, ch.nonce, signer.sign(pre)))
    }

    private fun scalar(sql: String): String? = connect().use { c ->
        c.createStatement().use { st -> st.executeQuery(sql).use { if (it.next()) it.getString(1) else null } }
    }

    private fun status(pid: String) = scalar("SELECT status FROM pairings WHERE pairing_id='$pid'")
    private fun activeKeys(pid: String) = scalar("SELECT count(*) FROM pairing_keys WHERE pairing_id='$pid' AND status='ACTIVE'")!!.toInt()
    private fun rejected(r: EnrollmentResult, reason: RejectReason) = assertEquals(EnrollmentResult.Rejected(reason), r)

    private fun readyPending(e: PairingEngine): Triple<String, Party, ByteArray> {
        val admin = Party("admin-" + UUID.randomUUID().toString().take(8))
        val p = pid()
        val code = newCode()
        assertTrue(create(e, admin, p, code) is EnrollmentResult.Success)
        return Triple(p, admin, code)
    }

    // ---- create -----------------------------------------------------------------------------

    @Test
    fun createStoresPendingPairingWithOneLiveCodeAndHashOnly() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        assertEquals("PENDING", status(p))
        assertEquals(1, activeKeys(p))
        assertEquals("1", scalar("SELECT count(*) FROM enrollment_codes WHERE pairing_id='$p' AND consumed_at IS NULL AND invalidated_at IS NULL"))
        assertEquals(EnrollmentCode.hash(code).joinToString("") { "%02x".format(it) }, scalar("SELECT encode(code_hash,'hex') FROM enrollment_codes WHERE pairing_id='$p'"))
        assertEquals(admin.fp.joinToString("") { "%02x".format(it) }, scalar("SELECT encode(fingerprint,'hex') FROM pairing_keys WHERE pairing_id='$p'"))
    }

    @Test
    fun equivalentCreateReplayAnswersAgainWithoutNewRows() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        val again = create(e, admin, p, code)
        assertTrue(again is EnrollmentResult.Replayed, again.toString())
        assertEquals("1", scalar("SELECT count(*) FROM pairings WHERE pairing_id='$p'"))
        assertEquals("1", scalar("SELECT count(*) FROM enrollment_codes WHERE pairing_id='$p'"))
        assertEquals("1", scalar("SELECT count(*) FROM pairing_keys WHERE pairing_id='$p'"))
    }

    @Test
    fun createReplayWithAnyDifferenceIsAConflict() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        rejected(create(e, admin, p, newCode()), RejectReason.CONFLICT)               // other code hash
        rejected(create(e, Party(admin.id), p, code), RejectReason.CONFLICT)          // other key, same device
        rejected(create(e, Party("someone-else"), p, code), RejectReason.CONFLICT)    // other device
    }

    @Test
    fun createReplayAfterActivationIsAConflict() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        assertTrue(activate(e, p, Party("linked-1"), admin, code) is EnrollmentResult.Success)
        rejected(create(e, admin, p, code), RejectReason.CONFLICT)
    }

    @Test
    fun createWithAnotherKeysSignatureIsRejectedAndTheNonceIsSpent() {
        val e = engine()
        val admin = Party("admin-x")
        val p = pid()
        val ch = e.issueChallenge(PopPurpose.PAIRING_CREATE, null)!!
        val pre = Pop.preimage(PopPurpose.PAIRING_CREATE, server, p, admin.id, PairingRole.ADMIN, ch.nonce, ch.expiresAt.toEpochMilli(), admin.fp, EnrollmentCode.hash(newCode()))
        val h = EnrollmentCode.hash(newCode())
        // wrong signer over a preimage for a different hash as well: invalid either way
        rejected(e.createPairing(CreateRequest(p, admin.id, admin.material, h, ch.id, ch.nonce, Party("imposter").sign(pre))), RejectReason.PROOF_INVALID)
        assertNull(status(p))
        assertNotNull(scalar("SELECT consumed_at FROM auth_challenges WHERE id='${ch.id}'"))
        // the same challenge cannot be used again, not even with a correct proof
        val retry = Pop.preimage(PopPurpose.PAIRING_CREATE, server, p, admin.id, PairingRole.ADMIN, ch.nonce, ch.expiresAt.toEpochMilli(), admin.fp, h)
        rejected(e.createPairing(CreateRequest(p, admin.id, admin.material, h, ch.id, ch.nonce, admin.sign(retry))), RejectReason.CHALLENGE_INVALID)
    }

    @Test
    fun challengeMisuseIsRejected() {
        val e = engine()
        val admin = Party("admin-c")
        val code = newCode()
        // wrong nonce: rejected and the challenge stays usable
        val ch = e.issueChallenge(PopPurpose.PAIRING_CREATE, null)!!
        val p = pid()
        val h = EnrollmentCode.hash(code)
        val pre = Pop.preimage(PopPurpose.PAIRING_CREATE, server, p, admin.id, PairingRole.ADMIN, ch.nonce, ch.expiresAt.toEpochMilli(), admin.fp, h)
        val badNonce = ByteArray(32) { 9 }
        rejected(e.createPairing(CreateRequest(p, admin.id, admin.material, h, ch.id, badNonce, admin.sign(pre))), RejectReason.CHALLENGE_INVALID)
        assertNull(scalar("SELECT consumed_at FROM auth_challenges WHERE id='${ch.id}'"))
        // a CREATE challenge cannot be spent on activate
        val (p2, admin2, code2) = readyPending(e)
        val linked = Party("linked-c")
        rejected(activate(e, p2, linked, admin2, code2, challenge = ch), RejectReason.CHALLENGE_INVALID)
        // expired challenge
        val old = e.issueChallenge(PopPurpose.PAIRING_ACTIVATE, p2)!!
        clock.now = clock.now.plusSeconds(61)
        rejected(activate(e, p2, linked, admin2, code2, challenge = old), RejectReason.CHALLENGE_INVALID)
    }

    // ---- activate / confirm -----------------------------------------------------------------

    @Test
    fun fullFlowEndsActiveWithTwoActiveKeys() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        val linked = Party("linked-f")
        assertTrue(activate(e, p, linked, admin, code) is EnrollmentResult.Success)
        assertEquals("AWAITING_CONFIRMATION", status(p))
        assertEquals("1", scalar("SELECT count(*) FROM enrollment_codes WHERE pairing_id='$p' AND consumed_at IS NOT NULL"))
        assertTrue(confirm(e, p, admin, linked.fp) is EnrollmentResult.Success)
        assertEquals("ACTIVE", status(p))
        assertEquals(2, activeKeys(p))
        assertNull(scalar("SELECT expires_at FROM pairings WHERE pairing_id='$p'"))
        assertEquals("1", scalar("SELECT count(*) FROM audit_events WHERE pairing_id='$p' AND event='PAIRING_CONFIRMED'"))
    }

    @Test
    fun wrongCodesNeverTouchTheLiveCodeAndTheRealOneStillWorks() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        repeat(5) { rejected(activate(e, p, Party("guess-$it"), admin, newCode()), RejectReason.CODE_INVALID) }
        assertEquals("0", scalar("SELECT failed_attempts FROM enrollment_codes WHERE pairing_id='$p'"))
        assertNull(scalar("SELECT invalidated_at FROM enrollment_codes WHERE pairing_id='$p'"))
        assertTrue(activate(e, p, Party("real-linked"), admin, code) is EnrollmentResult.Success)
    }

    @Test
    fun throttleAnswersWithoutReadingOrChangingAnything() {
        val e = engine(throttle = FailureThrottle(3, Duration.ofMinutes(10), clock))
        val (p, admin, code) = readyPending(e)
        repeat(3) { rejected(activate(e, p, Party("g-$it"), admin, newCode()), RejectReason.CODE_INVALID) }
        assertEquals(EnrollmentResult.Throttled, activate(e, p, Party("g-late"), admin, code))
        assertEquals("0", scalar("SELECT failed_attempts FROM enrollment_codes WHERE pairing_id='$p'"))
        assertNull(scalar("SELECT invalidated_at FROM enrollment_codes WHERE pairing_id='$p'"))
        assertEquals("PENDING", status(p))
    }

    @Test
    fun fiveBadProofsWithTheRealCodeInvalidateIt() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        val linked = Party("linked-bp")
        repeat(5) { rejected(activate(e, p, linked, admin, code, signer = Party("forger")), RejectReason.PROOF_INVALID) }
        assertEquals("5", scalar("SELECT failed_attempts FROM enrollment_codes WHERE pairing_id='$p'"))
        assertNotNull(scalar("SELECT invalidated_at FROM enrollment_codes WHERE pairing_id='$p'"))
        rejected(activate(e, p, linked, admin, code), RejectReason.CODE_INVALID)
        assertEquals("PENDING", status(p))
    }

    @Test
    fun proofOverAnotherCodeOrAdminKeyIsRejected() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        val linked = Party("linked-x")
        rejected(activate(e, p, linked, admin, code, signCode = newCode()), RejectReason.PROOF_INVALID)
        val (p2, admin2, code2) = readyPending(e)
        // linked signs while believing the admin key is another one (a swapped QR fingerprint)
        rejected(activate(e, p2, linked, Party("not-the-admin"), code2), RejectReason.PROOF_INVALID)
        assertEquals("PENDING", status(p2))
        assertEquals("PENDING", status(p))
        assertEquals(1, activeKeys(p2))
        assertNotNull(admin2)
    }

    @Test
    fun linkedDeviceCannotBeTheAdminDevice() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        rejected(activate(e, p, Party(admin.id), admin, code), RejectReason.CONFLICT)
        assertEquals("PENDING", status(p))
    }

    @Test
    fun concurrentActivationsWithTheSameCodeHaveExactlyOneWinner() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        val n = 6
        val prepared = (1..n).map { i ->
            val linked = Party("racer-$i")
            val ch = e.issueChallenge(PopPurpose.PAIRING_ACTIVATE, p)!!
            Triple(linked, ch, i)
        }
        val gate = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(n)
        val futures = prepared.map { (linked, ch, i) ->
            pool.submit<EnrollmentResult> { gate.await(); activate(e, p, linked, admin, code, challenge = ch, source = "s$i") }
        }
        gate.countDown()
        val results = futures.map { it.get(60, TimeUnit.SECONDS) }
        pool.shutdown()
        assertEquals(1, results.count { it is EnrollmentResult.Success }, results.toString())
        assertTrue(results.all { it is EnrollmentResult.Success || it is EnrollmentResult.Rejected })
        assertEquals("1", scalar("SELECT count(*) FROM pairing_members WHERE pairing_id='$p' AND role='LINKED'"))
        assertEquals(2, activeKeys(p))
        assertEquals("AWAITING_CONFIRMATION", status(p))
    }

    @Test
    fun concurrentRequestsWithTheSameNonceConsumeItOnce() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        val linked = Party("same-nonce")
        val ch = e.issueChallenge(PopPurpose.PAIRING_ACTIVATE, p)!!
        val n = 6
        val gate = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(n)
        val futures = (1..n).map { pool.submit<EnrollmentResult> { gate.await(); activate(e, p, linked, admin, code, challenge = ch) } }
        gate.countDown()
        val results = futures.map { it.get(60, TimeUnit.SECONDS) }
        pool.shutdown()
        assertEquals(1, results.count { it is EnrollmentResult.Success }, results.toString())
        assertEquals(n - 1, results.count { it == EnrollmentResult.Rejected(RejectReason.CHALLENGE_INVALID) })
    }

    @Test
    fun failureInTheMiddleOfTheSuccessPathRollsEverythingBack() {
        val boom = engine(beforeCommit = { throw IllegalStateException("injected") })
        val plain = engine()
        val (p, admin, code) = readyPending(plain)
        val linked = Party("linked-boom")
        val ch = plain.issueChallenge(PopPurpose.PAIRING_ACTIVATE, p)!!
        assertThrows(IllegalStateException::class.java) { activate(boom, p, linked, admin, code, challenge = ch) }
        assertNull(scalar("SELECT consumed_at FROM enrollment_codes WHERE pairing_id='$p'"))
        assertEquals(1, activeKeys(p))
        assertEquals("PENDING", status(p))
        assertNull(scalar("SELECT consumed_at FROM auth_challenges WHERE id='${ch.id}'"))
        // nothing was spent, so the same attempt can still be made
        assertTrue(activate(plain, p, linked, admin, code, challenge = ch) is EnrollmentResult.Success)
    }

    @Test
    fun keyAlreadyRegisteredElsewhereSpendsTheNonceButNotTheCode() {
        val e = engine()
        val (pa, adminA, _) = readyPending(e)
        val (pb, adminB, codeB) = readyPending(e)
        val reused = Party("reuser")
        // adminA's key tries to enrol as the linked side of pairing B under another device label
        val clone = object {
            val ch = e.issueChallenge(PopPurpose.PAIRING_ACTIVATE, pb)!!
        }
        val pre = Pop.preimage(
            PopPurpose.PAIRING_ACTIVATE, server, pb, reused.id, PairingRole.LINKED, clone.ch.nonce,
            clone.ch.expiresAt.toEpochMilli(), adminA.fp, EnrollmentCode.hash(codeB) + adminB.fp
        )
        val r = e.activate(ActivateRequest(pb, reused.id, adminA.material, codeB, clone.ch.id, clone.ch.nonce, adminA.sign(pre), "src"))
        rejected(r, RejectReason.KEY_UNAVAILABLE)
        assertNull(scalar("SELECT consumed_at FROM enrollment_codes WHERE pairing_id='$pb'"))
        assertEquals("PENDING", status(pb))
        assertEquals(1, activeKeys(pb))
        assertNotNull(scalar("SELECT consumed_at FROM auth_challenges WHERE id='${clone.ch.id}'"))
        assertEquals("PENDING", status(pa))
    }

    @Test
    fun revokedKeyCanNeverEnrolAgain() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        connect().use { c ->
            c.autoCommit = false
            c.createStatement().use {
                it.execute("UPDATE pairing_keys SET status='REVOKED', revoked_at=now() WHERE pairing_id='$p'")
                it.execute("UPDATE enrollment_codes SET invalidated_at=now() WHERE pairing_id='$p'")
                it.execute("UPDATE pairings SET status='REVOKED', expires_at=NULL, revoked_at=now() WHERE pairing_id='$p'")
            }
            c.commit()
        }
        rejected(create(e, admin, pid(), newCode()), RejectReason.CONFLICT)
        assertNotNull(code)
    }

    // ---- expiry and confirmation checks -----------------------------------------------------

    @Test
    fun pendingPairingExpiresLazilyAndStaysReserved() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        clock.now = clock.now.plus(Duration.ofMinutes(11))
        rejected(activate(e, p, Party("late"), admin, code), RejectReason.EXPIRED)
        assertEquals("EXPIRED", status(p))
        assertEquals(0, activeKeys(p))
        assertEquals("0", scalar("SELECT count(*) FROM enrollment_codes WHERE pairing_id='$p' AND consumed_at IS NULL AND invalidated_at IS NULL"))
        rejected(create(e, admin, p, code), RejectReason.CONFLICT)
    }

    @Test
    fun awaitingConfirmationExpiresAndConfirmIsRefused() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        val linked = Party("linked-e")
        assertTrue(activate(e, p, linked, admin, code) is EnrollmentResult.Success)
        clock.now = clock.now.plus(Duration.ofMinutes(11))
        rejected(confirm(e, p, admin, linked.fp), RejectReason.EXPIRED)
        assertEquals("EXPIRED", status(p))
        assertEquals(0, activeKeys(p))
    }

    @Test
    fun confirmOnlyAcceptsTheKeyTheAdminFingerprintedFromTheAdmin() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        val linked = Party("linked-k")
        assertTrue(activate(e, p, linked, admin, code) is EnrollmentResult.Success)
        rejected(confirm(e, p, admin, Party("other").fp), RejectReason.CONFLICT)                  // fingerprint of another key
        rejected(confirm(e, p, admin, linked.fp, signer = linked), RejectReason.PROOF_INVALID)    // linked cannot confirm itself
        rejected(confirm(e, p, admin, linked.fp, deviceId = linked.id), RejectReason.NOT_ALLOWED) // not the admin device
        assertEquals("AWAITING_CONFIRMATION", status(p))
        assertTrue(confirm(e, p, admin, linked.fp) is EnrollmentResult.Success)
        assertEquals("ACTIVE", status(p))
    }

    @Test
    fun confirmBeforeActivationIsRefused() {
        val e = engine()
        val (p, admin, _) = readyPending(e)
        rejected(confirm(e, p, admin, Party("nobody").fp), RejectReason.CONFLICT)
        assertEquals("PENDING", status(p))
    }

    // ---- closure fixes: key binding, concurrent create, code lifecycle, rollbacks ----------------

    @Test
    fun storedKeyMaterialIsDerivedFromTheKeysetItself() {
        val e = engine()
        val (p, admin, _) = readyPending(e)
        assertEquals(admin.keyset.joinToString("") { "%02x".format(it) }, scalar("SELECT encode(keyset_public,'hex') FROM pairing_keys WHERE pairing_id='$p'"))
        assertEquals(admin.raw.joinToString("") { "%02x".format(it) }, scalar("SELECT encode(raw_public_key,'hex') FROM pairing_keys WHERE pairing_id='$p'"))
        assertEquals(admin.material.tinkKeyId.toString(), scalar("SELECT tink_key_id FROM pairing_keys WHERE pairing_id='$p'"))
    }

    @Test
    fun concurrentEquivalentCreatesAllGetTheSameAnswerAndOneRow() {
        val e = engine()
        val admin = Party("admin-race")
        val p = pid()
        val code = newCode()
        val n = 6
        val gate = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(n)
        val futures = (1..n).map { pool.submit<EnrollmentResult> { gate.await(); create(e, admin, p, code) } }
        gate.countDown()
        val results = futures.map { it.get(60, TimeUnit.SECONDS) }
        pool.shutdown()
        assertEquals(1, results.count { it is EnrollmentResult.Success }, results.toString())
        assertEquals(n - 1, results.count { it is EnrollmentResult.Replayed }, results.toString())
        assertEquals("1", scalar("SELECT count(*) FROM pairings WHERE pairing_id='$p'"))
        assertEquals("1", scalar("SELECT count(*) FROM pairing_keys WHERE pairing_id='$p'"))
        assertEquals("1", scalar("SELECT count(*) FROM enrollment_codes WHERE pairing_id='$p'"))
        assertEquals("1", scalar("SELECT count(*) FROM audit_events WHERE pairing_id='$p' AND event='PAIRING_CREATED'"))
    }

    @Test
    fun concurrentCreatesWithDifferentCodesLeaveOneWinnerAndConflicts() {
        val e = engine()
        val admin = Party("admin-race2")
        val p = pid()
        val n = 4
        val gate = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(n)
        val futures = (1..n).map { pool.submit<EnrollmentResult> { gate.await(); create(e, admin, p, newCode()) } }
        gate.countDown()
        val results = futures.map { it.get(60, TimeUnit.SECONDS) }
        pool.shutdown()
        assertEquals(1, results.count { it is EnrollmentResult.Success }, results.toString())
        assertEquals(n - 1, results.count { it == EnrollmentResult.Rejected(RejectReason.CONFLICT) }, results.toString())
        assertEquals("1", scalar("SELECT count(*) FROM pairings WHERE pairing_id='$p'"))
    }

    @Test
    fun consumedCodeCanNeverBeUsedAgain() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        val first = Party("first-linked")
        assertTrue(activate(e, p, first, admin, code) is EnrollmentResult.Success)
        rejected(activate(e, p, Party("second-linked"), admin, code), RejectReason.CONFLICT)
        assertTrue(confirm(e, p, admin, first.fp) is EnrollmentResult.Success)
        rejected(activate(e, p, Party("third-linked"), admin, code), RejectReason.CONFLICT)
        assertEquals("first-linked", scalar("SELECT consumed_by_device_id FROM enrollment_codes WHERE pairing_id='$p'"))
        assertEquals("1", scalar("SELECT count(*) FROM pairing_members WHERE pairing_id='$p' AND role='LINKED'"))
    }

    @Test
    fun expiredCodeOnALivePairingIsRejectedWithoutSideEffects() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        // Make the code (not the pairing) expire early: the pairing stays valid for 10 minutes.
        connect().use { c ->
            c.createStatement().use { it.execute("UPDATE enrollment_codes SET expires_at = created_at + interval '1 minute' WHERE pairing_id='$p'") }
        }
        clock.now = clock.now.plus(Duration.ofMinutes(2))
        rejected(activate(e, p, Party("late-code"), admin, code), RejectReason.CODE_INVALID)
        assertEquals("PENDING", status(p))
        assertNull(scalar("SELECT consumed_at FROM enrollment_codes WHERE pairing_id='$p'"))
        assertEquals("0", scalar("SELECT failed_attempts FROM enrollment_codes WHERE pairing_id='$p'"))
        assertEquals(1, activeKeys(p))
    }

    @Test
    fun revokedKeysAreNotAcceptedForConfirmOrActivate() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        val linked = Party("linked-rv")
        assertTrue(activate(e, p, linked, admin, code) is EnrollmentResult.Success)
        val (p2, admin2, code2) = readyPending(e)
        revokePairing(p)
        revokePairing(p2)
        // A valid admin signature over the right fingerprint no longer counts once the keys are revoked.
        rejected(confirm(e, p, admin, linked.fp), RejectReason.CONFLICT)
        rejected(activate(e, p2, Party("late-linked"), admin2, code2), RejectReason.CONFLICT)
        assertEquals("REVOKED", status(p))
        assertEquals("REVOKED", status(p2))
        assertEquals(0, activeKeys(p))
        assertEquals(0, activeKeys(p2))
    }

    private fun revokePairing(p: String) {
        connect().use { c ->
            c.autoCommit = false
            c.createStatement().use {
                it.execute("UPDATE pairing_keys SET status='REVOKED', revoked_at=now() WHERE pairing_id='$p' AND status='ACTIVE'")
                it.execute("UPDATE enrollment_codes SET invalidated_at=now() WHERE pairing_id='$p' AND consumed_at IS NULL AND superseded_at IS NULL AND invalidated_at IS NULL")
                it.execute("UPDATE pairings SET status='REVOKED', expires_at=NULL, revoked_at=now(), revoked_by_role='ADMIN' WHERE pairing_id='$p'")
            }
            c.commit()
        }
    }

    @Test
    fun failureInTheMiddleOfCreateRollsEverythingBack() {
        val boom = engine(beforeCommit = { throw IllegalStateException("injected") })
        val plain = engine()
        val admin = Party("admin-boom")
        val p = pid()
        val code = newCode()
        val h = EnrollmentCode.hash(code)
        val ch = plain.issueChallenge(PopPurpose.PAIRING_CREATE, null)!!
        val pre = Pop.preimage(PopPurpose.PAIRING_CREATE, server, p, admin.id, PairingRole.ADMIN, ch.nonce, ch.expiresAt.toEpochMilli(), admin.fp, h)
        val req = CreateRequest(p, admin.id, admin.material, h, ch.id, ch.nonce, admin.sign(pre))
        assertThrows(IllegalStateException::class.java) { boom.createPairing(req) }
        assertNull(status(p))
        assertEquals("0", scalar("SELECT count(*) FROM pairing_keys WHERE pairing_id='$p'"))
        assertEquals("0", scalar("SELECT count(*) FROM enrollment_codes WHERE pairing_id='$p'"))
        assertEquals("0", scalar("SELECT count(*) FROM audit_events WHERE pairing_id='$p'"))
        assertNull(scalar("SELECT consumed_at FROM auth_challenges WHERE id='${ch.id}'"))
        // nothing was spent: the identical request still succeeds
        assertTrue(plain.createPairing(req) is EnrollmentResult.Success)
    }

    @Test
    fun failureInTheMiddleOfConfirmRollsEverythingBack() {
        val boom = engine(beforeCommit = { throw IllegalStateException("injected") })
        val plain = engine()
        val (p, admin, code) = readyPending(plain)
        val linked = Party("linked-cb")
        assertTrue(activate(plain, p, linked, admin, code) is EnrollmentResult.Success)
        val ch = plain.issueChallenge(PopPurpose.PAIRING_CONFIRM, p)!!
        val pre = Pop.preimage(PopPurpose.PAIRING_CONFIRM, server, p, admin.id, PairingRole.ADMIN, ch.nonce, ch.expiresAt.toEpochMilli(), admin.fp, linked.fp)
        val req = ConfirmRequest(p, admin.id, linked.fp, ch.id, ch.nonce, admin.sign(pre))
        assertThrows(IllegalStateException::class.java) { boom.confirm(req) }
        assertEquals("AWAITING_CONFIRMATION", status(p))
        assertEquals(2, activeKeys(p))
        assertNull(scalar("SELECT consumed_at FROM auth_challenges WHERE id='${ch.id}'"))
        assertEquals("0", scalar("SELECT count(*) FROM audit_events WHERE pairing_id='$p' AND event='PAIRING_CONFIRMED'"))
        assertTrue(plain.confirm(req) is EnrollmentResult.Success)
        assertEquals("ACTIVE", status(p))
    }

    // ---- hygiene ----------------------------------------------------------------------------

    @Test
    fun auditLogHasNoRoomForSecretsAndRecordsNone() {
        val e = engine()
        val (p, admin, code) = readyPending(e)
        val linked = Party("linked-a")
        activate(e, p, linked, admin, code)
        val columns = scalar(
            "SELECT string_agg(column_name, ',' ORDER BY column_name) FROM information_schema.columns " +
                "WHERE table_schema='$schema' AND table_name='audit_events'"
        )
        assertEquals("at,device_id,event,id,key_fingerprint,pairing_id,result_code,role,source_hash", columns)
        val hashHex = EnrollmentCode.hash(code).joinToString("") { "%02x".format(it) }
        assertEquals("0", scalar("SELECT count(*) FROM audit_events WHERE encode(key_fingerprint,'hex') = '$hashHex'"))
        assertTrue(scalar("SELECT count(*) FROM audit_events WHERE pairing_id='$p'")!!.toInt() >= 3)
        assertFalse(scalar("SELECT string_agg(event, ',') FROM audit_events")!!.contains(hashHex))
    }
}
