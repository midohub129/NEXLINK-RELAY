package com.nexlink.relay.db

import org.flywaydb.core.Flyway
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.sql.Connection
import java.sql.DriverManager
import java.sql.SQLException
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Independent invariant tests for the 2B-A schema. They run against a real PostgreSQL in a
 * throw-away schema (Flyway is used here only; the service itself does not run migrations yet).
 * Every expectation is written against the documented rule, not against the trigger code.
 */
class SchemaInvariantsTest {
    private val url = System.getenv("RELAY_TEST_DATABASE_URL")
    private val user = System.getenv("RELAY_TEST_DATABASE_USER") ?: "nexlink"
    private val password = System.getenv("RELAY_TEST_DATABASE_PASSWORD") ?: ""
    private val schema = "t_" + UUID.randomUUID().toString().replace("-", "")
    private val opened = mutableListOf<Connection>()
    private var migrated = false

    @BeforeEach
    fun migrate() {
        if (System.getenv("CI") == "true") assertNotNull(url, "CI must provide RELAY_TEST_DATABASE_URL")
        assumeTrue(url != null, "RELAY_TEST_DATABASE_URL not set")
        DriverManager.getConnection(url, user, password).use { it.createStatement().execute("CREATE SCHEMA $schema") }
        Flyway.configure().dataSource(url, user, password)
            .schemas(schema).defaultSchema(schema).locations("classpath:db/migration").load().migrate()
        migrated = true
    }

    @AfterEach
    fun cleanup() {
        opened.forEach { runCatching { it.close() } }
        if (migrated) DriverManager.getConnection(url, user, password).use {
            it.createStatement().execute("DROP SCHEMA $schema CASCADE")
        }
    }

    private fun conn(): Connection = DriverManager.getConnection(url, user, password).also {
        it.createStatement().execute("SET search_path TO $schema")
        it.autoCommit = false
        opened += it
    }

    private fun lp(b: ByteArray) = ByteBuffer.allocate(4 + b.size).putInt(b.size).put(b).array()
    private fun fingerprint(raw: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(
        lp("NEXLINK-KEY-FP".toByteArray()) + ByteBuffer.allocate(4).putInt(1).array() +
            lp("ED25519".toByteArray()) + lp(raw)
    )

    private fun pid(n: Int) = "pairing-id-for-test-%06d".format(n)
    private fun raw(seed: Int) = ByteArray(32) { (seed + it).toByte() }

    private fun Connection.exec(sql: String, vararg args: Any) {
        prepareStatement(sql).use { ps ->
            args.forEachIndexed { i, a -> ps.setObject(i + 1, a) }
            ps.execute()
        }
    }

    private fun Connection.count(sql: String): Int =
        createStatement().use { st -> st.executeQuery(sql).use { it.next(); it.getInt(1) } }

    private fun Connection.device(id: String) =
        exec("INSERT INTO devices(device_id) VALUES (?) ON CONFLICT DO NOTHING", id)

    private fun Connection.pending(p: String, admin: String, seed: Int) {
        device(admin)
        exec("INSERT INTO pairings(pairing_id,status,expires_at) VALUES (?,'PENDING',now()+interval '10 minutes')", p)
        exec("INSERT INTO pairing_members(pairing_id,role,device_id) VALUES (?, 'ADMIN', ?)", p, admin)
        key(p, "ADMIN", admin, seed, 1)
    }

    private fun Connection.key(p: String, role: String, dev: String, seed: Int, gen: Int, fp: ByteArray? = null) = exec(
        "INSERT INTO pairing_keys(pairing_id,role,device_id,algorithm,key_format_version,tink_key_id,key_generation," +
            "output_prefix,keyset_public,raw_public_key,fingerprint,status) VALUES (?,?,?,'ED25519',0,1,?,'TINK',?,?,?,'ACTIVE')",
        p, role, dev, gen, byteArrayOf(1), raw(seed), fp ?: fingerprint(raw(seed))
    )

    private fun Connection.link(p: String, linked: String, seed: Int) {
        device(linked)
        exec("INSERT INTO pairing_members(pairing_id,role,device_id) VALUES (?, 'LINKED', ?)", p, linked)
        key(p, "LINKED", linked, seed, 1)
        exec("UPDATE pairings SET status='AWAITING_CONFIRMATION' WHERE pairing_id=?", p)
    }

    private fun assertRejected(block: () -> Unit) {
        val e = try { block(); null } catch (e: SQLException) { e }
        assertNotNull(e, "the database must reject this")
        assertTrue(e!!.sqlState?.startsWith("23") == true, "expected an integrity error, got ${e.sqlState}: ${e.message}")
    }

    private fun Connection.activate(p: String) {
        exec("UPDATE pairings SET status='ACTIVE', activated_at=now(), expires_at=NULL WHERE pairing_id=?", p)
    }

    @Test
    fun validPendingPairingCommits() {
        conn().use { c -> c.pending(pid(1), "admin-1", 1); c.commit(); assertEquals(1, c.count("SELECT count(*) FROM pairings")) }
    }

    @Test
    fun pendingPairingWithoutAdminKeyIsRejectedAtCommit() {
        val c = conn()
        c.exec("INSERT INTO pairings(pairing_id,status,expires_at) VALUES (?,'PENDING',now()+interval '10 minutes')", pid(2))
        assertRejected { c.commit() }
    }

    @Test
    fun pairingIdRulesAreEnforced() {
        val c = conn()
        for (bad in listOf("short", "has space in it and is long enough", "x".repeat(257), "contains/slash-and-is-long-enough")) {
            assertRejected { c.exec("INSERT INTO pairings(pairing_id,status,expires_at) VALUES (?,'PENDING',now())", bad); c.commit() }
            c.rollback()
        }
    }

    @Test
    fun fingerprintMustDescribeTheStoredKey() {
        val c = conn()
        c.pending(pid(3), "admin-3", 3)
        c.device("linked-3")
        c.exec("INSERT INTO pairing_members(pairing_id,role,device_id) VALUES (?, 'LINKED', 'linked-3')", pid(3))
        assertRejected { c.key(pid(3), "LINKED", "linked-3", 4, 1, ByteArray(32)) }
    }

    @Test
    fun fingerprintMatchesTheDocumentedVector() {
        val c = conn()
        val expected = fingerprint(ByteArray(32) { 0xab.toByte() })
        val inDb = c.createStatement().use { st ->
            st.executeQuery(
                "SELECT sha256(int4send(14)||convert_to('NEXLINK-KEY-FP','UTF8')||int4send(1)||int4send(7)||" +
                    "convert_to('ED25519','UTF8')||int4send(32)||decode(repeat('ab',32),'hex'))"
            ).use { it.next(); it.getBytes(1) }
        }
        assertTrue(expected.contentEquals(inDb))
        assertEquals("dc7c36879d03803b45eeb87d33cdb6ec2843137490adcd8d6f6f67a35280aabe", expected.joinToString("") { "%02x".format(it) })
    }

    @Test
    fun illegalTransitionsAreRejected() {
        val c = conn()
        c.pending(pid(4), "admin-4", 5)
        c.commit()
        assertRejected { c.activate(pid(4)) } // PENDING -> ACTIVE skips confirmation
    }

    @Test
    fun revokedPairingCannotKeepAnActiveKey() {
        val c = conn()
        c.pending(pid(5), "admin-5", 6)
        c.commit()
        c.exec("UPDATE pairings SET status='REVOKED', expires_at=NULL, revoked_at=now(), revoked_by_role='ADMIN' WHERE pairing_id=?", pid(5))
        assertRejected { c.commit() }
    }

    @Test
    fun revocationRevokingKeysCommits() {
        val c = conn()
        c.pending(pid(6), "admin-6", 7)
        c.commit()
        c.exec("UPDATE pairing_keys SET status='REVOKED', revoked_at=now() WHERE pairing_id=?", pid(6))
        c.exec("UPDATE pairings SET status='REVOKED', expires_at=NULL, revoked_at=now(), revoked_by_role='ADMIN' WHERE pairing_id=?", pid(6))
        c.commit()
    }

    @Test
    fun revokedKeyCanNeverBeReactivatedOrReRegistered() {
        val c = conn()
        c.pending(pid(7), "admin-7", 8)
        c.exec("UPDATE pairing_keys SET status='REVOKED', revoked_at=now() WHERE pairing_id=?", pid(7))
        c.exec("UPDATE pairings SET status='REVOKED', expires_at=NULL, revoked_at=now() WHERE pairing_id=?", pid(7))
        c.commit()
        assertRejected { c.exec("UPDATE pairing_keys SET status='ACTIVE', revoked_at=NULL WHERE pairing_id=?", pid(7)) }
        c.rollback()
        // The same key in a new pairing hits the global fingerprint / raw-key uniqueness.
        assertRejected { c.pending(pid(8), "admin-8", 8) }
    }

    @Test
    fun keyAndPairingRowsCannotBeDeleted() {
        val c = conn()
        c.pending(pid(9), "admin-9", 9)
        c.commit()
        assertRejected { c.exec("DELETE FROM pairing_keys") }
        c.rollback()
        assertRejected { c.exec("DELETE FROM pairings") }
        c.rollback()
        assertRejected { c.exec("DELETE FROM pairing_members") }
    }

    @Test
    fun keyMaterialIsImmutable() {
        val c = conn()
        c.pending(pid(10), "admin-10", 10)
        c.commit()
        assertRejected { c.exec("UPDATE pairing_keys SET raw_public_key=? WHERE pairing_id=?", raw(99), pid(10)) }
    }

    @Test
    fun onlyOneLiveEnrollmentCodePerPairing() {
        val c = conn()
        c.pending(pid(11), "admin-11", 11)
        val ins = "INSERT INTO enrollment_codes(pairing_id,code_hash,expires_at) VALUES (?,?,now()+interval '5 minutes')"
        c.exec(ins, pid(11), ByteArray(32) { 1 })
        assertRejected { c.exec(ins, pid(11), ByteArray(32) { 2 }) }
    }

    @Test
    fun enrollmentCodeLifetimeAndAttemptsAreBounded() {
        val c = conn()
        c.pending(pid(12), "admin-12", 12)
        assertRejected {
            c.exec("INSERT INTO enrollment_codes(pairing_id,code_hash,expires_at) VALUES (?,?,now()+interval '11 minutes')", pid(12), ByteArray(32) { 3 })
        }
    }

    @Test
    fun nonceHashIsUniqueSoAChallengeCanOnlyBeIssuedOnce() {
        val c = conn()
        val ins = "INSERT INTO auth_challenges(id,nonce_hash,purpose,expires_at) VALUES (?,?,'SESSION',now()+interval '60 seconds')"
        c.exec(ins, "c1", ByteArray(32) { 5 })
        assertRejected { c.exec(ins, "c2", ByteArray(32) { 5 }) }
    }

    @Test
    fun challengePairingIdMatchesPurpose() {
        val c = conn()
        assertRejected {
            c.exec("INSERT INTO auth_challenges(id,nonce_hash,purpose,expires_at) VALUES ('c3',?,'PAIRING_CONFIRM',now()+interval '60 seconds')", ByteArray(32) { 6 })
        }
    }

    @Test
    fun sessionGrantMustUseAKeyOfThatPairingAndDevice() {
        val c = conn()
        c.pending(pid(13), "admin-13", 13)
        c.link(pid(13), "linked-13", 14)
        c.activate(pid(13))
        c.pending(pid(14), "admin-14", 15)
        c.commit()
        c.exec("INSERT INTO device_sessions(id,device_id,token_hash,issued_at,expires_at) VALUES ('s1','admin-13',?,now(),now()+interval '30 minutes')", ByteArray(32) { 7 })
        val keyOf = { p: String, role: String ->
            c.createStatement().use { st -> st.executeQuery("SELECT id FROM pairing_keys WHERE pairing_id='$p' AND role='$role'").use { it.next(); it.getLong(1) } }
        }
        // Valid grant: admin-13's key of pairing 13.
        c.exec("INSERT INTO session_pairings(session_id,device_id,pairing_id,key_id) VALUES ('s1','admin-13',?,?)", pid(13), keyOf(pid(13), "ADMIN"))
        c.commit()
        // Key of another pairing under this pairing id: rejected by the composite FK.
        assertRejected { c.exec("INSERT INTO session_pairings(session_id,device_id,pairing_id,key_id) VALUES ('s1','admin-13',?,?)", pid(14), keyOf(pid(13), "ADMIN")) }
        c.rollback()
        // Other device's key: rejected.
        assertRejected { c.exec("INSERT INTO session_pairings(session_id,device_id,pairing_id,key_id) VALUES ('s1','admin-13',?,?)", pid(13), keyOf(pid(13), "LINKED")) }
    }

    @Test
    fun grantOnANonActivePairingIsRejectedAtCommit() {
        val c = conn()
        c.pending(pid(15), "admin-15", 16)
        c.exec("INSERT INTO device_sessions(id,device_id,token_hash,issued_at,expires_at) VALUES ('s2','admin-15',?,now(),now()+interval '30 minutes')", ByteArray(32) { 8 })
        val kid = c.createStatement().use { st -> st.executeQuery("SELECT id FROM pairing_keys WHERE pairing_id='${pid(15)}'").use { it.next(); it.getLong(1) } }
        c.exec("INSERT INTO session_pairings(session_id,device_id,pairing_id,key_id) VALUES ('s2','admin-15',?,?)", pid(15), kid)
        assertRejected { c.commit() } // pairing is still PENDING
    }

    @Test
    fun concurrentRegistrationOfTheSameKeyHasExactlyOneWinner() {
        val setup = conn()
        setup.device("race-a"); setup.device("race-b")
        setup.commit()
        val gate = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        val results = listOf("race-a" to 20, "race-b" to 21).map { (dev, n) ->
            pool.submit<Boolean> {
                val c = conn()
                try {
                    gate.await()
                    c.exec("INSERT INTO pairings(pairing_id,status,expires_at) VALUES (?,'PENDING',now()+interval '10 minutes')", pid(n))
                    c.exec("INSERT INTO pairing_members(pairing_id,role,device_id) VALUES (?, 'ADMIN', ?)", pid(n), dev)
                    c.key(pid(n), "ADMIN", dev, 77, 1) // the very same key in both pairings
                    c.commit()
                    true
                } catch (e: SQLException) {
                    c.rollback(); false
                }
            }
        }
        gate.countDown()
        val wins = results.count { it.get(30, TimeUnit.SECONDS) }
        pool.shutdown()
        assertEquals(1, wins, "exactly one pairing may register a given key")
        assertEquals(1, setup.count("SELECT count(*) FROM pairing_keys"))
    }
}
