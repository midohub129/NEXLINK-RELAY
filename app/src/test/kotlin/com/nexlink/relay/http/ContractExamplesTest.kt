package com.nexlink.relay.http

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.MessageDigest

/** A10: the published examples are fixed (hash) and parse with the strict decoders the routes use. */
class ContractExamplesTest {
    private val bytes: ByteArray = javaClass.getResourceAsStream("/http/h1-contract-examples.json")!!.readBytes()
    private val root = Json.parseToJsonElement(String(bytes, Charsets.UTF_8)).jsonObject
    private val strict = Json { ignoreUnknownKeys = false; isLenient = false }

    @Test
    fun examplesFileHasTheDeclaredHash() {
        val hash = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        assertEquals("2ec71fdee9aae0b2e46bb304da1145ede56b092422a622d9475ecdcabe565374", hash)
    }

    @Test
    fun requestsParseWithTheStrictDtosAndPassTheBase64Rules() {
        val create = strict.decodeFromString(CreatePairingBody.serializer(), root["createPairing"]!!.jsonObject["request"].toString())
        assertNotNull(HttpRules.strictBase64(create.adminSigningKeyset, 1, 256))
        assertNotNull(HttpRules.strictBase64(create.codeHash, 32, 32))
        assertNotNull(HttpRules.strictBase64(create.nonce, 32, 32))
        assertNotNull(HttpRules.strictProof(create.pop))
        assertTrue(HttpRules.validChallengeId(create.challengeId))

        val act = strict.decodeFromString(ActivateBody.serializer(), root["activate"]!!.jsonObject["request"].toString())
        assertNotNull(HttpRules.strictBase64(act.code, 16, 128))
        assertNotNull(HttpRules.strictBase64(act.linkedSigningKeyset, 1, 256))
        assertNotNull(HttpRules.strictProof(act.pop))

        val conf = strict.decodeFromString(ConfirmBody.serializer(), root["confirm"]!!.jsonObject["request"].toString())
        assertNotNull(HttpRules.strictBase64(conf.linkedKeyFingerprint, 32, 32))
        assertNotNull(HttpRules.strictProof(conf.pop))

        val ch = root["challenges"]!!.jsonObject
        strict.decodeFromString(ChallengeBody.serializer(), ch["request"].toString())
        strict.decodeFromString(ChallengeResponse.serializer(), ch["response"].toString())
        strict.decodeFromString(PairingStateResponse.serializer(), root["createPairing"]!!.jsonObject["response201"].toString())
        strict.decodeFromString(PairingStateResponse.serializer(), root["activate"]!!.jsonObject["response200"].toString())
        strict.decodeFromString(PairingStatusOnlyResponse.serializer(), root["confirm"]!!.jsonObject["response200"].toString())
    }

    @Test
    fun examplesContainNoPrivateKeyMaterial() {
        val text = String(bytes, Charsets.UTF_8)
        assertTrue(!text.contains("Private", ignoreCase = true))
        assertTrue(!text.contains("recipientHpke", ignoreCase = true))
    }
}
