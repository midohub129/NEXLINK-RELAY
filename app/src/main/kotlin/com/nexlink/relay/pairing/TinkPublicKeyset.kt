package com.nexlink.relay.pairing

/**
 * Strict reader for a serialized Tink public keyset holding exactly one ENABLED Ed25519 key with
 * output prefix TINK. It never trusts a caller-supplied raw key: the 32 raw bytes and the Tink key id
 * are taken from the keyset itself, so the stored keyset and the raw key cannot disagree.
 *
 * Wire layout (Tink protos): Keyset{1:primary_key_id, 2:Key*}, Key{1:KeyData, 2:status, 3:key_id,
 * 4:output_prefix_type}, KeyData{1:type_url, 2:value, 3:key_material_type}, Ed25519PublicKey{1:version, 2:key_value}.
 * Unknown fields, repeated scalars, trailing bytes and any other shape are rejected.
 */
internal object TinkPublicKeyset {
    const val TYPE_URL = "type.googleapis.com/google.crypto.tink.Ed25519PublicKey"
    private const val STATUS_ENABLED = 1L
    private const val PREFIX_TINK = 1L
    // Tink KeyData.KeyMaterialType: UNKNOWN=0, SYMMETRIC=1, ASYMMETRIC_PRIVATE=2, ASYMMETRIC_PUBLIC=3, REMOTE=4
    private const val MATERIAL_ASYMMETRIC_PUBLIC = 3L

    class Parsed(val rawPublicKey: ByteArray, val tinkKeyId: Long, val keyFormatVersion: Int)

    private class Reader(private val b: ByteArray, private var pos: Int = 0, private val end: Int = b.size) {
        fun more() = pos < end

        fun varint(): Long {
            var shift = 0
            var result = 0L
            while (true) {
                require(pos < end) { "truncated varint" }
                val x = b[pos++].toInt() and 0xff
                result = result or ((x and 0x7f).toLong() shl shift)
                if (x and 0x80 == 0) return result
                shift += 7
                require(shift < 64) { "varint too long" }
            }
        }

        fun lengthDelimited(): ByteArray {
            val len = varint()
            require(len in 0..(end - pos).toLong()) { "bad length" }
            val out = b.copyOfRange(pos, pos + len.toInt())
            pos += len.toInt()
            return out
        }
    }

    private fun unsigned32(v: Long): Long {
        require(v in 0..0xffffffffL) { "value out of uint32 range" }
        return v
    }

    fun parse(keyset: ByteArray): Parsed {
        require(keyset.isNotEmpty() && keyset.size <= 256) { "keyset size out of range" }
        var primary: Long? = null
        var keyBytes: ByteArray? = null
        val r = Reader(keyset)
        while (r.more()) {
            val tag = r.varint()
            when (tag) {
                0x08L -> { require(primary == null) { "duplicate primary_key_id" }; primary = unsigned32(r.varint()) }
                0x12L -> { require(keyBytes == null) { "exactly one key required" }; keyBytes = r.lengthDelimited() }
                else -> throw IllegalArgumentException("unexpected keyset field")
            }
        }
        require(keyBytes != null) { "no key" }

        var keyData: ByteArray? = null
        var status: Long? = null
        var keyId: Long? = null
        var prefix: Long? = null
        val k = Reader(keyBytes)
        while (k.more()) {
            when (k.varint()) {
                0x0aL -> { require(keyData == null) { "duplicate key_data" }; keyData = k.lengthDelimited() }
                0x10L -> { require(status == null) { "duplicate status" }; status = k.varint() }
                0x18L -> { require(keyId == null) { "duplicate key_id" }; keyId = unsigned32(k.varint()) }
                0x20L -> { require(prefix == null) { "duplicate output_prefix_type" }; prefix = k.varint() }
                else -> throw IllegalArgumentException("unexpected key field")
            }
        }
        require(keyData != null && keyId != null) { "incomplete key" }
        require(status == STATUS_ENABLED) { "key must be ENABLED" }
        require(prefix == PREFIX_TINK) { "key must use the TINK output prefix" }
        require(primary == keyId) { "primary key id must match the key" }

        var typeUrl: ByteArray? = null
        var value: ByteArray? = null
        var material: Long? = null
        val d = Reader(keyData)
        while (d.more()) {
            when (d.varint()) {
                0x0aL -> { require(typeUrl == null) { "duplicate type_url" }; typeUrl = d.lengthDelimited() }
                0x12L -> { require(value == null) { "duplicate value" }; value = d.lengthDelimited() }
                0x18L -> { require(material == null) { "duplicate key_material_type" }; material = d.varint() }
                else -> throw IllegalArgumentException("unexpected key_data field")
            }
        }
        require(typeUrl != null && String(typeUrl, Charsets.UTF_8) == TYPE_URL) { "not an Ed25519 public key" }
        require(material == MATERIAL_ASYMMETRIC_PUBLIC) { "not public key material" }
        require(value != null) { "no key value" }

        var version: Long? = null
        var rawKey: ByteArray? = null
        val p = Reader(value)
        while (p.more()) {
            when (p.varint()) {
                0x08L -> { require(version == null) { "duplicate version" }; version = p.varint() }
                0x12L -> { require(rawKey == null) { "duplicate key_value" }; rawKey = p.lengthDelimited() }
                else -> throw IllegalArgumentException("unexpected public key field")
            }
        }
        require((version ?: 0L) == 0L) { "unsupported public key version" }
        require(rawKey != null && rawKey.size == 32) { "raw Ed25519 key must be 32 bytes" }
        return Parsed(rawKey, keyId, 0)
    }
}
