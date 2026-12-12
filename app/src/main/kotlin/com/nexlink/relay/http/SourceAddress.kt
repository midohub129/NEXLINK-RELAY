package com.nexlink.relay.http

import java.net.InetAddress

/** One trusted-proxy network, e.g. `10.0.0.0/8` or `fd00::/8`. */
class Cidr private constructor(private val network: ByteArray, private val prefixBits: Int) {
    fun contains(address: ByteArray): Boolean {
        if (address.size != network.size) return false
        var remaining = prefixBits
        var i = 0
        while (remaining > 0) {
            val bits = if (remaining >= 8) 8 else remaining
            val mask = (0xFF shl (8 - bits)) and 0xFF
            if ((address[i].toInt() and mask) != (network[i].toInt() and mask)) return false
            remaining -= bits
            i++
        }
        return true
    }

    companion object {
        /** @throws IllegalArgumentException for anything that is not a literal address with a valid prefix. */
        fun parse(text: String): Cidr {
            val parts = text.trim().split('/')
            require(parts.size == 2) { "trusted proxy entry must be address/prefix" }
            val bytes = SourceAddress.parseLiteral(parts[0]) ?: throw IllegalArgumentException("trusted proxy address is not a literal IP")
            val prefix = parts[1].toIntOrNull() ?: throw IllegalArgumentException("trusted proxy prefix is not a number")
            require(prefix in 0..(bytes.size * 8)) { "trusted proxy prefix out of range" }
            return Cidr(bytes, prefix)
        }
    }
}

class TrustedProxies(entries: List<String>) {
    private val nets: List<Cidr> = entries.map { Cidr.parse(it) }

    fun isEmpty(): Boolean = nets.isEmpty()

    fun contains(address: ByteArray): Boolean = nets.any { it.contains(address) }

    companion object {
        val NONE = TrustedProxies(emptyList())
    }
}

/**
 * Source address used by the abuse limits (R-HTTP 13.2).
 *  - The direct connection address is used by default.
 *  - `X-Forwarded-For` is read only when the direct peer is a configured trusted proxy, and then the
 *    rightmost entry that is not itself a trusted proxy is taken (never the client-controlled leftmost).
 *  - IPv6 addresses are reduced to their /64 prefix.
 */
object SourceAddress {
    private const val MAX_FORWARDED_CHARS = 512
    private val ipv4 = Regex("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$")
    private val ipv6Chars = Regex("^[0-9A-Fa-f:.]+$")

    /** Literal IPv4/IPv6 only. Never resolves names, so it cannot trigger a DNS lookup. */
    fun parseLiteral(text: String): ByteArray? {
        val t = text.trim()
        val literal = ipv4.matches(t) || (t.contains(':') && ipv6Chars.matches(t))
        if (!literal) return null
        return try {
            InetAddress.getByName(t).address
        } catch (e: Exception) {
            null
        }
    }

    fun resolve(remoteAddress: String, forwardedFor: String?, trusted: TrustedProxies): String {
        val remoteBytes = parseLiteral(remoteAddress)
        val direct = normalise(remoteAddress, remoteBytes)
        if (remoteBytes == null || forwardedFor == null || trusted.isEmpty() || !trusted.contains(remoteBytes)) return direct
        if (forwardedFor.length > MAX_FORWARDED_CHARS) return direct
        val entries = forwardedFor.split(',').map { it.trim() }
        for (entry in entries.asReversed()) {
            val bytes = parseLiteral(entry) ?: return direct
            if (!trusted.contains(bytes)) return normalise(entry, bytes)
        }
        return direct
    }

    private fun normalise(text: String, bytes: ByteArray?): String {
        if (bytes == null) return "raw:" + text.trim().lowercase().take(64)
        if (bytes.size == 4) return "v4:" + bytes.joinToString(".") { (it.toInt() and 0xFF).toString() }
        return "v6:" + bytes.copyOfRange(0, 8).joinToString("") { "%02x".format(it) }
    }
}
