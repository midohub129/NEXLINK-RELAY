package com.nexlink.relay.http

/**
 * Detects duplicate object keys in a JSON text before it reaches the DTO decoder (R-HTTP 4, G10).
 *
 * kotlinx.serialization keeps the last of two equal keys without complaint, which would let one request read as
 * two different requests to two different parsers. Keys are compared after unescaping, so `"a"` and `"a"`
 * are the same key. Every object is checked, at any depth. Nesting deeper than [MAX_DEPTH] is reported as a
 * problem too. Malformed JSON is not this scanner's concern (the decoder rejects it), it just returns false.
 */
object JsonDuplicateKeys {
    const val MAX_DEPTH = 32

    /** true when some object repeats a key, or nesting is deeper than [MAX_DEPTH]. */
    fun found(text: String): Boolean {
        val stack = ArrayList<HashSet<String>?>() // a set for an object, null for an array
        var expectKey = false
        var i = 0
        val n = text.length
        while (i < n) {
            when (val ch = text[i]) {
                '{' -> {
                    if (stack.size >= MAX_DEPTH) return true
                    stack.add(HashSet())
                    expectKey = true
                    i++
                }
                '[' -> {
                    if (stack.size >= MAX_DEPTH) return true
                    stack.add(null)
                    expectKey = false
                    i++
                }
                '}', ']' -> {
                    if (stack.isNotEmpty()) stack.removeAt(stack.size - 1)
                    expectKey = false
                    i++
                }
                ',' -> {
                    expectKey = stack.isNotEmpty() && stack[stack.size - 1] != null
                    i++
                }
                ':' -> {
                    expectKey = false
                    i++
                }
                '"' -> {
                    val sb = StringBuilder()
                    i++
                    var closed = false
                    while (i < n) {
                        val c = text[i]
                        if (c == '"') {
                            closed = true
                            i++
                            break
                        }
                        if (c == '\\') {
                            if (i + 1 >= n) return false
                            val e = text[i + 1]
                            if (e == 'u') {
                                if (i + 6 > n) return false
                                val code = text.substring(i + 2, i + 6).toIntOrNull(16) ?: return false
                                sb.append(code.toChar())
                                i += 6
                            } else {
                                sb.append(e)
                                i += 2
                            }
                        } else {
                            sb.append(c)
                            i++
                        }
                    }
                    if (!closed) return false
                    if (expectKey && stack.isNotEmpty()) {
                        val keys = stack[stack.size - 1]
                        if (keys != null && !keys.add(sb.toString())) return true
                    }
                    expectKey = false
                }
                else -> i++
            }
        }
        return false
    }
}
