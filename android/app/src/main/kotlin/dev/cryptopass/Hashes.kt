// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

import java.security.MessageDigest

/** Erases a buffer that held secret data. */
fun ByteArray.wipe() = fill(0)

fun CharArray.wipe() = fill('\u0000')

fun IntArray.wipe() = fill(0)

fun sha256(data: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(data)

fun ByteArray.hex(): String =
    joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

/**
 * HMAC (RFC 2104) over the platform's SHA-256 or SHA-512.
 *
 * It is written out here, instead of using javax.crypto.Mac, so that the
 * padded key blocks it keeps can be erased by [close]. The platform's
 * digest still hashes them, and the app cannot reach what it keeps.
 */
class Hmac(algorithm: String, key: ByteArray) : AutoCloseable {
    private val digest = MessageDigest.getInstance(algorithm)
    private val blockSize = when (algorithm) {
        "SHA-256" -> 64
        "SHA-512" -> 128
        else -> throw IllegalArgumentException(algorithm)
    }
    private val inner = ByteArray(blockSize)
    private val outer = ByteArray(blockSize)

    init {
        val short = if (key.size > blockSize) digest.digest(key) else key
        for (i in 0 until blockSize) {
            val byte = if (i < short.size) short[i].toInt() else 0
            inner[i] = (byte xor 0x36).toByte()
            outer[i] = (byte xor 0x5C).toByte()
        }
        if (short !== key) short.wipe()
    }

    /** The MAC of the concatenated parts. */
    fun mac(vararg parts: ByteArray): ByteArray {
        digest.update(inner)
        for (part in parts) digest.update(part)
        val innerHash = digest.digest()
        digest.update(outer)
        digest.update(innerHash)
        innerHash.wipe()
        return digest.digest()
    }

    override fun close() {
        inner.wipe()
        outer.wipe()
    }
}

/** PBKDF2 (RFC 8018) with HMAC-SHA-256 or HMAC-SHA-512. */
fun pbkdf2(
    algorithm: String,
    password: ByteArray,
    salt: ByteArray,
    iterations: Int,
    length: Int,
): ByteArray {
    require(iterations >= 1 && length >= 0)
    val out = ByteArray(length)
    Hmac(algorithm, password).use { hmac ->
        var block = 1
        var offset = 0
        while (offset < length) {
            val index = byteArrayOf(
                (block ushr 24).toByte(), (block ushr 16).toByte(),
                (block ushr 8).toByte(), block.toByte(),
            )
            var u = hmac.mac(salt, index)
            val t = u.copyOf()
            repeat(iterations - 1) {
                val next = hmac.mac(u)
                u.wipe()
                u = next
                for (i in t.indices) t[i] = (t[i].toInt() xor u[i].toInt()).toByte()
            }
            u.wipe()
            val count = minOf(t.size, length - offset)
            t.copyInto(out, offset, 0, count)
            t.wipe()
            offset += count
            block++
        }
    }
    return out
}

/**
 * Packs [values], [width] bits each, most significant bit first, into
 * [size] bytes; the bits left over at the end are zero.
 */
fun packBits(values: IntArray, width: Int, size: Int): ByteArray {
    require(values.size * width <= size * 8)
    val out = ByteArray(size)
    var position = 0
    for (value in values) {
        for (shift in width - 1 downTo 0) {
            val bit = (value ushr shift) and 1
            val byte = position ushr 3
            out[byte] = (out[byte].toInt() or (bit shl (7 - (position and 7)))).toByte()
            position++
        }
    }
    return out
}

/** Reads [width] bits from bit [offset], most significant first; bits past the end are zero. */
fun readBits(data: ByteArray, offset: Int, width: Int): Int {
    var value = 0
    for (i in 0 until width) {
        val position = offset + i
        val byte = position ushr 3
        val bit = if (byte < data.size) (data[byte].toInt() ushr (7 - (position and 7))) and 1 else 0
        value = (value shl 1) or bit
    }
    return value
}
