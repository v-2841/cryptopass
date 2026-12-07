// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

/**
 * The code format, version 1, as described in README.md. Codes made by the
 * app and by cryptopass.py are the same.
 *
 * Payload: version, word count, log2 of scrypt N (one byte each), 16 bytes
 * of salt, the encrypted 11-bit word indices, an 8-byte tag. The code is the
 * payload plus 3 bytes of SHA-256 checksum, in Crockford's base32, padded
 * with zero bits to whole groups of 4 characters.
 */
object Format {
    const val VERSION = 1
    val WORD_COUNTS = intArrayOf(12, 15, 18, 21, 24)
    const val HEADER = 3
    const val SALT = 16
    const val TAG = 8
    const val CHECK = 3
    const val SCRYPT_R = 8
    const val SCRYPT_P = 1
    val LOG_N = 10..20

    /** Protection levels offered when encrypting: log2 of scrypt N. */
    val LEVELS = intArrayOf(18, 19, 20)
    const val DEFAULT_LEVEL = 1

    const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    const val GROUP = 4
    const val LINE_GROUPS = 4

    fun cipherSize(count: Int) = (11 * count + 7) / 8

    fun payloadSize(count: Int) = HEADER + SALT + cipherSize(count) + TAG

    /** Number of code characters for a phrase of [count] words. */
    fun codeLength(count: Int): Int {
        val chars = ((payloadSize(count) + CHECK) * 8 + 4) / 5
        return (chars + GROUP - 1) / GROUP * GROUP
    }

    /** Word count by code length. */
    val LENGTHS: Map<Int, Int> = WORD_COUNTS.associateBy(::codeLength)

    val LONGEST = LENGTHS.keys.max()
}
