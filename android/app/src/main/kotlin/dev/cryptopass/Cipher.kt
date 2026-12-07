// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

import java.security.MessageDigest
import java.security.SecureRandom

/** The tag does not match: a wrong password, or a damaged code. */
class WrongPassword : Exception()

/**
 * Encryption of word indices into a code, as README.md describes:
 * key = scrypt(password, salt, N, r = 8, p = 1, L + 32) for L bytes of
 * packed indices; the indices are XORed with the first L bytes, and the tag
 * is HMAC-SHA-256 under the other 32 bytes, cut to 8 bytes.
 *
 * Passwords come as bytes: NFKC-normalized UTF-8, see [PasswordBytes].
 */
object Cipher {
    fun newSalt(): ByteArray = ByteArray(Format.SALT).also { SecureRandom().nextBytes(it) }

    /** Encrypts and returns the code. [epoch] comes from [Scrypt.epoch]. */
    fun encrypt(
        indices: IntArray,
        password: ByteArray,
        logN: Int,
        epoch: Int,
        salt: ByteArray = newSalt(),
    ): String {
        val count = indices.size
        require(count in Format.WORD_COUNTS && indices.all { it in 0..2047 })
        require(logN in Format.LOG_N && salt.size == Format.SALT)
        val size = Format.cipherSize(count)
        val plain = packBits(indices, 11, size)
        var key = ByteArray(0)
        var macKey = ByteArray(0)
        try {
            key = Scrypt.derive(password, salt, logN, Format.SCRYPT_R, Format.SCRYPT_P, size + 32, epoch)
            macKey = key.copyOfRange(size, size + 32)
            val body = ByteArray(Format.HEADER + Format.SALT + size)
            body[0] = Format.VERSION.toByte()
            body[1] = count.toByte()
            body[2] = logN.toByte()
            salt.copyInto(body, Format.HEADER)
            for (i in 0 until size) {
                body[Format.HEADER + Format.SALT + i] = (plain[i].toInt() xor key[i].toInt()).toByte()
            }
            val tag = Hmac("SHA-256", macKey).use { it.mac(body) }
            return CodeText.write(body + tag.copyOf(Format.TAG))
        } finally {
            plain.wipe()
            key.wipe()
            macKey.wipe()
        }
    }

    /**
     * Decrypts a clean code and returns the word indices. Throws a
     * [CodeProblem] for a bad code, [WrongPassword], or what
     * [Scrypt.derive] throws.
     */
    fun decrypt(code: String, password: ByteArray, epoch: Int): IntArray {
        val payload = CodeText.parse(code)
        val count = payload[1].toInt() and 0xFF
        val logN = payload[2].toInt() and 0xFF
        val size = Format.cipherSize(count)
        val bodySize = Format.HEADER + Format.SALT + size
        val body = payload.copyOf(bodySize)
        val tag = payload.copyOfRange(bodySize, bodySize + Format.TAG)
        val salt = payload.copyOfRange(Format.HEADER, Format.HEADER + Format.SALT)
        val key = Scrypt.derive(password, salt, logN, Format.SCRYPT_R, Format.SCRYPT_P, size + 32, epoch)
        val macKey = key.copyOfRange(size, size + 32)
        val plain = ByteArray(size)
        try {
            val expected = Hmac("SHA-256", macKey).use { it.mac(body) }.copyOf(Format.TAG)
            if (!MessageDigest.isEqual(expected, tag)) throw WrongPassword()
            for (i in 0 until size) {
                plain[i] = (body[Format.HEADER + Format.SALT + i].toInt() xor key[i].toInt()).toByte()
            }
            return IntArray(count) { readBits(plain, 11 * it, 11) }
        } finally {
            key.wipe()
            macKey.wipe()
            plain.wipe()
        }
    }
}
