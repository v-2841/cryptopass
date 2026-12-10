// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.text.Normalizer

/**
 * The password contains a character that cannot be used: a control
 * character, a lone surrogate, or one this phone's Unicode does not know.
 * An unknown character could normalize differently in a newer Unicode
 * version, so a code made with it might not open elsewhere.
 */
class BadPassword : Exception()

object PasswordBytes {
    /**
     * The password as the format wants it: Unicode NFKC, then UTF-8. The
     * caller wipes [chars] and the result. ASCII needs no normalization, so
     * an ASCII password never becomes a String that cannot be erased.
     */
    fun of(chars: CharArray): ByteArray {
        var i = 0
        while (i < chars.size) {
            val point = Character.codePointAt(chars, i)
            val type = Character.getType(point)
            if (!Character.isDefined(point) || type == Character.CONTROL.toInt() ||
                type == Character.SURROGATE.toInt()
            ) {
                throw BadPassword()
            }
            i += Character.charCount(point)
        }
        val ascii = chars.all { it.code < 0x80 }
        val normal = if (ascii) {
            chars.copyOf()
        } else {
            Normalizer.normalize(CharBuffer.wrap(chars), Normalizer.Form.NFKC).toCharArray()
        }
        val encoder = Charsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        try {
            val buffer = encoder.encode(CharBuffer.wrap(normal))
            val bytes = ByteArray(buffer.remaining())
            buffer.get(bytes)
            if (buffer.hasArray()) buffer.array().wipe()
            return bytes
        } catch (e: CharacterCodingException) {
            throw BadPassword()
        } finally {
            normal.wipe()
        }
    }
}

/**
 * Shorter passwords need a second tap, as in cryptopass.py. Length is no
 * proof of strength: several random words are what make a good password.
 */
const val MIN_PASSWORD_LENGTH = 16
