// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.text.Normalizer
import kotlin.math.floor
import kotlin.math.ln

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

/** A very rough password entropy estimate, the same as in cryptopass.py. */
object Strength {
    enum class Label { WEAK, FAIR, GOOD, STRONG }

    /** Bits below this are weak: the app asks before using such a password. */
    const val WEAK_BELOW = 45

    fun bits(password: CharSequence): Int {
        val points = IntArray(Character.codePointCount(password, 0, password.length))
        var i = 0
        var n = 0
        while (i < password.length) {
            val point = Character.codePointAt(password, i)
            points[n++] = point
            i += Character.charCount(point)
        }
        var lower = false
        var upper = false
        var digit = false
        var symbol = false
        var other = false
        for (point in points) {
            when (point) {
                in 'a'.code..'z'.code -> lower = true
                in 'A'.code..'Z'.code -> upper = true
                in '0'.code..'9'.code -> digit = true
                in 0..127 -> symbol = true
                else -> other = true
            }
        }
        val pool = (if (lower) 26 else 0) + (if (upper) 26 else 0) + (if (digit) 10 else 0) +
            (if (symbol) 33 else 0) + (if (other) 66 else 0)
        points.sort()
        val distinct = points.indices.count { it == 0 || points[it] != points[it - 1] }
        points.wipe()
        val length = minOf(n, 2 * distinct)
        var bits = if (pool > 0) floor(length * ln(pool.toDouble()) / ln(2.0)).toInt() else 0
        val words = countWords(password)
        if (words > 1) bits = minOf(bits, 13 * words) // a passphrase: about 13 bits a word
        return bits
    }

    fun label(bits: Int) = when {
        bits < WEAK_BELOW -> Label.WEAK
        bits < 60 -> Label.FAIR
        bits < 80 -> Label.GOOD
        else -> Label.STRONG
    }

    private fun countWords(text: CharSequence): Int {
        var words = 0
        var inWord = false
        for (char in text) {
            if (char.isWhitespace()) {
                inWord = false
            } else if (!inWord) {
                inWord = true
                words++
            }
        }
        return words
    }
}
