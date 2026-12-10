// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

/** Why a typed code cannot be used. */
sealed class CodeProblem : Exception() {
    class TooShort : CodeProblem()
    class WrongLength(val expected: Int, val actual: Int) : CodeProblem()
    class NewerVersion : CodeProblem()
    class NotACode : CodeProblem()

    /** The checksum fails; [fixes] are the single edits that repair it. */
    class Typo(val fixes: List<Fix>) : CodeProblem()
}

/** Put [replacement] at [position]: one character, or two swapped ones. */
data class Fix(val position: Int, val replacement: String)

/** Codes as text. A code here is clean: only characters of the alphabet. */
object CodeText {
    fun isCodeChar(char: Char) = Format.ALPHABET.indexOf(char) >= 0

    /** Appends the checksum and writes the payload in base32. */
    fun write(payload: ByteArray): String {
        val data = payload + sha256(payload).copyOf(Format.CHECK)
        val length = Format.codeLength(payload[1].toInt() and 0xFF)
        return buildString(length) {
            for (i in 0 until length) append(Format.ALPHABET[readBits(data, 5 * i, 5)])
        }
    }

    /** The payload of a valid code, or null. */
    fun unpack(code: String): ByteArray? {
        val count = Format.LENGTHS[code.length] ?: return null
        val size = Format.payloadSize(count) + Format.CHECK
        val data = ByteArray(size)
        for ((i, char) in code.withIndex()) {
            val digit = Format.ALPHABET.indexOf(char)
            if (digit < 0) return null
            for (b in 0 until 5) {
                val bit = (digit ushr (4 - b)) and 1
                val position = 5 * i + b
                if (position < size * 8) {
                    val byte = position ushr 3
                    data[byte] = (data[byte].toInt() or (bit shl (7 - (position and 7)))).toByte()
                } else if (bit != 0) {
                    return null // the padding must be zero
                }
            }
        }
        val payload = data.copyOf(size - Format.CHECK)
        val check = data.copyOfRange(size - Format.CHECK, size)
        if (!sha256(payload).copyOf(Format.CHECK).contentEquals(check)) return null
        val logN = payload[2].toInt() and 0xFF
        if (payload[0].toInt() != Format.VERSION || payload[1].toInt() != count ||
            logN !in Format.LOG_N
        ) {
            return null
        }
        return payload
    }

    /**
     * The full length that the first five characters (the header) imply, or
     * null if fewer are typed. Throws [CodeProblem.NewerVersion] or
     * [CodeProblem.NotACode] if the header makes no sense.
     */
    fun expectedLength(code: String): Int? {
        if (code.length < 5) return null
        var value = 0
        for (i in 0 until 5) value = value * 32 + Format.ALPHABET.indexOf(code[i])
        val header = value ushr 1 // 24 of these 25 bits are the 3 header bytes
        val version = header ushr 16
        val count = (header ushr 8) and 0xFF
        val logN = header and 0xFF
        if (version in Format.VERSION + 1..7) throw CodeProblem.NewerVersion()
        if (version != Format.VERSION || count !in Format.WORD_COUNTS || logN !in Format.LOG_N) {
            throw CodeProblem.NotACode()
        }
        return Format.codeLength(count)
    }

    /** The payload of the code, or a [CodeProblem] that explains what is wrong. */
    fun parse(code: String): ByteArray {
        unpack(code)?.let { return it }
        if (code.length in Format.LENGTHS) {
            // A code of a valid length is most likely complete with a typo,
            // and a typo in the first group can make it look like another length.
            val fixes = findTypos(code)
            if (fixes.isNotEmpty()) throw CodeProblem.Typo(fixes)
        }
        val total = try {
            expectedLength(code)
        } catch (problem: CodeProblem) {
            // With a known length, the typo may be in the first group.
            if (code.length !in Format.LENGTHS) throw problem
            code.length
        }
        if (total == null) throw CodeProblem.TooShort()
        if (code.length != total) throw CodeProblem.WrongLength(total, code.length)
        throw CodeProblem.Typo(findTypos(code))
    }

    /** Every change of one character, or swap of two neighbours, that makes the code valid. */
    fun findTypos(code: String): List<Fix> {
        val fixes = ArrayList<Fix>()
        val chars = code.toCharArray()
        for (position in chars.indices) {
            val old = chars[position]
            for (char in Format.ALPHABET) {
                if (char == old) continue
                chars[position] = char
                if (unpack(String(chars)) != null) fixes += Fix(position, char.toString())
            }
            chars[position] = old
        }
        for (position in 0 until chars.size - 1) {
            val a = chars[position]
            val b = chars[position + 1]
            if (a == b) continue
            chars[position] = b
            chars[position + 1] = a
            if (unpack(String(chars)) != null) fixes += Fix(position, "$b$a")
            chars[position] = a
            chars[position + 1] = b
        }
        return fixes
    }

    /** The code as written on paper: lines of four dash-separated groups. */
    fun lines(code: String): List<String> =
        code.chunked(Format.GROUP).chunked(Format.LINE_GROUPS).map { it.joinToString("-") }

    /** Line and group of a character, counted from 1, as a person reads the code. */
    fun place(position: Int): Pair<Int, Int> {
        val group = position / Format.GROUP
        return group / Format.LINE_GROUPS + 1 to group % Format.LINE_GROUPS + 1
    }

    /** What a QR code holds: all groups separated by dashes. */
    fun qrText(code: String): String = lines(code).joinToString("-")
}
