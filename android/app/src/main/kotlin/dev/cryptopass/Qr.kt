// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

import kotlin.math.abs
import kotlin.math.max

/**
 * A QR code encoder (ISO/IEC 18004) for what the app shows: a single
 * alphanumeric segment, error correction level L, versions 1 to 10.
 */
object Qr {
    private const val CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

    /** Error correction codewords per block, and (block count, data codewords) groups. */
    private class Blocks(val ecPerBlock: Int, vararg val groups: Pair<Int, Int>) {
        val dataCodewords = groups.sumOf { it.first * it.second }
    }

    private val BLOCKS = arrayOf(
        Blocks(0),
        Blocks(7, 1 to 19),
        Blocks(10, 1 to 34),
        Blocks(15, 1 to 55),
        Blocks(20, 1 to 80),
        Blocks(26, 1 to 108),
        Blocks(18, 2 to 68),
        Blocks(20, 2 to 78),
        Blocks(24, 2 to 97),
        Blocks(30, 2 to 116),
        Blocks(18, 2 to 68, 2 to 69),
    )

    /** Centre rows and columns of alignment patterns, by version. */
    private val ALIGN = arrayOf(
        intArrayOf(), intArrayOf(),
        intArrayOf(6, 18), intArrayOf(6, 22), intArrayOf(6, 26), intArrayOf(6, 30),
        intArrayOf(6, 34), intArrayOf(6, 22, 38), intArrayOf(6, 24, 42),
        intArrayOf(6, 26, 46), intArrayOf(6, 28, 50),
    )

    /**
     * The modules of a QR code for [text], row by row; true is dark. Without
     * [mask] the mask with the lowest penalty is used.
     */
    fun encode(text: String, mask: Int? = null): Array<BooleanArray> {
        require(text.all { it in CHARS }) { "not alphanumeric" }
        val version = (1..10).firstOrNull {
            segmentBits(text, it).size <= BLOCKS[it].dataCodewords * 8
        } ?: throw IllegalArgumentException("text is too long for a QR code")
        val size = 17 + 4 * version
        val dark = Array(size) { BooleanArray(size) }
        val function = Array(size) { BooleanArray(size) }
        val put = { r: Int, c: Int, value: Boolean ->
            dark[r][c] = value
            function[r][c] = true
        }

        for (i in 0 until size) { // timing patterns
            put(6, i, i % 2 == 0)
            put(i, 6, i % 2 == 0)
        }
        for ((top, left) in listOf(0 to 0, 0 to size - 7, size - 7 to 0)) {
            for (dr in -1..7) for (dc in -1..7) { // finder pattern and its separator
                val r = top + dr
                val c = left + dc
                if (r in 0 until size && c in 0 until size) {
                    val ring = max(abs(dr - 3), abs(dc - 3))
                    put(r, c, ring != 2 && ring != 4)
                }
            }
        }
        val centers = ALIGN[version]
        for (r in centers) for (c in centers) {
            val first = centers.first()
            val last = centers.last()
            if (r == first && (c == first || c == last) || r == last && c == first) continue
            for (dr in -2..2) for (dc in -2..2) put(r + dr, c + dc, max(abs(dr), abs(dc)) != 1)
        }
        if (version >= 7) {
            var rem = version
            repeat(12) { rem = (rem shl 1) xor ((rem ushr 11) * 0x1F25) }
            val bits = (version shl 12) or rem
            for (i in 0 until 18) {
                val value = (bits ushr i) and 1 == 1
                put(size - 11 + i % 3, i / 3, value)
                put(i / 3, size - 11 + i % 3, value)
            }
        }
        drawFormat(put, size, 0) // reserves the format areas

        val bits = codewordBits(text, version)
        var i = 0
        var right = size - 1
        while (right >= 1) { // pairs of columns, right to left, in a zigzag
            if (right == 6) right = 5 // skip the vertical timing pattern
            val upward = (right + 1) and 2 == 0
            for (step in 0 until size) {
                val r = if (upward) size - 1 - step else step
                for (c in intArrayOf(right, right - 1)) {
                    if (!function[r][c] && i < bits.size) dark[r][c] = bits[i++]
                }
            }
            right -= 2
        }

        fun masked(number: Int): Array<BooleanArray> {
            val result = Array(size) { dark[it].copyOf() }
            for (r in 0 until size) for (c in 0 until size) {
                if (!function[r][c] && maskBit(number, r, c)) result[r][c] = !result[r][c]
            }
            drawFormat({ r, c, value -> result[r][c] = value }, size, number)
            return result
        }
        if (mask != null) return masked(mask)
        return (0 until 8).map(::masked).minBy(::penalty)
    }

    private fun maskBit(mask: Int, r: Int, c: Int) = when (mask) {
        0 -> (r + c) % 2 == 0
        1 -> r % 2 == 0
        2 -> c % 3 == 0
        3 -> (r + c) % 3 == 0
        4 -> (r / 2 + c / 3) % 2 == 0
        5 -> r * c % 2 + r * c % 3 == 0
        6 -> (r * c % 2 + r * c % 3) % 2 == 0
        else -> ((r + c) % 2 + r * c % 3) % 2 == 0
    }

    /** Format information: level L and the mask, protected by BCH(15, 5). */
    private fun drawFormat(put: (Int, Int, Boolean) -> Unit, size: Int, mask: Int) {
        val data = (0b01 shl 3) or mask
        var rem = data
        repeat(10) { rem = (rem shl 1) xor ((rem ushr 9) * 0x537) }
        val bits = ((data shl 10) or rem) xor 0x5412
        for (i in 0 until 15) {
            val value = (bits ushr i) and 1 == 1
            when { // around the top left finder
                i < 6 -> put(i, 8, value)
                i < 8 -> put(i + 1, 8, value)
                i == 8 -> put(8, 7, value)
                else -> put(8, 14 - i, value)
            }
            // split between the other two finders
            if (i < 8) put(8, size - 1 - i, value) else put(size - 15 + i, 8, value)
        }
        put(size - 8, 8, true) // the dark module
    }

    private class Bits {
        val list = ArrayList<Boolean>()
        val size get() = list.size

        fun add(value: Int, count: Int) {
            for (i in count - 1 downTo 0) list += (value ushr i) and 1 == 1
        }
    }

    /** Mode indicator, character count and data of one alphanumeric segment. */
    private fun segmentBits(text: String, version: Int) = Bits().apply {
        add(0b0010, 4)
        add(text.length, if (version < 10) 9 else 11)
        var i = 0
        while (i + 1 < text.length) {
            add(45 * CHARS.indexOf(text[i]) + CHARS.indexOf(text[i + 1]), 11)
            i += 2
        }
        if (i < text.length) add(CHARS.indexOf(text[i]), 6)
    }

    /** Data and error correction codewords, interleaved, as bits. */
    private fun codewordBits(text: String, version: Int): List<Boolean> {
        val blocks = BLOCKS[version]
        val capacity = blocks.dataCodewords * 8
        val bits = segmentBits(text, version)
        bits.add(0, minOf(4, capacity - bits.size)) // terminator
        bits.add(0, (8 - bits.size % 8) % 8)
        val data = ArrayList<Int>()
        for (i in 0 until bits.size step 8) {
            var byte = 0
            for (j in 0 until 8) byte = (byte shl 1) or (if (bits.list[i + j]) 1 else 0)
            data += byte
        }
        while (data.size < blocks.dataCodewords) data += if ((data.size - bits.size / 8) % 2 == 0) 0xEC else 0x11

        val dataBlocks = ArrayList<IntArray>()
        var offset = 0
        for ((count, length) in blocks.groups) {
            repeat(count) {
                dataBlocks += data.subList(offset, offset + length).toIntArray()
                offset += length
            }
        }
        val eccBlocks = dataBlocks.map { reedSolomon(it, blocks.ecPerBlock) }
        val out = Bits()
        for (i in 0 until dataBlocks.maxOf { it.size }) {
            for (block in dataBlocks) if (i < block.size) out.add(block[i], 8)
        }
        for (i in 0 until blocks.ecPerBlock) for (ecc in eccBlocks) out.add(ecc[i], 8)
        return out.list
    }

    // GF(256) with the QR polynomial x^8 + x^4 + x^3 + x^2 + 1.
    private val EXP = IntArray(512)
    private val LOG = IntArray(256)

    init {
        var value = 1
        for (power in 0 until 255) {
            EXP[power] = value
            LOG[value] = power
            value = value shl 1
            if (value and 0x100 != 0) value = value xor 0x11D
        }
        for (power in 255 until 512) EXP[power] = EXP[power - 255]
    }

    private fun multiply(a: Int, b: Int) = if (a == 0 || b == 0) 0 else EXP[LOG[a] + LOG[b]]

    /** Reed-Solomon error correction codewords for one block. */
    private fun reedSolomon(data: IntArray, degree: Int): IntArray {
        var generator = intArrayOf(1) // highest power first
        for (power in 0 until degree) { // times (x - a^power)
            val next = IntArray(generator.size + 1)
            for (j in generator.indices) {
                next[j] = next[j] xor generator[j]
                next[j + 1] = next[j + 1] xor multiply(generator[j], EXP[power])
            }
            generator = next
        }
        val remainder = IntArray(degree)
        for (byte in data) {
            val factor = byte xor remainder[0]
            remainder.copyInto(remainder, 0, 1)
            remainder[degree - 1] = 0
            for (k in 0 until degree) remainder[k] = remainder[k] xor multiply(generator[k + 1], factor)
        }
        return remainder
    }

    /** The standard mask penalty (rules N1 to N4). */
    private fun penalty(grid: Array<BooleanArray>): Int {
        val size = grid.size
        var score = 0
        val lines = grid.toList() + (0 until size).map { c -> BooleanArray(size) { grid[it][c] } }
        val finderLike = listOf("10111010000", "00001011101")
        for (line in lines) {
            var run = 1
            for (i in 1..size) {
                if (i < size && line[i] == line[i - 1]) {
                    run++
                } else {
                    if (run >= 5) score += run - 2
                    run = 1
                }
            }
            val text = String(CharArray(size) { if (line[it]) '1' else '0' })
            for (pattern in finderLike) {
                for (start in 0..size - pattern.length) {
                    if (text.startsWith(pattern, start)) score += 40
                }
            }
        }
        for (r in 0 until size - 1) for (c in 0 until size - 1) {
            val v = grid[r][c]
            if (v == grid[r][c + 1] && v == grid[r + 1][c] && v == grid[r + 1][c + 1]) score += 3
        }
        val darkCount = grid.sumOf { row -> row.count { it } }
        val total = size * size
        return score + 10 * (abs(darkCount * 20 - total * 10) / total)
    }
}
