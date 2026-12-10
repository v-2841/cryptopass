// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

import java.security.SecureRandom

/** The BIP39 English word list: 2048 words in alphabetical order. */
object Words {
    const val LIST_SHA256 =
        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

    val list: List<String> = WORD_LIST.split(' ', '\n').filter { it.isNotEmpty() }

    private val index = HashMap<String, Int>(4096).apply {
        list.forEachIndexed { i, word -> put(word, i) }
    }

    /** The word's index in the list, or -1. */
    fun indexOf(word: String): Int = index[word] ?: -1

    fun isWord(text: String): Boolean = text in index

    /** The words that start with [prefix], in alphabetical order. */
    fun startingWith(prefix: String): List<String> {
        val found = list.binarySearch(prefix)
        val start = if (found >= 0) found else -found - 1
        var end = start
        while (end < list.size && list[end].startsWith(prefix)) end++
        return list.subList(start, end)
    }

    /** True if the list is exactly the published file, byte for byte. */
    fun isIntact(): Boolean = list.size == 2048 &&
        sha256((list.joinToString("\n") + "\n").toByteArray()).hex() == LIST_SHA256
}

/** Checksums that tell a real wallet phrase from a mistyped one, and new phrases. */
object Phrase {
    /** A new BIP39 phrase: random entropy, then the start of its SHA-256 as the checksum. */
    fun newBip39(count: Int, random: SecureRandom): IntArray {
        require(count in Format.WORD_COUNTS)
        val entropy = ByteArray(count * 4 / 3).also(random::nextBytes)
        val hash = sha256(entropy)
        val bits = entropy.copyOf(Format.cipherSize(count)) // 11 bits a word
        try {
            for (i in 0 until count / 3) {
                val bit = (hash[0].toInt() ushr (7 - i)) and 1
                val position = entropy.size * 8 + i
                bits[position ushr 3] = (bits[position ushr 3].toInt() or (bit shl (7 - (position and 7)))).toByte()
            }
            return IntArray(count) { readBits(bits, 11 * it, 11) }
        } finally {
            entropy.wipe()
            hash.wipe()
            bits.wipe()
        }
    }

    /**
     * A new TON phrase, made the way tonlib makes one: 24 random words,
     * again and again until the TON checksum passes (1 try in 256 on
     * average). Phrases that also pass the BIP39 checksum are skipped, so a
     * wallet cannot take the phrase for the other format. Throws
     * [Scrypt.Cancelled] once [cancelled] says so.
     */
    fun newTon(random: SecureRandom, cancelled: () -> Boolean): IntArray {
        while (true) {
            if (cancelled()) throw Scrypt.Cancelled()
            val words = IntArray(24) { random.nextInt(2048) }
            if (tonValid(words) && !bip39Valid(words)) return words
            words.wipe()
        }
    }

    /** Words in a suggested password: 6 × 11 = 66 bits of randomness. */
    const val PASSWORD_WORDS = 6

    /**
     * A suggested password: [PASSWORD_WORDS] random BIP39 words, one space
     * apart. Six words are no wallet phrase length, so no wallet takes
     * the password for a seed phrase.
     */
    fun newPassword(random: SecureRandom): CharArray {
        val words = IntArray(PASSWORD_WORDS) { random.nextInt(2048) }
        try {
            val chars = CharArray(words.sumOf { Words.list[it].length } + PASSWORD_WORDS - 1) { ' ' }
            var at = 0
            for (word in words) {
                val text = Words.list[word]
                text.toCharArray(chars, at)
                at += text.length + 1
            }
            return chars
        } finally {
            words.wipe()
        }
    }

    /** "BIP39" or "TON" if the phrase passes that checksum, else null. */
    fun kind(indices: IntArray): String? = when {
        bip39Valid(indices) -> "BIP39"
        tonValid(indices) -> "TON"
        else -> null
    }

    /** BIP39: the last count / 3 bits are the start of SHA-256 of the rest. */
    fun bip39Valid(indices: IntArray): Boolean {
        val count = indices.size
        if (count !in Format.WORD_COUNTS) return false
        val checkBits = count / 3
        val entropySize = count * 4 / 3
        val packed = packBits(indices, 11, Format.cipherSize(count))
        val entropy = packed.copyOf(entropySize)
        val hash = sha256(entropy)
        try {
            val stored = readBits(packed, entropySize * 8, checkBits)
            val computed = readBits(hash, 0, checkBits)
            return stored == computed
        } finally {
            packed.wipe()
            entropy.wipe()
            hash.wipe()
        }
    }

    /**
     * TON wallets use the BIP39 word list with a checksum of their own
     * (tonlib Mnemonic::is_basic_seed), always with 24 words.
     */
    fun tonValid(indices: IntArray): Boolean {
        if (indices.size != 24) return false
        val words = indices.map { Words.list[it] }
        // The words joined with spaces, built without an intermediate String.
        val phrase = ByteArray(words.sumOf { it.length } + words.size - 1)
        var offset = 0
        for ((i, word) in words.withIndex()) {
            if (i > 0) phrase[offset++] = ' '.code.toByte()
            for (char in word) phrase[offset++] = char.code.toByte()
        }
        val entropy = Hmac("SHA-512", phrase).use { it.mac() }
        val seed = pbkdf2("SHA-512", entropy, "TON seed version".toByteArray(), 390, 64)
        try {
            return seed[0].toInt() == 0
        } finally {
            phrase.wipe()
            entropy.wipe()
            seed.wipe()
        }
    }
}
