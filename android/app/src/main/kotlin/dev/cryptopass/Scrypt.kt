// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

/**
 * scrypt (RFC 7914). The PBKDF2 steps run here; the memory-hard ROMix step
 * runs in romix.c, because it needs up to 1 GiB, more than the Java heap of
 * an app may hold.
 */
object Scrypt {
    // Results of romix(), as in romix.c.
    private const val OK = 0
    private const val NO_MEMORY = 1
    private const val CANCELLED = 2

    /** The device could not give the memory this cost needs. */
    class NoMemory : Exception()

    /** [cancel] was called after the computation started. */
    class Cancelled : Exception()

    init {
        System.loadLibrary("cryptopass")
    }

    @JvmStatic
    private external fun romix(block: ByteArray, logN: Int, r: Int, epoch: Int): Int

    /** The current epoch: pass it to [derive]. [cancel] makes it stale. */
    @JvmStatic
    external fun epoch(): Int

    /** Stops every computation that was started with an earlier epoch. */
    @JvmStatic
    external fun cancel()

    // One ROMix at a time: a cancelled one frees its memory before the next
    // one takes as much.
    private val lock = Any()

    /**
     * Derives [length] bytes with N = 2^[logN]. Throws [NoMemory], or
     * [Cancelled] once [cancel] has been called after [epoch] was read.
     */
    fun derive(
        password: ByteArray,
        salt: ByteArray,
        logN: Int,
        r: Int,
        p: Int,
        length: Int,
        epoch: Int,
    ): ByteArray {
        require(logN in 1..20 && r in 1..8 && p >= 1)
        val size = 128 * r
        val blocks = pbkdf2("SHA-256", password, salt, 1, size * p)
        val block = ByteArray(size)
        try {
            for (i in 0 until p) {
                blocks.copyInto(block, 0, i * size, (i + 1) * size)
                val result = synchronized(lock) { romix(block, logN, r, epoch) }
                when (result) {
                    OK -> block.copyInto(blocks, i * size)
                    NO_MEMORY -> throw NoMemory()
                    CANCELLED -> throw Cancelled()
                    else -> throw IllegalStateException("romix: $result")
                }
            }
            return pbkdf2("SHA-256", password, blocks, 1, length)
        } finally {
            block.wipe()
            blocks.wipe()
        }
    }
}
