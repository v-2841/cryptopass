// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
//
// The memory-hard core of scrypt: scryptROMix from RFC 7914, section 5.
// dev.cryptopass.Scrypt does the PBKDF2 steps around it in Kotlin.
//
// ROMix needs 128 * r * N bytes: 1 GiB at the strongest protection level,
// far more than an app's Java heap may hold. Native memory has no such limit,
// and every buffer here is wiped before it is freed.

#include <jni.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

// Results, mirrored in Scrypt.kt.
enum { OK = 0, NO_MEMORY = 1, CANCELLED = 2, BAD_ARGS = 3 };

// cancel() bumps the epoch. A running ROMix stops once the epoch differs from
// the one it was started with, so a cancel never stops a later computation.
static atomic_int epoch;

static void wipe(void *p, size_t n) {
    memset(p, 0, n);
    // Keeps the compiler from dropping a memset of memory about to be freed.
    __asm__ __volatile__("" : : "r"(p) : "memory");
}

// Overwrites the stack below the caller, where Salsa20/8 kept its state.
static __attribute__((noinline)) void burn_stack(void) {
    volatile uint8_t pad[4096];
    for (size_t i = 0; i < sizeof pad; i++) {
        pad[i] = 0;
    }
}

#define ROTL(a, n) (((a) << (n)) | ((a) >> (32 - (n))))

// Salsa20/8 core (RFC 7914, section 3), in place on 16 words.
static void salsa20_8(uint32_t b[16]) {
    uint32_t x[16];
    memcpy(x, b, sizeof x);
    for (int round = 0; round < 8; round += 2) {
        // Columns.
        x[4] ^= ROTL(x[0] + x[12], 7);
        x[8] ^= ROTL(x[4] + x[0], 9);
        x[12] ^= ROTL(x[8] + x[4], 13);
        x[0] ^= ROTL(x[12] + x[8], 18);
        x[9] ^= ROTL(x[5] + x[1], 7);
        x[13] ^= ROTL(x[9] + x[5], 9);
        x[1] ^= ROTL(x[13] + x[9], 13);
        x[5] ^= ROTL(x[1] + x[13], 18);
        x[14] ^= ROTL(x[10] + x[6], 7);
        x[2] ^= ROTL(x[14] + x[10], 9);
        x[6] ^= ROTL(x[2] + x[14], 13);
        x[10] ^= ROTL(x[6] + x[2], 18);
        x[3] ^= ROTL(x[15] + x[11], 7);
        x[7] ^= ROTL(x[3] + x[15], 9);
        x[11] ^= ROTL(x[7] + x[3], 13);
        x[15] ^= ROTL(x[11] + x[7], 18);
        // Rows.
        x[1] ^= ROTL(x[0] + x[3], 7);
        x[2] ^= ROTL(x[1] + x[0], 9);
        x[3] ^= ROTL(x[2] + x[1], 13);
        x[0] ^= ROTL(x[3] + x[2], 18);
        x[6] ^= ROTL(x[5] + x[4], 7);
        x[7] ^= ROTL(x[6] + x[5], 9);
        x[4] ^= ROTL(x[7] + x[6], 13);
        x[5] ^= ROTL(x[4] + x[7], 18);
        x[11] ^= ROTL(x[10] + x[9], 7);
        x[8] ^= ROTL(x[11] + x[10], 9);
        x[9] ^= ROTL(x[8] + x[11], 13);
        x[10] ^= ROTL(x[9] + x[8], 18);
        x[12] ^= ROTL(x[15] + x[14], 7);
        x[13] ^= ROTL(x[12] + x[15], 9);
        x[14] ^= ROTL(x[13] + x[12], 13);
        x[15] ^= ROTL(x[14] + x[13], 18);
    }
    for (int i = 0; i < 16; i++) {
        b[i] += x[i];
    }
}

// scryptBlockMix (section 4) on 2r blocks of 16 words; y is scratch space of
// the same size.
static void block_mix(uint32_t *b, uint32_t *y, size_t r) {
    uint32_t x[16];
    memcpy(x, &b[(2 * r - 1) * 16], sizeof x);
    for (size_t i = 0; i < 2 * r; i++) {
        for (size_t k = 0; k < 16; k++) {
            x[k] ^= b[i * 16 + k];
        }
        salsa20_8(x);
        // Even blocks go to the first half of the output, odd ones to the
        // second half.
        memcpy(&y[((i & 1) * r + i / 2) * 16], x, sizeof x);
    }
    memcpy(b, y, 128 * r);
}

// scryptROMix (section 5): mixes the block x in place using v, n blocks.
// *filled counts the blocks of v written so far: only they need wiping.
static int romix(uint32_t *x, uint32_t *v, uint32_t *y, size_t n, size_t r,
                 int start, size_t *filled) {
    size_t words = 32 * r;
    for (size_t i = 0; i < n; i++) {
        memcpy(&v[i * words], x, 4 * words);
        *filled = i + 1;
        block_mix(x, y, r);
        if ((i & 1023) == 0 && atomic_load(&epoch) != start) {
            return CANCELLED;
        }
    }
    for (size_t i = 0; i < n; i++) {
        // Integerify: the first word of the last 64-byte block. n is at most
        // 2^20, so the low 32 bits of the 64-bit value are enough.
        size_t j = x[(2 * r - 1) * 16] & (n - 1);
        for (size_t k = 0; k < words; k++) {
            x[k] ^= v[j * words + k];
        }
        block_mix(x, y, r);
        if ((i & 1023) == 0 && atomic_load(&epoch) != start) {
            return CANCELLED;
        }
    }
    return OK;
}

// Scrypt.romix(block, logN, r, epoch): mixes block (128 * r bytes) in place.
JNIEXPORT jint JNICALL
Java_dev_cryptopass_Scrypt_romix(JNIEnv *env, jclass cls, jbyteArray block,
                                 jint log_n, jint r, jint start) {
    (void)cls;
    if (log_n < 1 || log_n > 20 || r < 1 || r > 8) {
        return BAD_ARGS;
    }
    size_t n = (size_t)1 << log_n;
    size_t bytes = 128 * (size_t)r;
    if ((*env)->GetArrayLength(env, block) != (jsize)bytes) {
        return BAD_ARGS;
    }
    // At most 2^20 blocks of 1 KiB: 1 GiB, which fits size_t on 32-bit too.
    uint8_t *raw = malloc(bytes);
    uint32_t *x = malloc(bytes);
    uint32_t *y = malloc(bytes);
    uint32_t *v = malloc(n * bytes);
    size_t filled = 0; // pages of v not written are never touched
    int result = NO_MEMORY;
    if (raw && x && y && v) {
        (*env)->GetByteArrayRegion(env, block, 0, (jsize)bytes, (jbyte *)raw);
        for (size_t i = 0; i < bytes / 4; i++) {
            const uint8_t *p = &raw[4 * i];
            x[i] = (uint32_t)p[0] | (uint32_t)p[1] << 8 |
                   (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
        }
        result = romix(x, v, y, n, (size_t)r, start, &filled);
        if (result == OK) {
            for (size_t i = 0; i < bytes / 4; i++) {
                uint8_t *p = &raw[4 * i];
                p[0] = (uint8_t)x[i];
                p[1] = (uint8_t)(x[i] >> 8);
                p[2] = (uint8_t)(x[i] >> 16);
                p[3] = (uint8_t)(x[i] >> 24);
            }
            (*env)->SetByteArrayRegion(env, block, 0, (jsize)bytes,
                                       (const jbyte *)raw);
        }
    }
    if (v) {
        wipe(v, filled * bytes);
    }
    if (y) {
        wipe(y, bytes);
    }
    if (x) {
        wipe(x, bytes);
    }
    if (raw) {
        wipe(raw, bytes);
    }
    free(v);
    free(y);
    free(x);
    free(raw);
    burn_stack();
    return result;
}

JNIEXPORT jint JNICALL
Java_dev_cryptopass_Scrypt_epoch(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return atomic_load(&epoch);
}

JNIEXPORT void JNICALL
Java_dev_cryptopass_Scrypt_cancel(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    atomic_fetch_add(&epoch, 1);
}
