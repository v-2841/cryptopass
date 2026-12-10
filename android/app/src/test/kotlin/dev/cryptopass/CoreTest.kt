package dev.cryptopass

import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * The app against cryptopass.py: Vectors.kt is generated from the script by
 * android/tools/make_vectors.py.
 */
class CoreTest {
    private fun indices(phrase: String) = phrase.split(' ').map(Words::indexOf).toIntArray()

    private fun bytes(hex: String) = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    private fun password(text: String) = PasswordBytes.of(text.toCharArray())

    private fun randomPhrase(count: Int): IntArray {
        val random = SecureRandom()
        return IntArray(count) { random.nextInt(2048) }
    }

    @Test
    fun wordList() {
        assertEquals(2048, Words.list.size)
        assertTrue(Words.isIntact())
        assertEquals("abandon", Words.list.first())
        assertEquals("zoo", Words.list.last())
    }

    @Test
    fun lookup() {
        for ((prefix, words) in Vectors.LOOKUPS) {
            assertEquals(prefix, words, Words.startingWith(prefix).joinToString(" "))
        }
        assertEquals(2048, Words.startingWith("").size)
    }

    @Test
    fun phraseKinds() {
        for ((phrase, kind) in Vectors.KINDS) {
            assertEquals(phrase, kind.ifEmpty { null }, Phrase.kind(indices(phrase)))
        }
    }

    @Test
    fun hmacMatchesPlatform() {
        val random = SecureRandom()
        for ((ours, theirs) in listOf("SHA-256" to "HmacSHA256", "SHA-512" to "HmacSHA512")) {
            for (keySize in listOf(1, 32, 63, 64, 65, 127, 128, 129, 300)) {
                val key = ByteArray(keySize).also(random::nextBytes)
                val data = ByteArray(keySize * 3 + 7).also(random::nextBytes)
                val mac = Mac.getInstance(theirs)
                mac.init(SecretKeySpec(key, theirs))
                assertArrayEquals(mac.doFinal(data), Hmac(ours, key).use { it.mac(data) })
            }
        }
    }

    @Test
    fun pbkdf2Vectors() {
        for (row in Vectors.PBKDF2) {
            val algorithm = if (row[0] == "sha256") "SHA-256" else "SHA-512"
            val out = pbkdf2(algorithm, bytes(row[1]), bytes(row[2]), row[3].toInt(), row[4].toInt())
            assertEquals(row[5], out.hex())
        }
    }

    @Test
    fun scryptVectors() {
        for (row in Vectors.SCRYPT) {
            val (password, salt, logN, r, p) = row
            val out = Scrypt.derive(
                bytes(password), bytes(salt), logN.toInt(), r.toInt(), p.toInt(),
                row[5].toInt(), Scrypt.epoch(),
            )
            assertEquals(row.toString(), row[6], out.hex())
        }
    }

    @Test
    fun scryptCancel() {
        val epoch = Scrypt.epoch()
        Scrypt.cancel()
        try {
            Scrypt.derive(ByteArray(0), ByteArray(0), 14, 8, 1, 32, epoch)
            fail("not cancelled")
        } catch (expected: Scrypt.Cancelled) {
        }
        // A later computation is not affected.
        Scrypt.derive(ByteArray(0), ByteArray(0), 4, 1, 1, 32, Scrypt.epoch())
    }

    @Test
    fun codesFromScript() {
        for ((phrase, text, salt, code) in Vectors.CODES) {
            val words = indices(phrase)
            val encrypted = Cipher.encrypt(words, password(text), 10, Scrypt.epoch(), bytes(salt))
            assertEquals(phrase, code, encrypted)
            assertArrayEquals(words, Cipher.decrypt(code, password(text), Scrypt.epoch()))
        }
    }

    @Test
    fun knownCode() {
        // The code that test_cryptopass.py locks: N = 2^19, 512 MiB.
        val words = indices(Vectors.KINDS[0][0])
        assertArrayEquals(words, Cipher.decrypt(Vectors.KNOWN_CODE, password("pw"), Scrypt.epoch()))
        val salt = ByteArray(16) { it.toByte() }
        assertEquals(Vectors.KNOWN_CODE, Cipher.encrypt(words, password("pw"), 19, Scrypt.epoch(), salt))
    }

    @Test
    fun roundTripAndWrongPassword() {
        for (count in Format.WORD_COUNTS) {
            val words = randomPhrase(count)
            val code = Cipher.encrypt(words, password("right"), 10, Scrypt.epoch())
            assertEquals(Format.codeLength(count), code.length)
            assertArrayEquals(words, Cipher.decrypt(code, password("right"), Scrypt.epoch()))
            for (wrong in listOf("wrong", "Right", "right ", "")) {
                try {
                    Cipher.decrypt(code, password(wrong), Scrypt.epoch())
                    fail(wrong)
                } catch (expected: WrongPassword) {
                }
            }
        }
    }

    @Test
    fun freshSalt() {
        val words = randomPhrase(12)
        val codes = (1..5).map { Cipher.encrypt(words, password("pw"), 10, Scrypt.epoch()) }.toSet()
        assertEquals(5, codes.size)
    }

    @Test
    fun tamperedPayload() {
        val code = Cipher.encrypt(randomPhrase(24), password("pw"), 10, Scrypt.epoch())
        val payload = CodeText.parse(code)
        for (position in Format.HEADER until payload.size) {
            val broken = payload.copyOf()
            broken[position] = (broken[position].toInt() xor 1).toByte()
            try {
                Cipher.decrypt(CodeText.write(broken), password("pw"), Scrypt.epoch())
                fail("byte $position")
            } catch (expected: WrongPassword) {
            }
        }
    }

    @Test
    fun outcomesMatchScript() {
        for ((code, kind, detail) in Vectors.OUTCOMES) {
            val actual = try {
                CodeText.parse(code)
                "ok" to ""
            } catch (problem: CodeProblem) {
                when (problem) {
                    is CodeProblem.Typo -> "typo" to problem.fixes.joinToString(";") { "${it.position}:${it.replacement}" }
                    is CodeProblem.WrongLength -> "length" to "${problem.expected}:${problem.actual}"
                    is CodeProblem.TooShort -> "short" to ""
                    is CodeProblem.NewerVersion -> "newer" to ""
                    is CodeProblem.NotACode -> "notcode" to ""
                }
            }
            assertEquals(code, kind to detail, actual)
        }
    }

    @Test
    fun expectedLengthMatchesScript() {
        for ((code, expected) in Vectors.EXPECTED) {
            val actual = try {
                CodeText.expectedLength(code)?.toString() ?: "none"
            } catch (problem: CodeProblem.NewerVersion) {
                "newer"
            } catch (problem: CodeProblem.NotACode) {
                "notcode"
            }
            assertEquals(code, expected, actual)
        }
    }

    @Test
    fun codeLayout() {
        assertEquals(listOf(76, 84, 88, 96, 104), Format.WORD_COUNTS.map(Format::codeLength))
        val code = Vectors.CODES[3][3]
        val lines = CodeText.lines(code)
        assertEquals(code.substring(0, 4) + "-" + code.substring(4, 8) + "-" + code.substring(8, 12) + "-" +
            code.substring(12, 16), lines[0])
        assertEquals(code, lines.joinToString("").replace("-", ""))
        assertEquals(1 to 1, CodeText.place(0))
        assertEquals(1 to 4, CodeText.place(15))
        assertEquals(2 to 1, CodeText.place(16))
        assertFalse(CodeText.isCodeChar('O'))
        assertTrue(CodeText.isCodeChar('Z'))
        assertNull(CodeText.unpack(code.dropLast(1) + "1")) // padding bits must be zero
    }

    @Test
    fun qrMatchesScript() {
        for ((text, mask, modules) in Vectors.QR + Vectors.QR_MASKS) {
            val grid = Qr.encode(text, mask.toIntOrNull())
            val actual = grid.joinToString("") { row -> row.joinToString("") { if (it) "1" else "0" } }
            assertEquals(text, modules, actual)
        }
    }

    @Test
    fun passwordBytes() {
        for ((text, hex) in Vectors.NFKC) {
            assertEquals(text, hex, password(text).hex())
        }
        // A lone surrogate, control characters, never assigned code points.
        for (bad in listOf("a\ud800", "a\u0001", "\u007f", "x͸y", "󠂀")) {
            try {
                PasswordBytes.of(bad.toCharArray())
                fail(bad)
            } catch (expected: BadPassword) {
            }
        }
        // Invisible joiners are characters like any other.
        assertEquals("e2808d", PasswordBytes.of(charArrayOf('‍')).hex())
    }

    @Test
    fun newBip39Phrases() {
        val random = SecureRandom()
        for (count in Format.WORD_COUNTS) {
            repeat(200) {
                val words = Phrase.newBip39(count, random)
                assertEquals(count, words.size)
                assertTrue(Phrase.bip39Valid(words))
                assertEquals("BIP39", Phrase.kind(words))
            }
        }
        // Entropy comes from the generator: two phrases are never the same.
        assertFalse(Phrase.newBip39(12, random).contentEquals(Phrase.newBip39(12, random)))
    }

    @Test
    fun newTonPhrases() {
        val random = SecureRandom()
        repeat(5) {
            val words = Phrase.newTon(random) { false }
            assertEquals(24, words.size)
            assertTrue(Phrase.tonValid(words))
            assertFalse(Phrase.bip39Valid(words))
            assertEquals("TON", Phrase.kind(words))
        }
        try {
            Phrase.newTon(random) { true }
            fail("not cancelled")
        } catch (expected: Scrypt.Cancelled) {
        }
    }

    @Test
    fun newPasswords() {
        val random = SecureRandom()
        repeat(200) {
            val text = String(Phrase.newPassword(random))
            val words = text.split(' ')
            assertEquals(Phrase.PASSWORD_WORDS, words.size)
            assertTrue(words.all(Words::isWord))
            assertFalse(words.size in Format.WORD_COUNTS)
            assertTrue(text.length >= MIN_PASSWORD_LENGTH)
            PasswordBytes.of(text.toCharArray()).wipe()
        }
        assertFalse(Phrase.newPassword(random).contentEquals(Phrase.newPassword(random)))
    }

    @Test
    fun selfTestPasses() {
        assertEquals(0, SelfTest.problem())
    }

    @Test
    fun bits() {
        val values = intArrayOf(0, 2047, 1, 1024, 777)
        val packed = packBits(values, 11, Format.cipherSize(values.size))
        assertEquals(values.toList(), values.indices.map { readBits(packed, 11 * it, 11) })
        assertEquals(0, readBits(packed, 8 * packed.size, 5))
    }
}
