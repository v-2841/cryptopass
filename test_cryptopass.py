"""Tests for cryptopass. Run: python3 -m unittest -v"""

import hashlib
import secrets
import unittest
from unittest import mock

import cryptopass as cp

try:
    import segno
except ImportError:
    segno = None

# From the Trezor BIP39 test vectors.
VECTORS = [
    'abandon abandon abandon abandon abandon abandon abandon abandon '
    'abandon abandon abandon about',
    'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong',
    'gravity machine north sort system female filter attitude volume fold '
    'club stay feature office ecology stable narrow fog',
    'all hour make first leader extend hole alien behind guard gospel lava '
    'path output census museum junior mass reopen famous sing advance salt '
    'reform',
]
# A TON wallet phrase made by tonsdk.crypto.mnemonic_new() and checked
# with tonsdk.crypto.mnemonic_is_valid(). It fails the BIP39 checksum.
TON_PHRASE = (
    'exhaust elephant silly price drive peanut rare bid world degree '
    'present turn matter assault taxi glow survey push swear drop range '
    'rich rhythm melody')
FAST = 10  # log2 of scrypt N, small to keep the tests quick


def random_phrase(count):
    """Make a valid BIP39 phrase from random entropy."""
    entropy = secrets.token_bytes(count * 4 // 3)
    check_bits = count // 3
    checksum = hashlib.sha256(entropy).digest()[0] >> (8 - check_bits)
    bits = int.from_bytes(entropy, 'big') << check_bits | checksum
    return [cp.WORDS[(bits >> 11 * (count - 1 - i)) & 0x7FF]
            for i in range(count)]


class Bip39Test(unittest.TestCase):

    def test_wordlist(self):
        self.assertEqual(len(cp.WORDS), 2048)
        self.assertEqual(cp.wordlist_sha256(), cp.WORDLIST_SHA256)

    def test_vectors(self):
        for phrase in VECTORS:
            self.assertTrue(cp.bip39_valid(phrase.split()), phrase)

    def test_random_phrases(self):
        for count in cp.WORD_COUNTS:
            self.assertTrue(cp.bip39_valid(random_phrase(count)))

    def test_bad_checksum(self):
        words = VECTORS[0].split()
        words[-1] = 'abandon'
        self.assertFalse(cp.bip39_valid(words))
        self.assertFalse(cp.bip39_valid(words[:11]))
        self.assertFalse(cp.bip39_valid(['abandon'] * 11 + ['notaword']))

    def test_lookup(self):
        self.assertEqual(cp.lookup('aban'), ['abandon'])
        self.assertEqual(cp.lookup('act'),
                         ['act', 'action', 'actor', 'actress', 'actual'])
        self.assertEqual(cp.lookup('zoo'), ['zoo'])
        self.assertEqual(cp.lookup('zz'), [])
        self.assertEqual(len(cp.lookup('')), 2048)


class PhraseKindTest(unittest.TestCase):

    def test_bip39(self):
        for phrase in VECTORS:
            self.assertEqual(cp.phrase_kind(phrase.split()), 'BIP39')

    def test_ton(self):
        words = TON_PHRASE.split()
        self.assertFalse(cp.bip39_valid(words))
        self.assertEqual(cp.phrase_kind(words), 'TON')
        words[0] = 'abandon'
        self.assertIsNone(cp.phrase_kind(words))

    def test_unknown(self):
        self.assertIsNone(cp.phrase_kind(['zoo'] * 12))
        self.assertIsNone(cp.phrase_kind(['zoo'] * 24))


class NewTest(unittest.TestCase):

    def test_new_bip39(self):
        for count in cp.WORD_COUNTS:
            words = cp.new_bip39(count)
            self.assertEqual(len(words), count)
            self.assertTrue(cp.bip39_valid(words), words)
        self.assertNotEqual(cp.new_bip39(12), cp.new_bip39(12))

    def test_new_ton(self):
        words = cp.new_ton()
        self.assertEqual(len(words), 24)
        self.assertEqual(cp.phrase_kind(words), 'TON')

    def test_new_password(self):
        password = cp.new_password()
        words = password.split(' ')
        self.assertEqual(len(words), cp.PASSWORD_WORDS)
        self.assertTrue(all(word in cp.INDEX for word in words))
        self.assertNotIn(len(words), cp.WORD_COUNTS)
        self.assertGreaterEqual(len(password), cp.MIN_PASSWORD_LENGTH)
        self.assertNotEqual(cp.new_password(), password)


class CryptoTest(unittest.TestCase):

    def test_round_trip(self):
        passwords = ['a', 'correct horse battery staple',
                     'пароль с пробелами и 🔑', 'x' * 5000]
        for phrase in VECTORS:
            words = phrase.split()
            for password in passwords:
                code = cp.encrypt(words, password, FAST)
                self.assertEqual(cp.decrypt(code, password), words)

    def test_all_lengths(self):
        for count in cp.WORD_COUNTS:
            words = random_phrase(count)
            code = cp.encrypt(words, 'pw', FAST)
            self.assertEqual(len(code), cp.code_len(count))
            self.assertEqual(cp.decrypt(code, 'pw'), words)

    def test_non_bip39_phrase(self):
        words = ['zoo'] * 12
        self.assertFalse(cp.bip39_valid(words))
        self.assertEqual(cp.decrypt(cp.encrypt(words, 'pw', FAST), 'pw'),
                         words)

    def test_fresh_salt(self):
        words = VECTORS[0].split()
        codes = {cp.encrypt(words, 'pw', FAST) for _ in range(5)}
        self.assertEqual(len(codes), 5)

    def test_wrong_password(self):
        code = cp.encrypt(VECTORS[0].split(), 'right', FAST)
        for password in ('wrong', 'Right', 'right ', ''):
            with self.assertRaises(cp.DecryptError):
                cp.decrypt(code, password)

    def test_tampered_payload(self):
        code = cp.encrypt(VECTORS[3].split(), 'pw', FAST)
        payload = cp.from_code(code)
        for pos in range(cp.HEADER_LEN, len(payload)):
            broken = bytearray(payload)
            broken[pos] ^= 1
            with self.assertRaises(cp.DecryptError):
                cp.decrypt(cp.to_code(bytes(broken)), 'pw')

    def test_unicode_normalization(self):
        composed, decomposed = 'café', 'café'
        code = cp.encrypt(VECTORS[0].split(), composed, FAST)
        self.assertEqual(cp.decrypt(code, decomposed), VECTORS[0].split())

    def test_default_level(self):
        log_n = cp.LEVELS[0][0]
        code = cp.encrypt(VECTORS[0].split(), 'pw', log_n)
        self.assertEqual(cp.decrypt(code, 'pw'), VECTORS[0].split())

    def test_known_code(self):
        # Locks the format: this code must decrypt in every future version.
        code = ('0461-6001-081G-8186-0W40-J2GB-1G6G-W3WV-9PDT-NEBC-0FK5-'
                '5YJP-8RAJ-V20D-VGYP-0YKE-MHT7-TXZK-Y050')
        salt = bytes(range(16))
        words = VECTORS[0].split()
        self.assertEqual(cp.encrypt(words, 'pw', 19, salt=salt),
                         cp.clean_code(code))
        self.assertEqual(cp.decrypt(code, 'pw'), words)


class CodeTest(unittest.TestCase):

    def setUp(self):
        self.words = VECTORS[3].split()
        self.code = cp.encrypt(self.words, 'pw', FAST)

    def test_lengths(self):
        self.assertEqual([cp.code_len(n) for n in cp.WORD_COUNTS],
                         [76, 84, 88, 96, 104])

    def test_forgiving_input(self):
        messy = self.code.lower().replace('0', 'o').replace('1', 'l')
        messy = ' - '.join(messy[i:i + 4] for i in range(0, len(messy), 4))
        self.assertEqual(cp.decrypt(messy, 'pw'), self.words)

    def test_expected_len(self):
        self.assertIsNone(cp.expected_len(self.code[:4]))
        self.assertEqual(cp.expected_len(self.code[:5]), len(self.code))
        with self.assertRaises(cp.CodeError):
            cp.expected_len('ZZZZZ')

    def test_single_typo_is_located(self):
        for pos in range(len(self.code)):
            old = self.code[pos]
            new = cp.ALPHABET[(cp.DIGITS[old] + 7) % 32]
            typo = self.code[:pos] + new + self.code[pos + 1:]
            with self.assertRaises(cp.TypoError, msg=pos) as context:
                cp.from_code(typo)
            self.assertIn((pos, old), context.exception.fixes)

    def test_typo_that_changes_the_length(self):
        # Some typos in the first group make the header name another word
        # count, so another length; the typo must still be found.
        code = cp.encrypt(VECTORS[0].split(), 'pw', FAST, salt=bytes(16))
        found = 0
        for pos in range(5):
            for new in cp.ALPHABET:
                typo = code[:pos] + new + code[pos + 1:]
                if new == code[pos]:
                    continue
                try:
                    implied = cp.expected_len(typo)
                except cp.CodeError:
                    continue
                if implied == len(code):
                    continue
                found += 1
                with self.assertRaises(cp.TypoError) as context:
                    cp.from_code(typo)
                self.assertIn((pos, code[pos]), context.exception.fixes)
        self.assertGreater(found, 0)

    def test_swap_is_located(self):
        code = self.code
        pos = next(i for i in range(20, len(code) - 1)
                   if code[i] != code[i + 1])
        swapped = code[:pos] + code[pos + 1] + code[pos] + code[pos + 2:]
        with self.assertRaises(cp.TypoError) as context:
            cp.from_code(swapped)
        self.assertIn((pos, code[pos:pos + 2]), context.exception.fixes)

    def test_wrong_length(self):
        for text in (self.code[:-1], self.code + '0', self.code[:-4]):
            with self.assertRaises(cp.CodeError) as context:
                cp.from_code(text)
            self.assertNotIsInstance(context.exception, cp.TypoError)

    def test_code_lines(self):
        lines = cp.code_lines(self.code)
        self.assertEqual(lines[0], '-'.join(
            self.code[i:i + 4] for i in range(0, 16, 4)))
        self.assertEqual(cp.clean_code('\n'.join(lines)), self.code)
        self.assertTrue(all(len(line) <= 19 for line in lines))

    def test_bad_characters(self):
        with self.assertRaises(cp.CodeError):
            cp.from_code(self.code[:10] + 'U' + self.code[11:])
        self.assertIsNone(cp.clean_char('U'))
        self.assertEqual(cp.clean_char('-'), '')
        self.assertEqual(cp.clean_char('o'), '0')


class FakeUI:
    """Plays prepared keys to a screen and keeps what it drew."""

    width, height = 80, 24

    def __init__(self, keys):
        self.keys = list(keys)
        self.frames = []

    def frame(self, title, hints, need=None):
        self.frames.append([])
        return True

    def put(self, y, x, text, style=None):
        self.frames[-1].append(text)

    def lines(self, y, lines, style=None, x=4):
        self.frames[-1].extend(lines)
        return y + len(lines)

    def key(self):
        return self.keys.pop(0)

    def busy(self, lines):
        self.frames.append(list(lines))


class ScreenTest(unittest.TestCase):

    def test_unknown_character_blocks_the_password(self):
        # Pasted alike into both fields, the character used to vanish from
        # both, so the code was made with a shorter password than typed.
        password = 'long enough password' + '\u0378'
        keys = list(password) + ['enter'] + list(password) + ['enter', 'esc']
        self.assertIsNone(cp.password_screen(FakeUI(keys), 't', True))
        keys = list(password) + ['enter', 'esc']
        self.assertIsNone(cp.password_screen(FakeUI(keys), 't', False))
        keys = list(password) + ['backspace', 'enter']
        self.assertEqual(cp.password_screen(FakeUI(keys), 't', False)[0],
                         password[:-1])

    def test_short_password_needs_a_second_enter(self):
        keys = list('short') + ['enter'] + list('short') + ['enter', 'esc']
        self.assertIsNone(cp.password_screen(FakeUI(keys), 't', True))
        keys = list('short') + ['enter'] + list('short') + ['enter', 'enter']
        self.assertEqual(cp.password_screen(FakeUI(keys), 't', True)[0],
                         'short')
        long = 'sixteen chars ok'
        keys = list(long) + ['enter'] + list(long) + ['enter']
        self.assertEqual(cp.password_screen(FakeUI(keys), 't', True)[0], long)

    def test_suggested_password(self):
        password = 'abandon ability able about above absent absorb'
        with mock.patch.object(cp, 'new_password', return_value=password):
            ui = FakeUI(['f3', 'enter'] + list(password) + ['enter'])
            self.assertEqual(cp.password_screen(ui, 't', True)[0], password)
        # Shown in the open, with the request to type it from the copy.
        self.assertIn(password, ui.frames[1])
        self.assertTrue(any('Repeat: this checks your copy' in text
                            for text in ui.frames[1]))
        # A changed first field is no longer the suggested password.
        with mock.patch.object(cp, 'new_password', return_value=password):
            ui = FakeUI(['f3', 'up', 'x', 'esc'])
            self.assertIsNone(cp.password_screen(ui, 't', True))
        self.assertFalse(any('Repeat: this checks' in text
                             for text in ui.frames[-1]))
        # Decryption takes no suggestion.
        ui = FakeUI(['f3', 'enter', 'esc'])
        self.assertIsNone(cp.password_screen(ui, 't', False))
        self.assertIn('Type a password first.', ui.frames[-1])

    def test_extra_words_are_refused(self):
        # A longer phrase pasted where fewer words were chosen used to give
        # a code of its first words, and the next letters could even change
        # the last word ("act" and "i" start "action").
        words = ['abandon'] * 11 + ['act', 'ivory']
        cells = [''] * 12
        ui = FakeUI(list(' '.join(words)) + ['enter', 'esc'])
        self.assertFalse(cp.enter_words(ui, cells))
        self.assertEqual(cells, words[:12])
        self.assertTrue(any('More than 12 words' in text
                            for text in ui.frames[-1]))
        # Editing the words takes the refusal back.
        cells = [''] * 12
        ui = FakeUI(list(' '.join(words)) + ['backspace', 't', 'enter'])
        self.assertTrue(cp.enter_words(ui, cells))
        self.assertEqual(cells, words[:12])
        # Exactly the chosen number of words, with numbers as in a list.
        cells = [''] * 12
        text = ' '.join(f'{i + 1}. {w}' for i, w in enumerate(words[:12]))
        self.assertTrue(cp.enter_words(FakeUI(list(text) + ['enter']),
                                       cells))
        self.assertEqual(cells, words[:12])

    def test_new_phrase(self):
        ui = FakeUI(['enter', 'n', 'esc', 'down', 'down', 'down', 'down',
                     'down', 'enter', 'esc', 'esc'])
        cp.generate_flow(ui)
        bip39 = [frame for frame in ui.frames
                 if '✓ BIP39 phrase: its checksum is valid.' in frame]
        self.assertEqual(len(bip39), 2)
        self.assertNotEqual(bip39[0], bip39[1])  # N made another phrase
        ton = [frame for frame in ui.frames
               if '✓ TON phrase: its checksum is valid.' in frame]
        self.assertEqual(len(ton), 1)
        words = [text for text in ton[0] if text in cp.INDEX]
        self.assertEqual(cp.phrase_kind(words), 'TON')

    def test_hidden_words(self):
        ui = FakeUI(['a', 'b', 'f2', 'esc'])
        self.assertFalse(cp.enter_words(ui, [''] * 12))
        shown, hidden = ui.frames[-2], ui.frames[-1]
        self.assertIn('ab', shown)
        self.assertTrue(any('abandon' in text for text in shown))
        self.assertNotIn('ab', hidden)
        self.assertIn('••', hidden)
        self.assertFalse(any('abandon' in text or 'ability' in text
                             for text in hidden))


class FakeScreen:
    """Hands out prepared key presses, like a curses window."""

    def __init__(self, keys):
        self.keys = list(keys)

    def refresh(self):
        pass

    def get_wch(self):
        return self.keys.pop(0)


class InputTest(unittest.TestCase):

    @unittest.skipIf(cp.curses is None, 'curses is not available')
    def test_key_keeps_invisible_characters(self):
        # Zero-width joiner and non-joiner, soft hyphen: not printable,
        # but part of what was typed.
        ui = cp.UI.__new__(cp.UI)
        ui.keys = {}
        for char in ('‍', '‌', '­', 'é', ' '):
            ui.scr = FakeScreen([char])
            self.assertEqual(ui.key(), char)

    @unittest.skipIf(cp.curses is None, 'curses is not available')
    def test_key_skips_control_characters(self):
        ui = cp.UI.__new__(cp.UI)
        ui.keys = {}
        ui.scr = FakeScreen(['\x01', '\x00', 'a'])
        self.assertEqual(ui.key(), 'a')

    def test_typed(self):
        for char in ('a', 'Ж', ' ', '‍', '🔑'):
            self.assertTrue(cp.typed(char), repr(char))
        for char in ('\x01', '\x1f', '\x7f', '\ud800'):
            self.assertFalse(cp.typed(char), repr(char))

    def test_unknown(self):
        self.assertTrue(cp.unknown('͸'))  # never assigned
        self.assertTrue(cp.unknown('\U000e0080'))
        for char in ('a', '‍', '🔑'):
            self.assertFalse(cp.unknown(char), repr(char))

    @unittest.skipUnless(hasattr(cp.locale, 'nl_langinfo'), 'no nl_langinfo')
    def test_utf8_locale(self):
        for codeset, good in (('UTF-8', True), ('utf8', True),
                              ('ANSI_X3.4-1968', False), ('KOI8-R', False),
                              ('nonsense', False)):
            with mock.patch.object(cp.locale, 'nl_langinfo',
                                   return_value=codeset):
                self.assertEqual(cp.utf8_locale(), good, codeset)


def byte_aligned(text, version):
    """True if the QR data ends exactly on a byte after the terminator."""
    length = len(cp._qr_bits(text, version))
    length += min(4, cp._qr_capacity(version) * 8 - length)
    return length % 8 == 0


class QrTest(unittest.TestCase):

    @unittest.skipIf(segno is None, 'segno is not installed')
    def test_matches_segno(self):
        samples = ['A', '01', 'HELLO WORLD', 'Z' * 150, '9' * 395]
        samples += ['-'.join(cp.code_lines(
            cp.encrypt(random_phrase(n), 'pw', FAST)))
            for n in cp.WORD_COUNTS]
        for text in samples:
            for mask in range(8):
                mine = cp.qr_matrix(text, mask)
                version = (len(mine) - 17) // 4
                if byte_aligned(text, version):
                    # segno then adds a whole zero byte of padding, while
                    # ISO 18004 adds none: see test_padding.
                    continue
                ref = segno.make_qr(text, error='l', mask=mask,
                                    version=version, mode='alphanumeric',
                                    boost_error=False)
                self.assertEqual(ref.version, version)
                ref_rows = [[bool(x) for x in row] for row in ref.matrix]
                self.assertEqual(mine, ref_rows, (text, mask))

    def test_padding(self):
        # 119 characters: 668 data bits plus a 4-bit terminator make exactly
        # 84 bytes, so the pad codewords follow at once.
        text = 'A' * 119
        self.assertTrue(byte_aligned(text, 5))
        codewords = cp._qr_codewords(text, 5)
        self.assertEqual(codewords[84:88], [0xEC, 0x11, 0xEC, 0x11])

    def test_code_versions(self):
        # Fits an 80x24 terminal: at most version 5 (37 modules).
        for count in cp.WORD_COUNTS:
            code = cp.encrypt(random_phrase(count), 'pw', FAST)
            text = '-'.join(cp.code_lines(code))
            self.assertLessEqual(len(cp.qr_matrix(text)), 37)


if __name__ == '__main__':
    unittest.main()
