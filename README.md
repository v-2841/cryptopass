# cryptopass

cryptopass is an Android app that encrypts a crypto wallet seed phrase
(BIP39 or TON) with a password into a short code that you can write down on
paper. The code and the password together bring the phrase back: in the app,
in the cryptopass script on a computer, or with about 30 lines of Python.

- **Offline by design.** The app has no internet permission, so Android does
  not let it open a network connection. It writes nothing to disk.
- **Expensive to guess.** The key comes from the password through scrypt
  with up to 1 GiB of memory, so every password guess costs a lot. A wrong
  password is always detected.
- **Small and open.** No libraries, only the Android framework, Kotlin and a
  small C file. The code format is described below, and the same codes work
  in the [script for computers](#the-script-for-computers).
- **Can make a new phrase and a password.** The app creates a new BIP39 or
  TON seed phrase with the phone's random number generator, ready to
  encrypt, and suggests a password of 6 random words.

## Install

The app needs Android 14 or newer.

**With [F-Droid](https://f-droid.org)**, which also brings the updates: open
this link on the phone, or add it in F-Droid's settings (Repositories, then
+):

```
https://v-2841.github.io/cryptopass/repo?fingerprint=D22B947B42957D179EA158C73265EB9D77C5FB5AE43F15132DB0698E259E026B
```

The fingerprint makes F-Droid check that the repository is signed with the
project's key.

**As an APK** from the
[releases page](https://github.com/v-2841/cryptopass/releases). Before you
install it, you can check that the project's key signed it:

```sh
apksigner verify --print-certs cryptopass-1.2.1.apk
```

The certificate SHA-256 digest must be
`765478e92caa19a2dc4c770f1ca7cd4523afcf3b943530f7ddb12ee224cc412c`.

Both ways give the same APK, built and signed by GitHub Actions, so the app
can move from one to the other without being reinstalled.

## How to use the app

**Encrypt a seed phrase**

1. Choose the number of words: 12, 15, 18, 21 or 24.
2. Type the words on the app's keyboard. Letters that lead to no BIP39 word
   are dimmed, so a word cannot be mistyped. Three or four letters are
   usually enough: **Next** takes the word once only one fits, or tap a
   suggestion. **Hide** turns the words into dots. When all words are in,
   the app checks the phrase's checksum and names its format, BIP39 or TON.
   A phrase that passes neither can still be encrypted after a warning.
3. Enter the password twice and choose a protection level. Any character
   works. A password shorter than 16 characters takes a second tap, but
   length is no proof of strength. **Suggest a password** puts 6 random
   words into the first field: write them down, then type them from your
   paper into the second field, which checks your copy.
4. Write the code down. **Check my copy** lets you type it back from your
   paper; **QR code** shows it for another device. The screen stays on while
   the code is shown.

**Decrypt a code**: type the code on the code keyboard, which has only the
32 characters codes use. If there is a typo, the app usually shows where it
is and fixes it with one tap. Then enter the password and show the words.

**Create a new seed phrase**: choose BIP39 with 12 to 24 words, or TON with
24 words, then encrypt it straight away. Leaving the app erases a phrase
that is not encrypted yet; to move it to a wallet later, decrypt the code.

## Security

- **The password is the only protection.** Anyone who gets the code can try
  passwords offline for as long as they like. scrypt makes each guess
  expensive, but a short or common password will still be found. The
  suggested password, 6 random words of the BIP39 list, has 66 bits of
  randomness, which scrypt puts out of reach; a password made up by hand is
  usually far weaker. The app cannot judge how strong your own password is,
  so it does not try. A seed phrase never has 6 words, but label the
  password on paper all the same, so that nobody mistakes it for the
  phrase.
- **A forgotten password cannot be recovered.** Nobody, including the author,
  can decrypt a code without its password.
- **Store the code and the password in different places.** Write
  "cryptopass" and `github.com/v-2841/cryptopass` next to the code, so that
  you or your heirs know how to decrypt it.
- **What the app does.** No internet permission, no files, no backups.
  Screenshots, screen recording and the picture in Recents are blocked.
  Overlays of other apps are hidden while the app is on screen, and
  accessibility services see nothing of it, except accessibility tools such
  as screen readers. Autofill, the clipboard and the undo history are off in
  the password field. Everything typed is erased as soon as the app leaves
  the screen or the screen turns off.
- **What it cannot do.** The password is typed on the system keyboard, so
  any character works, and the keyboard app sees it: use a keyboard you
  trust. Android's text system and the keyboard keep copies of what was
  typed that the app cannot erase. Turn on airplane mode before typing a
  real seed phrase, and use a phone you trust.

## The script for computers

`cryptopass.py` does the same in a terminal: encrypt, decrypt, check a
written copy, show a QR code, create a new seed phrase and suggest a
password. It is one Python file with no dependencies. Its codes and the
app's are the same.

On Linux and macOS (Python 3.8 or newer), download it, look through it and
run it:

```sh
curl -fsSLO https://raw.githubusercontent.com/v-2841/cryptopass/main/cryptopass.py
less cryptopass.py
python3 cryptopass.py
```

On Windows, or with the macOS system Python (which is built without scrypt),
use [uv](https://docs.astral.sh/uv/): `uv run cryptopass.py`. WSL also
works. The terminal needs a UTF-8 locale, the usual default: with
`LC_ALL=C` the script does not start, because it could not read every
character of a password.

In the script, **Esc** goes back and **Ctrl+C** quits. While typing words,
**Enter** takes the highlighted suggestion, **Space** takes a word typed in
full or the only match, **← →** move between words and **F2** hides them;
a whole phrase can be pasted, and a phrase longer than the chosen length is
refused. On the password screen **F3** suggests a password. On the code
screen, case, dashes and spaces do not matter, and the letters O, I and L
count as 0 and 1.

Run it offline, on a computer you trust, for the most protection from a live
system such as [Tails](https://tails.net). Python cannot erase secrets from
memory, and some terminals keep what was on the screen: close the terminal
after you decrypt a phrase.

## Format

A code for a 12-word phrase looks like this:

```
0461-6PA8-JPRZ-TRXF
2J29-RVE4-KWND-FZZK
JSF4-5DB2-B8CE-F8G2
W1YX-920E-3K78-MXWV
4YX7-FNP1-KG10
```

A code has 76 to 104 characters, depending on the number of words. It is
[Crockford's base32](https://www.crockford.com/base32.html) (`0-9 A-Z`
without I, L, O and U) of the following bytes:

| Bytes     | Content                                                   |
|-----------|-----------------------------------------------------------|
| 1         | format version, `1`                                       |
| 1         | number of words `n`: 12, 15, 18, 21 or 24                 |
| 1         | scrypt cost `log2(N)`, with `r = 8` and `p = 1`           |
| 16        | random salt                                               |
| ⌈11n/8⌉   | encrypted word indices                                    |
| 8         | authentication tag                                        |
| 3         | checksum: the first 3 bytes of SHA-256 of all bytes above |

Bits are written most significant first. The code is padded with zero bits
to a whole number of 4-character groups.

Encryption works like this, with `L = ⌈11n/8⌉`:

1. `key = scrypt(password, salt, N, r = 8, p = 1, length = L + 32)`. The
   password is normalized to Unicode NFKC and encoded as UTF-8.
2. The index of each word in the BIP39 English list (0 to 2047) takes
   11 bits. The indices are packed into `L` bytes and XORed with the first
   `L` bytes of the key. The salt is new every time, so the same key stream
   is never used twice.
3. `tag` is the first 8 bytes of
   `HMAC-SHA256(key[L:], version ‖ n ‖ log2(N) ‖ salt ‖ ciphertext)`.

The checksum only catches typos. The tag separates a wrong password from
the right one. Everything is built from standard primitives: scrypt
([RFC 7914](https://www.rfc-editor.org/rfc/rfc7914)), HMAC-SHA256 and
SHA-256.

The protection levels are Standard (`N = 2^18`, 256 MiB of memory), Strong
(`N = 2^19`, 512 MiB, the default) and Paranoid (`N = 2^20`, 1 GiB).

### Decrypting without cryptopass

You need Python 3 and the BIP39 English word list,
[english.txt](https://github.com/bitcoin/bips/blob/ce1862ac6bcffa1dd20aad858380e51e66e949ea/bip-0039/english.txt).
The list has not changed since 2014, and the same list is built into the
app and the script. The script below checks the file's SHA-256, so a wrong
or damaged list cannot give you wrong words, and it stops at a typo or a
wrong password instead of printing words.

```python
import getpass
import hashlib
import hmac
import sys
import unicodedata

code = input('Code: ')
password = getpass.getpass('Password: ')
wordlist = open('english.txt', 'rb').read().replace(b'\r\n', b'\n')
if hashlib.sha256(wordlist).hexdigest() != (
        '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda'):
    sys.exit('This is not the BIP39 English word list.')
words = wordlist.decode().split()

alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
code = code.upper().replace('-', '').replace(' ', '')
code = code.replace('O', '0').replace('I', '1').replace('L', '1')
value = 0
for char in code:
    value = value * 32 + alphabet.index(char)
bits = 5 * len(code)
raw = (value >> bits % 8).to_bytes(bits // 8, 'big')
n, log_n = raw[1], raw[2]
size = (11 * n + 7) // 8
payload, check = raw[:27 + size], raw[27 + size:30 + size]
if hashlib.sha256(payload).digest()[:3] != check:
    sys.exit('The code has a typo.')
salt, cipher, tag = payload[3:19], payload[19:19 + size], payload[19 + size:]
secret = unicodedata.normalize('NFKC', password).encode()
key = hashlib.scrypt(secret, salt=salt, n=2 ** log_n, r=8, p=1,
                     maxmem=2 ** 31 - 1, dklen=size + 32)
mac = hmac.new(key[size:], payload[:19 + size], 'sha256').digest()[:8]
if not hmac.compare_digest(mac, tag):
    sys.exit('Wrong password.')
plain = int.from_bytes(bytes(a ^ b for a, b in zip(cipher, key)), 'big')
plain >>= 8 * size - 11 * n
print(' '.join(words[(plain >> 11 * (n - 1 - i)) & 2047] for i in range(n)))
```

## Development

The app is in [`android/`](android). Building it needs JDK 21, Gradle 9, the
Android SDK (platform 37) and the NDK r30; without the release key the APK
is built unsigned:

```sh
cd android
gradle testDebugUnitTest assembleRelease
```

The app is a separate implementation of the format, written from scratch.
Its unit tests run on the computer, load the same C code built for it, and
check the app against vectors that `cryptopass.py` itself produces. After a
change in the script, write them again with
`python3 android/tools/make_vectors.py`.

The script's tests:

```sh
python3 -m unittest -v
```

One of them compares the built-in QR encoder with the
[segno](https://pypi.org/project/segno/) library and is skipped when segno
is not installed.

GitHub Actions runs all tests on every push to `main`, one run at a time.
Gradle builds the APK unsigned, and a separate job on a fresh machine signs
it with apksigner, so neither the build nor the tests ever see the key.
When the app's version is new, the workflow publishes the signed APK as a
release, then rebuilds the F-Droid repository from the APKs of all releases
and publishes it on GitHub Pages. A published APK must carry the release
key's certificate, and the repository index must be signed with the
repository key; the workflow checks both.

## License

[MIT](LICENSE) © 2026 Vitaliy Pavlov
