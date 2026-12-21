"""XChaCha20-Poly1305 in plain Python, for this classroom game only.

The tests check it against the examples printed in draft-irtf-cfrg-xchacha-03 and against
libsodium. It is slow, and nothing protects it against timing measurements. A real program
should use a maintained library such as libsodium.
"""

import hmac
import struct

_CONSTANTS = struct.unpack("<4I", b"expand 32-byte k")
_QUARTERS = (
    (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
    (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
)


def _rounds(state):
    """The 20 ChaCha rounds on 16 words (RFC 8439, section 2.3)."""
    x, mask = list(state), 0xFFFFFFFF
    for _ in range(10):
        for i, j, k, m in _QUARTERS:
            a, b, c, d = x[i], x[j], x[k], x[m]
            a = (a + b) & mask
            d ^= a
            d = (d << 16 | d >> 16) & mask
            c = (c + d) & mask
            b ^= c
            b = (b << 12 | b >> 20) & mask
            a = (a + b) & mask
            d ^= a
            d = (d << 8 | d >> 24) & mask
            c = (c + d) & mask
            b ^= c
            b = (b << 7 | b >> 25) & mask
            x[i], x[j], x[k], x[m] = a, b, c, d
    return x


def hchacha20(key, nonce):
    """Make a new 32-byte key from a key and the first 16 bytes of a long nonce."""
    x = _rounds(_CONSTANTS + struct.unpack("<8I4I", key + nonce))
    return struct.pack("<8I", *x[:4], *x[12:])


def _block(key, counter, nonce):
    state = _CONSTANTS + struct.unpack("<8I", key) + (counter,) + struct.unpack("<3I", nonce)
    return struct.pack("<16I", *((word + start) & 0xFFFFFFFF for word, start in zip(_rounds(state), state)))


def _encrypt(key, nonce, data):
    """XOR the data with the key stream. Doing it twice gives the data back."""
    stream = b"".join(_block(key, 1 + i, nonce) for i in range((len(data) + 63) // 64))
    return bytes(a ^ b for a, b in zip(data, stream))


def _poly1305(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    total = 0
    for i in range(0, len(message), 16):
        total = (total + int.from_bytes(message[i:i + 16] + b"\x01", "little")) * r % (2**130 - 5)
    return ((total + int.from_bytes(key[16:], "little")) % 2**128).to_bytes(16, "little")


def _tag(key, nonce, aad, encrypted):
    def pad(data):
        return data + bytes(-len(data) % 16)

    message = pad(aad) + pad(encrypted) + struct.pack("<QQ", len(aad), len(encrypted))
    return _poly1305(_block(key, 0, nonce)[:32], message)


def _split_nonce(key, nonce):
    if len(key) != 32 or len(nonce) != 24:
        raise ValueError("the key needs 32 bytes and the nonce 24 bytes")
    return hchacha20(key, nonce[:16]), bytes(4) + nonce[16:]


def seal(key, nonce, plaintext, aad=b""):
    """Encrypt the plaintext and add a 16-byte tag."""
    key, nonce = _split_nonce(key, nonce)
    encrypted = _encrypt(key, nonce, plaintext)
    return encrypted + _tag(key, nonce, aad, encrypted)


def unseal(key, nonce, sealed, aad=b""):
    """Check the tag first. Return the plaintext, or raise ValueError when the tag is wrong."""
    key, nonce = _split_nonce(key, nonce)
    encrypted, tag = sealed[:-16], sealed[-16:]
    if len(tag) != 16 or not hmac.compare_digest(tag, _tag(key, nonce, aad, encrypted)):
        raise ValueError("the tag is wrong")
    return _encrypt(key, nonce, encrypted)
