from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Iterable


# -----------------------------
# AES block cipher primitives
# -----------------------------
SBOX = [
    0x63,
    0x7C,
    0x77,
    0x7B,
    0xF2,
    0x6B,
    0x6F,
    0xC5,
    0x30,
    0x01,
    0x67,
    0x2B,
    0xFE,
    0xD7,
    0xAB,
    0x76,
    0xCA,
    0x82,
    0xC9,
    0x7D,
    0xFA,
    0x59,
    0x47,
    0xF0,
    0xAD,
    0xD4,
    0xA2,
    0xAF,
    0x9C,
    0xA4,
    0x72,
    0xC0,
    0xB7,
    0xFD,
    0x93,
    0x26,
    0x36,
    0x3F,
    0xF7,
    0xCC,
    0x34,
    0xA5,
    0xE5,
    0xF1,
    0x71,
    0xD8,
    0x31,
    0x15,
    0x04,
    0xC7,
    0x23,
    0xC3,
    0x18,
    0x96,
    0x05,
    0x9A,
    0x07,
    0x12,
    0x80,
    0xE2,
    0xEB,
    0x27,
    0xB2,
    0x75,
    0x09,
    0x83,
    0x2C,
    0x1A,
    0x1B,
    0x6E,
    0x5A,
    0xA0,
    0x52,
    0x3B,
    0xD6,
    0xB3,
    0x29,
    0xE3,
    0x2F,
    0x84,
    0x53,
    0xD1,
    0x00,
    0xED,
    0x20,
    0xFC,
    0xB1,
    0x5B,
    0x6A,
    0xCB,
    0xBE,
    0x39,
    0x4A,
    0x4C,
    0x58,
    0xCF,
    0xD0,
    0xEF,
    0xAA,
    0xFB,
    0x43,
    0x4D,
    0x33,
    0x85,
    0x45,
    0xF9,
    0x02,
    0x7F,
    0x50,
    0x3C,
    0x9F,
    0xA8,
    0x51,
    0xA3,
    0x40,
    0x8F,
    0x92,
    0x9D,
    0x38,
    0xF5,
    0xBC,
    0xB6,
    0xDA,
    0x21,
    0x10,
    0xFF,
    0xF3,
    0xD2,
    0xCD,
    0x0C,
    0x13,
    0xEC,
    0x5F,
    0x97,
    0x44,
    0x17,
    0xC4,
    0xA7,
    0x7E,
    0x3D,
    0x64,
    0x5D,
    0x19,
    0x73,
    0x60,
    0x81,
    0x4F,
    0xDC,
    0x22,
    0x2A,
    0x90,
    0x88,
    0x46,
    0xEE,
    0xB8,
    0x14,
    0xDE,
    0x5E,
    0x0B,
    0xDB,
    0xE0,
    0x32,
    0x3A,
    0x0A,
    0x49,
    0x06,
    0x24,
    0x5C,
    0xC2,
    0xD3,
    0xAC,
    0x62,
    0x91,
    0x95,
    0xE4,
    0x79,
    0xE7,
    0xC8,
    0x37,
    0x6D,
    0x8D,
    0xD5,
    0x4E,
    0xA9,
    0x6C,
    0x56,
    0xF4,
    0xEA,
    0x65,
    0x7A,
    0xAE,
    0x08,
    0xBA,
    0x78,
    0x25,
    0x2E,
    0x1C,
    0xA6,
    0xB4,
    0xC6,
    0xE8,
    0xDD,
    0x74,
    0x1F,
    0x4B,
    0xBD,
    0x8B,
    0x8A,
    0x70,
    0x3E,
    0xB5,
    0x66,
    0x48,
    0x03,
    0xF6,
    0x0E,
    0x61,
    0x35,
    0x57,
    0xB9,
    0x86,
    0xC1,
    0x1D,
    0x9E,
    0xE1,
    0xF8,
    0x98,
    0x11,
    0x69,
    0xD9,
    0x8E,
    0x94,
    0x9B,
    0x1E,
    0x87,
    0xE9,
    0xCE,
    0x55,
    0x28,
    0xDF,
    0x8C,
    0xA1,
    0x89,
    0x0D,
    0xBF,
    0xE6,
    0x42,
    0x68,
    0x41,
    0x99,
    0x2D,
    0x0F,
    0xB0,
    0x54,
    0xBB,
    0x16,
]

RCON = [
    0x01000000,
    0x02000000,
    0x04000000,
    0x08000000,
    0x10000000,
    0x20000000,
    0x40000000,
    0x80000000,
    0x1B000000,
    0x36000000,
]


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1) & 0xFF


def _mix_single_column(column: list[int]) -> list[int]:
    t = column[0] ^ column[1] ^ column[2] ^ column[3]
    return [
        column[0] ^ t ^ _xtime(column[0] ^ column[1]),
        column[1] ^ t ^ _xtime(column[1] ^ column[2]),
        column[2] ^ t ^ _xtime(column[2] ^ column[3]),
        column[3] ^ t ^ _xtime(column[3] ^ column[0]),
    ]


def _sub_word(word: int) -> int:
    return (
        (SBOX[(word >> 24) & 0xFF] << 24)
        | (SBOX[(word >> 16) & 0xFF] << 16)
        | (SBOX[(word >> 8) & 0xFF] << 8)
        | SBOX[word & 0xFF]
    )


def _rot_word(word: int) -> int:
    return ((word << 8) & 0xFFFFFFFF) | (word >> 24)


def expand_key(key: bytes) -> list[int]:
    if len(key) not in (16, 32):
        raise ValueError("AES key must be 128 or 256 bits long")
    nk = len(key) // 4
    nb = 4
    nr = {4: 10, 8: 14}[nk]
    words = [int.from_bytes(key[i : i + 4], "big") for i in range(0, len(key), 4)]
    for i in range(nk, nb * (nr + 1)):
        temp = words[i - 1]
        if i % nk == 0:
            temp = _sub_word(_rot_word(temp)) ^ RCON[(i // nk) - 1]
        elif nk > 6 and i % nk == 4:
            temp = _sub_word(temp)
        words.append(words[i - nk] ^ temp)
    return words


def _add_round_key(state: list[int], round_key: list[int]) -> None:
    for i in range(16):
        state[i] ^= round_key[i]


def _sub_bytes(state: list[int]) -> None:
    for i in range(16):
        state[i] = SBOX[state[i]]


def _shift_rows(state: list[int]) -> None:
    state[1], state[5], state[9], state[13] = (
        state[5],
        state[9],
        state[13],
        state[1],
    )
    state[2], state[6], state[10], state[14] = (
        state[10],
        state[14],
        state[2],
        state[6],
    )
    state[3], state[7], state[11], state[15] = (
        state[15],
        state[3],
        state[7],
        state[11],
    )


def _mix_columns(state: list[int]) -> None:
    for c in range(4):
        column = [state[r * 4 + c] for r in range(4)]
        mixed = _mix_single_column(column)
        for r in range(4):
            state[r * 4 + c] = mixed[r]


def aes_encrypt_block(block: bytes, round_keys: list[int]) -> bytes:
    state = list(block)
    nb = 4
    nr = len(round_keys) // nb - 1

    _add_round_key(state, _words_to_block(round_keys[:nb]))
    for rnd in range(1, nr):
        _sub_bytes(state)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, _words_to_block(round_keys[rnd * nb : (rnd + 1) * nb]))
    _sub_bytes(state)
    _shift_rows(state)
    _add_round_key(state, _words_to_block(round_keys[nr * nb : (nr + 1) * nb]))
    return bytes(state)


def _words_to_block(words: Iterable[int]) -> list[int]:
    block = []
    for word in words:
        block.extend(
            [(word >> 24) & 0xFF, (word >> 16) & 0xFF, (word >> 8) & 0xFF, word & 0xFF]
        )
    return block


def inc32(counter_block: bytes) -> bytes:
    return counter_block[:12] + (
        (int.from_bytes(counter_block[12:], "big") + 1) & 0xFFFFFFFF
    ).to_bytes(4, "big")


def gf_mult(x: int, y: int) -> int:
    r = 0
    v = x
    for i in range(128):
        if (y >> (127 - i)) & 1:
            r ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return r


def ghash(h: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    if aad is None:
        aad = b""
    if ciphertext is None:
        ciphertext = b""
    h_int = int.from_bytes(h, "big")
    y = 0
    for data in _pad16(aad) + _pad16(ciphertext):
        y ^= int.from_bytes(data, "big")
        y = gf_mult(y, h_int)
    length_block = (len(aad) * 8 << 64) | (len(ciphertext) * 8)
    y ^= length_block
    y = gf_mult(y, h_int)
    return y.to_bytes(16, "big")


def _pad16(data: bytes) -> list[bytes]:
    if not data:
        return []
    blocks = []
    for i in range(0, len(data), 16):
        block = data[i : i + 16]
        if len(block) < 16:
            block += b"\x00" * (16 - len(block))
        blocks.append(block)
    return blocks


def _iter_blocks(data: bytes, size: int) -> Iterable[bytes]:
    for i in range(0, len(data), size):
        yield data[i : i + size]


# -----------------------------
# ChaCha20 / Poly1305
# -----------------------------
def _rotate(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] ^= state[a]
    state[d] = _rotate(state[d], 16)

    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] ^= state[c]
    state[b] = _rotate(state[b], 12)

    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] ^= state[a]
    state[d] = _rotate(state[d], 8)

    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] ^= state[c]
    state[b] = _rotate(state[b], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    constants = b"expand 32-byte k"
    state = [
        int.from_bytes(constants[i : i + 4], "little") for i in range(0, 16, 4)
    ] + [int.from_bytes(key[i : i + 4], "little") for i in range(0, 32, 4)]
    state.append(counter & 0xFFFFFFFF)
    state.extend(int.from_bytes(nonce[i : i + 4], "little") for i in range(0, 12, 4))

    working = state.copy()
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    result = []
    for i in range(16):
        result.append((working[i] + state[i]) & 0xFFFFFFFF)
    return b"".join(x.to_bytes(4, "little") for x in result)


def chacha20_encrypt(
    key: bytes, nonce: bytes, plaintext: bytes, counter: int = 1
) -> bytes:
    ciphertext = bytearray()
    for block_index in range(0, len(plaintext), 64):
        block = plaintext[block_index : block_index + 64]
        keystream = chacha20_block(key, counter, nonce)
        counter = (counter + 1) & 0xFFFFFFFF
        ciphertext.extend(bytes(a ^ b for a, b in zip(block, keystream)))
    return bytes(ciphertext)


def poly1305_tag(key: bytes, data: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little")
    s = int.from_bytes(key[16:], "little")
    r &= 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    p = (1 << 130) - 5
    acc = 0
    offset = 0
    while offset + 16 <= len(data):
        block = data[offset : offset + 16]
        offset += 16
        n = int.from_bytes(block + b"\x01", "little")
        acc = (acc + n) % p
        acc = (acc * r) % p
    if offset < len(data):
        block = data[offset:]
        block += b"\x01"
        block += b"\x00" * (16 - len(block))
        n = int.from_bytes(block, "little")
        acc = (acc + n) % p
        acc = (acc * r) % p
    tag = (acc + s) % (1 << 128)
    return tag.to_bytes(16, "little")


def poly1305_aead_mac(aad: bytes, ciphertext: bytes, key: bytes) -> bytes:
    if aad is None:
        aad = b""
    if ciphertext is None:
        ciphertext = b""

    def pad16(buf: bytes) -> bytes:
        if len(buf) % 16 == 0:
            return buf
        return buf + b"\x00" * (16 - len(buf) % 16)

    mac_data = b"".join(
        [
            pad16(aad),
            pad16(ciphertext),
            (len(aad)).to_bytes(8, "little"),
            (len(ciphertext)).to_bytes(8, "little"),
        ]
    )
    return poly1305_tag(key, mac_data)


# -----------------------------
# AEAD class wrappers
# -----------------------------
@dataclass
class AESGCM:
    key: bytes

    def __post_init__(self) -> None:
        self.round_keys = expand_key(self.key)
        self.hash_subkey = aes_encrypt_block(b"\x00" * 16, self.round_keys)

    def _ctr_crypt(self, nonce: bytes, data: bytes) -> bytes:
        if len(nonce) != 12:
            raise ValueError("GCM nonce must be 96 bits")
        j0 = nonce + b"\x00\x00\x00\x01"
        counter = inc32(j0)
        out = bytearray()
        for block in _iter_blocks(data, 16):
            keystream = aes_encrypt_block(counter, self.round_keys)
            counter = inc32(counter)
            block_bytes = bytes(block)
            out.extend(
                bytes(a ^ b for a, b in zip(block_bytes, keystream[: len(block_bytes)]))
            )
        return bytes(out)

    def _compute_tag(self, nonce: bytes, aad: bytes | None, ciphertext: bytes) -> bytes:
        j0 = nonce + b"\x00\x00\x00\x01"
        s = ghash(self.hash_subkey, aad or b"", ciphertext)
        tag_block = aes_encrypt_block(j0, self.round_keys)
        return (int.from_bytes(tag_block, "big") ^ int.from_bytes(s, "big")).to_bytes(
            16, "big"
        )

    def encrypt(
        self, nonce: bytes, data: bytes, associated_data: bytes | None
    ) -> bytes:
        ciphertext = self._ctr_crypt(nonce, data)
        tag = self._compute_tag(nonce, associated_data, ciphertext)
        return ciphertext + tag

    def decrypt(
        self, nonce: bytes, data: bytes, associated_data: bytes | None
    ) -> bytes:
        if len(data) < 16:
            raise ValueError("Ciphertext too short")
        ciphertext, tag = data[:-16], data[-16:]
        expected = self._compute_tag(nonce, associated_data, ciphertext)
        if not secrets.compare_digest(tag, expected):
            raise ValueError("Invalid authentication tag")
        return self._ctr_crypt(nonce, ciphertext)


@dataclass
class ChaCha20Poly1305:
    key: bytes

    def encrypt(
        self, nonce: bytes, data: bytes, associated_data: bytes | None
    ) -> bytes:
        if len(nonce) != 12:
            raise ValueError("Nonce must be 96 bits")
        poly_key = chacha20_block(self.key, 0, nonce)[:32]
        ciphertext = chacha20_encrypt(self.key, nonce, data, counter=1)
        tag = poly1305_aead_mac(associated_data or b"", ciphertext, poly_key)
        return ciphertext + tag

    def decrypt(
        self, nonce: bytes, data: bytes, associated_data: bytes | None
    ) -> bytes:
        if len(data) < 16:
            raise ValueError("Ciphertext too short")
        poly_key = chacha20_block(self.key, 0, nonce)[:32]
        ciphertext, tag = data[:-16], data[-16:]
        expected_tag = poly1305_aead_mac(associated_data or b"", ciphertext, poly_key)
        if not secrets.compare_digest(tag, expected_tag):
            raise ValueError("Invalid authentication tag")
        return chacha20_encrypt(self.key, nonce, ciphertext, counter=1)
