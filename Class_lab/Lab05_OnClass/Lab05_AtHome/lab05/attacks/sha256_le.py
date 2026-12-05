"""Task C3: Pure-Python FIPS 180-4 SHA-256 supporting custom IV/state and length extension."""

from __future__ import annotations

import hashlib
import os
import struct
from typing import Sequence, Union

IV: tuple[int, ...] = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

K: tuple[int, ...] = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

MASK32 = 0xFFFFFFFF


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def compress(state: Sequence[int], block: bytes) -> tuple[int, ...]:
    """Perform one FIPS 180-4 SHA-256 compression step on a 64-byte block."""
    if len(state) != 8:
        raise ValueError("state must contain exactly 8 32-bit words")
    if len(block) != 64:
        raise ValueError("block must be exactly 64 bytes")

    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK32)

    a, b, c, d, e, f, g, h = (word & MASK32 for word in state)

    for i in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ ((~e) & g)
        temp1 = (h + S1 + ch + K[i] + w[i]) & MASK32
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (S0 + maj) & MASK32

        h = g
        g = f
        f = e
        e = (d + temp1) & MASK32
        d = c
        c = b
        b = a
        a = (temp1 + temp2) & MASK32

    return (
        (state[0] + a) & MASK32,
        (state[1] + b) & MASK32,
        (state[2] + c) & MASK32,
        (state[3] + d) & MASK32,
        (state[4] + e) & MASK32,
        (state[5] + f) & MASK32,
        (state[6] + g) & MASK32,
        (state[7] + h) & MASK32,
    )


def padding(msg_len: int) -> bytes:
    """Return FIPS 180-4 SHA-256 padding bytes for a message of byte length `msg_len`."""
    if msg_len < 0:
        raise ValueError("msg_len must be non-negative")
    zero_pad_len = (56 - (msg_len + 1) % 64) % 64
    return b"\x80" + (b"\x00" * zero_pad_len) + struct.pack(">Q", msg_len * 8)


def state_from_digest(digest: Union[bytes, str]) -> tuple[int, ...]:
    """Decode a 32-byte digest or 64-char hex string into 8 big-endian 32-bit words."""
    raw = bytes.fromhex(digest) if isinstance(digest, str) else digest
    if len(raw) != 32:
        raise ValueError("SHA-256 digest must be 32 bytes (64 hex chars)")
    return struct.unpack(">8I", raw)


def sha256(
    data: bytes,
    iv: Sequence[int] | None = None,
    total_len: int | None = None,
) -> bytes:
    """Compute SHA-256 over `data` with optional custom IV and total message length."""
    state = tuple(iv) if iv is not None else IV
    msg_len = len(data) if total_len is None else total_len
    padded = data + padding(msg_len)
    if len(padded) % 64 != 0:
        raise ValueError("Padded data length is not a multiple of 64 bytes")

    for offset in range(0, len(padded), 64):
        state = compress(state, padded[offset : offset + 64])

    return struct.pack(">8I", *state)


def extend(
    orig_digest: Union[bytes, str],
    orig_len: int,
    append_data: bytes,
) -> tuple[bytes, bytes]:
    """
    Perform a SHA-256 length extension attack.

    Returns (forged_suffix, forged_digest), where:
      forged_suffix = padding(orig_len) + append_data
      forged_digest == sha256(orig_message + forged_suffix)
    provided len(orig_message) == orig_len and sha256(orig_message) == orig_digest.
    """
    glue_pad = padding(orig_len)
    new_total_len = orig_len + len(glue_pad) + len(append_data)
    forged_digest = sha256(
        append_data,
        iv=state_from_digest(orig_digest),
        total_len=new_total_len,
    )
    return glue_pad + append_data, forged_digest


def _self_test() -> None:
    print("Testing pure-Python FIPS 180-4 SHA-256 against hashlib...")
    test_lengths = [0, 1, 3, 55, 56, 63, 64, 65, 119, 120, 128, 1000]
    for n in test_lengths:
        msg = os.urandom(n)
        assert sha256(msg) == hashlib.sha256(msg).digest(), f"Mismatch at len={n}"
    assert sha256(b"abc") == hashlib.sha256(b"abc").digest()
    print(f"  [PASS] All {len(test_lengths) + 1} SHA-256 test vectors match hashlib.")

    print("Testing length extension primitive...")
    secret = os.urandom(24)
    orig = b"user=alice&role=user"
    append = b"&role=admin"
    orig_mac = hashlib.sha256(secret + orig).digest()
    forged_suffix, forged_mac = extend(orig_mac, len(secret) + len(orig), append)
    expected_mac = hashlib.sha256(secret + orig + forged_suffix).digest()
    assert forged_mac == expected_mac
    print("  [PASS] extend() matches hashlib.sha256(secret || orig || glue || append).")


if __name__ == "__main__":
    _self_test()
