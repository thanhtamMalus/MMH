"""Verification against Python hashlib and 100,000-message throughput benchmark."""

from __future__ import annotations

import hashlib
import tempfile
import time
from pathlib import Path

import hash_wrapper


FIXED_ALGORITHMS = [
    ("MD5", "md5"),
    ("SHA1", "sha1"),
    ("SHA224", "sha224"),
    ("SHA256", "sha256"),
    ("SHA384", "sha384"),
    ("SHA512", "sha512"),
    ("SHA512-256", "sha512_256"),
    ("SHA3-224", "sha3_224"),
    ("SHA3-256", "sha3_256"),
    ("SHA3-384", "sha3_384"),
    ("SHA3-512", "sha3_512"),
]

XOF_ALGORITHMS = [
    ("SHAKE128", "shake_128", [16, 32, 64]),
    ("SHAKE256", "shake_256", [32, 64, 128]),
]

TEST_PAYLOADS = [
    b"",
    b"abc",
    b"Hello, OpenSSL 3 EVP and Python ctypes!",
    b"\x00\x01\x02\xfe\xffembedded-nul\x00bytes",
    bytes((i * 37 + 11) & 0xFF for i in range(150_000)),
]


def verify_correctness() -> None:
    print(f"Native OpenSSL version: {hash_wrapper.openssl_version()}")
    print("Verifying correctness against Python hashlib...")

    for native_alg, py_alg in FIXED_ALGORITHMS:
        for payload in TEST_PAYLOADS:
            expected = hashlib.new(py_alg, payload).digest()
            got_oneshot = hash_wrapper.digest(native_alg, payload)
            assert got_oneshot == expected, f"One-shot mismatch on {native_alg}"

            with hash_wrapper.Hasher(native_alg) as hasher:
                mid = len(payload) // 2
                hasher.update(payload[:mid])
                hasher.update(payload[mid:])
                got_ctx = hasher.digest()
                assert got_ctx == expected, f"Context API mismatch on {native_alg}"

                # Verify automatic reset after digest() allows immediate reuse
                hasher.update(b"reuse-check")
                assert hasher.digest() == hashlib.new(py_alg, b"reuse-check").digest()

        print(f"  [PASS] {native_alg}")

    for native_alg, py_alg, lengths in XOF_ALGORITHMS:
        for outlen in lengths:
            for payload in TEST_PAYLOADS:
                expected = hashlib.new(py_alg, payload).digest(outlen)
                got_oneshot = hash_wrapper.digest(native_alg, payload, outlen=outlen)
                assert got_oneshot == expected, f"One-shot mismatch on {native_alg} ({outlen}B)"

                with hash_wrapper.Hasher(native_alg) as hasher:
                    mid = len(payload) // 3
                    hasher.update(payload[:mid])
                    hasher.update(payload[mid:])
                    got_ctx = hasher.digest(outlen=outlen)
                    assert got_ctx == expected, f"Context API mismatch on {native_alg} ({outlen}B)"

        print(f"  [PASS] {native_alg} (lengths={lengths})")

    # Verify streaming file digest (> 64 KiB buffer)
    large_blob = bytes((i * 73 + 5) & 0xFF for i in range(256 * 1024 + 123))
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp.write(large_blob)
        tmp_path = Path(tmp.name)

    try:
        for native_alg, py_alg in [("SHA256", "sha256"), ("SHA3-512", "sha3_512")]:
            expected = hashlib.new(py_alg, large_blob).digest()
            got_file = hash_wrapper.digest_file(native_alg, tmp_path)
            assert got_file == expected, f"digest_file mismatch on {native_alg}"

        got_xof = hash_wrapper.digest_file("SHAKE256", tmp_path, outlen=48)
        assert got_xof == hashlib.shake_256(large_blob).digest(48)
        print("  [PASS] digest_file (streaming 64 KiB)")
    finally:
        tmp_path.unlink(missing_ok=True)


def run_benchmark(num_messages: int = 100_000, msg_size: int = 64) -> None:
    print(f"\nBenchmarking SHA-256 on {num_messages:,} messages x {msg_size} bytes:")
    msg = b"A" * msg_size

    # 1. One-shot ctypes (performs EVP_MD_fetch + EVP_MD_CTX_new/free each call)
    t0 = time.perf_counter()
    digest_fn = hash_wrapper.digest
    for _ in range(num_messages):
        digest_fn("SHA256", msg)
    t_oneshot = time.perf_counter() - t0

    # 2. Context API ctypes (keeps EVP_MD and EVP_MD_CTX alive across messages)
    with hash_wrapper.Hasher("SHA256") as hasher:
        upd = hasher.update
        fin = hasher.digest
        t0 = time.perf_counter()
        for _ in range(num_messages):
            upd(msg)
            fin()
        t_ctx = time.perf_counter() - t0

    # 3. Built-in Python hashlib
    sha256_fn = hashlib.sha256
    t0 = time.perf_counter()
    for _ in range(num_messages):
        sha256_fn(msg).digest()
    t_hashlib = time.perf_counter() - t0

    r_oneshot = num_messages / t_oneshot
    r_ctx = num_messages / t_ctx
    r_hashlib = num_messages / t_hashlib

    print(f"  1) One-shot ctypes    : {t_oneshot:7.4f} s  ({r_oneshot:12,.1f} hashes/s)")
    print(f"  2) Context API ctypes : {t_ctx:7.4f} s  ({r_ctx:12,.1f} hashes/s)")
    print(f"  3) Python hashlib     : {t_hashlib:7.4f} s  ({r_hashlib:12,.1f} hashes/s)")
    print(f"  Speedup (Context vs One-shot): {r_ctx / r_oneshot:.2f}x")


if __name__ == "__main__":
    verify_correctness()
    run_benchmark()
