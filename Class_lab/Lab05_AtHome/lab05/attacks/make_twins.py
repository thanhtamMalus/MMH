"""Task C4: Build PASS/FAIL twin files from a colliding MD5/SHA-1 prefix pair and record switch.txt."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python_binding"))
import hash_wrapper  # noqa: E402


COMMON_SUFFIX = (
    b"\n# --- LAB05 COLLISION PAYLOAD ---\n"
    b"#LAB05A: RESULT=PASS | Status: DAT YEU CAU (Approved)\n"
    b"#LAB05B: RESULT=FAIL | Status: KHONG DAT (Rejected)\n"
)


def find_first_diff_bit(a: bytes, b: bytes) -> tuple[int, int, int, int, int]:
    """Return (byte_offset, bit_index, pass_bit, fail_bit, total_diff_bytes)."""
    first_offset = -1
    diff_bytes = 0
    limit = min(len(a), len(b))
    for i in range(limit):
        if a[i] != b[i]:
            diff_bytes += 1
            if first_offset < 0:
                first_offset = i

    if first_offset < 0:
        raise ValueError("Input files are identical; a collision pair must differ in at least 1 bit.")

    xor_byte = a[first_offset] ^ b[first_offset]
    bit_index = 0
    while ((xor_byte >> bit_index) & 1) == 0:
        bit_index += 1

    pass_bit = (a[first_offset] >> bit_index) & 1
    fail_bit = (b[first_offset] >> bit_index) & 1
    return first_offset, bit_index, pass_bit, fail_bit, diff_bytes


def print_hashes(label: str, path: Path) -> tuple[str, str, str]:
    md5_hex = hash_wrapper.digest_file("MD5", path).hex()
    sha1_hex = hash_wrapper.digest_file("SHA1", path).hex()
    sha256_hex = hash_wrapper.digest_file("SHA256", path).hex()
    print(f"{label} ({path}):")
    print(f"  MD5    : {md5_hex}")
    print(f"  SHA-1  : {sha1_hex}")
    print(f"  SHA-256: {sha256_hex}")
    return md5_hex, sha1_hex, sha256_hex


def make_twins(
    prefix_a: Path,
    prefix_b: Path,
    out_a: Path,
    out_b: Path,
    switch_path: Path,
) -> None:
    data_a = prefix_a.read_bytes()
    data_b = prefix_b.read_bytes()

    if len(data_a) != len(data_b):
        raise ValueError(
            f"Collision prefix files must have equal length ({len(data_a)} != {len(data_b)})."
        )

    md5_a = hash_wrapper.hexdigest("MD5", data_a)
    md5_b = hash_wrapper.hexdigest("MD5", data_b)
    sha1_a = hash_wrapper.hexdigest("SHA1", data_a)
    sha1_b = hash_wrapper.hexdigest("SHA1", data_b)

    if md5_a != md5_b and sha1_a != sha1_b:
        print(
            "[WARN] Input files do not collide under MD5 or SHA-1. "
            "Proceeding anyway for structural demonstration."
        )

    offset, bit_index, pass_bit, fail_bit, diff_bytes = find_first_diff_bit(data_a, data_b)

    out_a.parent.mkdir(parents=True, exist_ok=True)
    out_b.parent.mkdir(parents=True, exist_ok=True)
    switch_path.parent.mkdir(parents=True, exist_ok=True)

    out_a.write_bytes(data_a + COMMON_SUFFIX)
    out_b.write_bytes(data_b + COMMON_SUFFIX)

    switch_content = (
        f"offset={offset}\n"
        f"bit={bit_index}\n"
        f"pass_bit={pass_bit}\n"
        f"fail_bit={fail_bit}\n"
        f"pass_byte=0x{data_a[offset]:02x}\n"
        f"fail_byte=0x{data_b[offset]:02x}\n"
        f"diff_bytes={diff_bytes}\n"
    )
    switch_path.write_text(switch_content, encoding="utf-8")

    print("=== Created Twin Files ===")
    h_a = print_hashes("PASS twin", out_a)
    h_b = print_hashes("FAIL twin", out_b)
    print(f"\nSwitch info written to {switch_path}:")
    print(f"  offset={offset}, bit={bit_index}, pass_bit={pass_bit}, fail_bit={fail_bit}, diff_bytes={diff_bytes}")
    print(f"  MD5 match    : {h_a[0] == h_b[0]}")
    print(f"  SHA-1 match  : {h_a[1] == h_b[1]}")
    print(f"  SHA-256 match: {h_a[2] == h_b[2]}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Append shared PASS/FAIL suffix to two colliding prefix files and emit switch.txt."
    )
    parser.add_argument("prefix_a", type=Path, help="First collision file (mapped to PASS / #LAB05A)")
    parser.add_argument("prefix_b", type=Path, help="Second collision file (mapped to FAIL / #LAB05B)")
    parser.add_argument("--out-a", type=Path, default=Path("twin_pass.bin"), help="Output PASS twin path")
    parser.add_argument("--out-b", type=Path, default=Path("twin_fail.bin"), help="Output FAIL twin path")
    parser.add_argument("--switch", type=Path, default=Path("switch.txt"), help="Output switch.txt path")
    args = parser.parse_args()
    make_twins(args.prefix_a, args.prefix_b, args.out_a, args.out_b, args.switch)


if __name__ == "__main__":
    main()
