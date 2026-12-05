"""Task C4: Document viewer that reads switch.txt and renders PASS (#LAB05A) or FAIL (#LAB05B)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python_binding"))
import hash_wrapper  # noqa: E402


def parse_switch(switch_path: Path) -> dict[str, int]:
    config: dict[str, int] = {}
    for line in switch_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        config[key.strip()] = int(val.strip(), 0)
    required = ("offset", "bit", "pass_bit", "fail_bit")
    for k in required:
        if k not in config:
            raise ValueError(f"Missing '{k}' in {switch_path}")
    return config


def extract_tagged_line(data: bytes, tag: str) -> str:
    text = data.decode("utf-8", errors="replace")
    for line in text.splitlines():
        if tag in line:
            return line.strip()
    return f"{tag} (tag not found in file)"


def show_document(target: Path, switch_path: Path | None = None) -> None:
    if switch_path is None:
        candidate = target.parent / "switch.txt"
        switch_path = candidate if candidate.is_file() else Path("switch.txt")

    cfg = parse_switch(switch_path)
    data = target.read_bytes()

    offset = cfg["offset"]
    bit = cfg["bit"]
    if offset < 0 or offset >= len(data):
        raise ValueError(f"File '{target}' is shorter than switch offset {offset}")

    observed_bit = (data[offset] >> bit) & 1

    md5_hex = hash_wrapper.digest_file("MD5", target).hex()
    sha1_hex = hash_wrapper.digest_file("SHA1", target).hex()
    sha256_hex = hash_wrapper.digest_file("SHA256", target).hex()

    print(f"Document : {target}")
    print(f"MD5      : {md5_hex}")
    print(f"SHA-1    : {sha1_hex}")
    print(f"SHA-256  : {sha256_hex}")
    print(f"Switch   : offset={offset}, bit={bit}, observed_bit={observed_bit}")

    if observed_bit == cfg["pass_bit"]:
        line = extract_tagged_line(data, "#LAB05A")
        print(f"Result   : PASS")
        print(f"Content  : {line}")
    elif observed_bit == cfg["fail_bit"]:
        line = extract_tagged_line(data, "#LAB05B")
        print(f"Result   : FAIL")
        print(f"Content  : {line}")
    else:
        print("Result   : UNKNOWN (bit does not match pass_bit or fail_bit)")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Display PASS (#LAB05A) or FAIL (#LAB05B) for a twin collision document."
    )
    parser.add_argument("target", type=Path, help="Twin file to inspect")
    parser.add_argument(
        "--switch",
        type=Path,
        default=None,
        help="Path to switch.txt (defaults to <target_dir>/switch.txt or ./switch.txt)",
    )
    args = parser.parse_args()
    show_document(args.target, args.switch)


if __name__ == "__main__":
    main()
