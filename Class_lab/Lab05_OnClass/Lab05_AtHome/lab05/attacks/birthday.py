"""Task C1: Birthday attack collision search on T-bit truncated SHA-256."""

from __future__ import annotations

import argparse
import csv
import hashlib
import math
import os
import statistics
import time


def run_single_trial(bits: int, verbose: bool = True) -> tuple[int, float]:
    seen: dict[int, int] = {}
    sha256 = hashlib.sha256
    nbytes = (bits + 7) // 8
    shift = (8 * nbytes) - bits
    salt = os.urandom(8).hex()
    prefix_bytes = f"lab05-{salt}-".encode("ascii")

    t0 = time.perf_counter()
    count = 0
    i = 0
    while True:
        msg = prefix_bytes + str(i).encode("ascii")
        digest = sha256(msg).digest()
        count += 1
        prefix = int.from_bytes(digest[:nbytes], "big") >> shift

        prev = seen.get(prefix)
        if prev is not None:
            elapsed = max(time.perf_counter() - t0, 1e-9)
            if verbose:
                msg1 = prefix_bytes + str(prev).encode("ascii")
                d1 = sha256(msg1).hexdigest()
                d2 = digest.hex()
                rate = count / elapsed
                theoretical = math.sqrt(math.pi / 2.0) * (2.0 ** (bits / 2.0))
                full_expected = 2.0 ** 128
                full_years = (full_expected / rate) / (365.25 * 24 * 3600)

                print(f"\n[COLLISION FOUND | t = {bits} bits]")
                print(f"  Input 1       : {msg1.decode('ascii')}")
                print(f"  SHA-256 (1)   : {d1}")
                print(f"  Input 2       : {msg.decode('ascii')}")
                print(f"  SHA-256 (2)   : {d2}")
                print(f"  Prefix ({bits}b): 0x{prefix:0{(bits + 3) // 4}x}")
                print(f"  Hashes tried  : {count:,} (theory: {theoretical:,.0f})")
                print(f"  Elapsed time  : {elapsed:.4f} s ({rate:,.0f} H/s)")
                print(f"  Full SHA-256  : 2^128 hashes (~{full_years:.2e} years at this rate)")
            return count, elapsed

        seen[prefix] = i
        i += 1


def save_csv(
    path: str,
    runs: int,
    rows: list[tuple[int, float, int, float, int, float]],
) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "t_bits",
            "runs",
            "theory",
            "min_hashes",
            "mean_hashes",
            "max_hashes",
            "ratio_mean_theory",
            "avg_time_s",
        ])
        for b, theory, mn, mean_c, mx, avg_t in rows:
            writer.writerow([
                b,
                runs,
                f"{theory:.2f}",
                mn,
                f"{mean_c:.2f}",
                mx,
                f"{mean_c / theory:.4f}",
                f"{avg_t:.4f}",
            ])
    print(f"\nSaved CSV to: {os.path.abspath(path)}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Birthday collision search on the first T bits of SHA-256."
    )
    parser.add_argument(
        "bits",
        nargs="*",
        type=int,
        default=[32],
        help="One or more leading bit lengths T to collide on (default: 32)",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=1,
        help="Number of independent trials per bit length (default: 1)",
    )
    parser.add_argument(
        "-o",
        "--csv",
        dest="csv_path",
        type=str,
        default=None,
        help="Optional path to save summary results as CSV",
    )
    args = parser.parse_args()

    for b in args.bits:
        if not (1 <= b <= 256):
            raise ValueError(f"T must be between 1 and 256 (got {b})")
    if args.runs < 1:
        raise ValueError("--runs must be >= 1")

    rows: list[tuple[int, float, int, float, int, float]] = []
    for b in args.bits:
        theoretical = math.sqrt(math.pi / 2.0) * (2.0 ** (b / 2.0))
        counts: list[int] = []
        times: list[float] = []

        if args.runs > 1 or len(args.bits) > 1:
            print(f"Running t = {b} bits ({args.runs} trials)...", flush=True)

        for r in range(1, args.runs + 1):
            c, el = run_single_trial(b, verbose=(r == 1))
            counts.append(c)
            times.append(el)
            if args.runs > 1 or len(args.bits) > 1:
                print(f"  Trial {r}/{args.runs}: {c:>12,} hashes ({el:.3f} s)", flush=True)

        rows.append((
            b,
            theoretical,
            min(counts),
            statistics.mean(counts),
            max(counts),
            statistics.mean(times),
        ))

    if args.runs > 1 or len(args.bits) > 1:
        print("\n=== SUMMARY TABLE (Checkpoint C1) ===")
        header = (
            f"{'t (bits)':>8} | {'Theory':>12} | {'Min':>12} | "
            f"{'Mean':>12} | {'Max':>12} | {'Ratio':>6} | {'Avg Time':>9}"
        )
        print(header)
        print("-" * len(header))
        for b, theory, mn, mean_c, mx, avg_t in rows:
            ratio = mean_c / theory
            print(
                f"{b:>8} | {theory:>12,.0f} | {mn:>12,} | "
                f"{mean_c:>12,.0f} | {mx:>12,} | {ratio:>6.2f} | {avg_t:>7.3f} s"
            )

    if args.csv_path:
        save_csv(args.csv_path, args.runs, rows)


if __name__ == "__main__":
    main()