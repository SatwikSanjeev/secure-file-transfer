"""
benchmark.py — Performance profiling for secure file transfer.
Measures throughput (MB/s) across multiple file sizes.
Run: python benchmark/benchmark.py
"""
import os
import sys
import time
import tempfile
import statistics

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.encryption import generate_key
from src.transfer import encrypt_file, decrypt_file

FILE_SIZES = [
    ("1 KB",    1 * 1024),
    ("64 KB",  64 * 1024),
    ("256 KB", 256 * 1024),
    ("1 MB",   1024 * 1024),
    ("4 MB",   4 * 1024 * 1024),
]
RUNS = 3


def benchmark():
    key = generate_key()
    print(f"\n{'─' * 60}")
    print(f"{'Secure File Transfer — Benchmark':^60}")
    print(f"{'─' * 60}")
    print(f"{'Size':<12} {'Encrypt (ms)':>14} {'Decrypt (ms)':>14} {'Throughput MB/s':>16}")
    print(f"{'─' * 60}")

    results = []

    with tempfile.TemporaryDirectory() as tmp:
        for label, size in FILE_SIZES:
            src = os.path.join(tmp, "input.bin")
            enc = os.path.join(tmp, "input.enc")
            out = os.path.join(tmp, "output.bin")

            with open(src, "wb") as f:
                f.write(os.urandom(size))

            enc_times, dec_times = [], []

            for _ in range(RUNS):
                t0 = time.perf_counter()
                encrypt_file(src, enc, key)
                enc_times.append(time.perf_counter() - t0)

                t0 = time.perf_counter()
                decrypt_file(enc, out, key)
                dec_times.append(time.perf_counter() - t0)

            avg_enc = statistics.mean(enc_times) * 1000
            avg_dec = statistics.mean(dec_times) * 1000
            total_s = statistics.mean(enc_times) + statistics.mean(dec_times)
            throughput = (size / 1024 / 1024) / max(total_s, 1e-9)

            results.append((label, avg_enc, avg_dec, throughput))
            print(f"{label:<12} {avg_enc:>14.2f} {avg_dec:>14.2f} {throughput:>16.2f}")

    print(f"{'─' * 60}")
    print(f"\n✓ All {len(FILE_SIZES)} file sizes benchmarked over {RUNS} runs each.\n")
    return results


if __name__ == "__main__":
    benchmark()
