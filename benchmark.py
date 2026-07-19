"""
benchmark.py
------------
Generates real performance data for the project report:
  1. Encryption/decryption time vs. input size
  2. Character frequency analysis of plaintext vs ciphertext (randomness test)
  3. DNA base distribution chart
  4. Avalanche effect measurement chart

Outputs PNG charts into /home/claude/work/report_assets/
"""

import os
import sys
import time
import random
import string
import json
from collections import Counter

sys.path.insert(0, os.path.dirname(__file__))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from dna_crypto.core import (
    encrypt_bytes, decrypt_bytes, KeyBundle,
    bits_to_dna, bytes_to_bits, autokey_encrypt_dna,
)

OUT = "/home/claude/work/report_assets"
os.makedirs(OUT, exist_ok=True)

plt.rcParams.update({
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "font.size": 11,
})


def random_bytes(n):
    return bytes(random.getrandbits(8) for _ in range(n))


# --------------------------------------------------------------------------- #
# 1. TIMING BENCHMARK
# --------------------------------------------------------------------------- #
def benchmark_timing():
    sizes = [1_000, 5_000, 10_000, 50_000, 100_000, 500_000, 1_000_000]
    enc_times, dec_times = [], []
    key = KeyBundle.generate()

    results = []
    for size in sizes:
        data = random_bytes(size)

        t0 = time.perf_counter()
        result = encrypt_bytes(data, key)
        t1 = time.perf_counter()
        _ = decrypt_bytes(result.ciphertext, key)
        t2 = time.perf_counter()

        enc_time = (t1 - t0) * 1000
        dec_time = (t2 - t1) * 1000
        enc_times.append(enc_time)
        dec_times.append(dec_time)
        results.append({
            "size_bytes": size, "encrypt_ms": round(enc_time, 3), "decrypt_ms": round(dec_time, 3)
        })
        print(f"{size:>10} bytes | encrypt {enc_time:9.3f} ms | decrypt {dec_time:9.3f} ms")

    with open(os.path.join(OUT, "timing_results.json"), "w") as f:
        json.dump(results, f, indent=2)

    plt.figure(figsize=(7, 4.2))
    plt.plot([s / 1000 for s in sizes], enc_times, marker="o", label="Encryption")
    plt.plot([s / 1000 for s in sizes], dec_times, marker="s", label="Decryption")
    plt.xlabel("Input size (KB)")
    plt.ylabel("Time (milliseconds)")
    plt.title("Encryption / Decryption Time vs Input Size")
    plt.legend()
    plt.grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(OUT, "chart_timing.png"), dpi=150)
    plt.close()
    return results


# --------------------------------------------------------------------------- #
# 2. DNA BASE DISTRIBUTION
# --------------------------------------------------------------------------- #
def dna_base_distribution():
    random.seed(7)
    sample_text = "".join(random.choice(string.ascii_letters + string.digits + " .,!?") for _ in range(4000))
    dna = bits_to_dna(bytes_to_bits(sample_text.encode("utf-8")))
    counts = Counter(dna)
    total = sum(counts.values())

    labels = ["A", "C", "G", "T"]
    values = [counts.get(l, 0) for l in labels]
    pct = [100 * v / total for v in values]

    plt.figure(figsize=(5.5, 4))
    bars = plt.bar(labels, pct, color=["#2563eb", "#059669", "#d97706", "#dc2626"])
    plt.ylabel("Percentage of total bases (%)")
    plt.title("DNA Base Distribution in Encoded Data (n=4000 chars)")
    plt.axhline(25, color="gray", linestyle="--", linewidth=1, label="Ideal uniform (25%)")
    plt.legend()
    for b, p in zip(bars, pct):
        plt.text(b.get_x() + b.get_width() / 2, p + 0.3, f"{p:.1f}%", ha="center", fontsize=9)
    plt.tight_layout()
    plt.savefig(os.path.join(OUT, "chart_dna_distribution.png"), dpi=150)
    plt.close()
    return dict(zip(labels, values))


# --------------------------------------------------------------------------- #
# 3. AVALANCHE EFFECT
# --------------------------------------------------------------------------- #
def avalanche_effect(trials=200):
    random.seed(11)
    diffs = []
    for _ in range(trials):
        n = 64
        data1 = random_bytes(n)
        data2 = bytearray(data1)
        # flip exactly one random bit
        byte_idx = random.randrange(n)
        bit_idx = random.randrange(8)
        data2[byte_idx] ^= (1 << bit_idx)
        data2 = bytes(data2)

        key = KeyBundle.generate()
        c1 = encrypt_bytes(data1, key).ciphertext
        c2 = encrypt_bytes(data2, key).ciphertext

        bits1 = bytes_to_bits(c1)
        bits2 = bytes_to_bits(c2)
        diff_bits = sum(1 for a, b in zip(bits1, bits2) if a != b)
        diffs.append(100 * diff_bits / len(bits1))

    plt.figure(figsize=(6, 4))
    plt.hist(diffs, bins=20, color="#7c3aed", edgecolor="white")
    plt.axvline(sum(diffs) / len(diffs), color="red", linestyle="--",
                label=f"Mean = {sum(diffs)/len(diffs):.1f}%")
    plt.xlabel("Percentage of ciphertext bits changed")
    plt.ylabel("Number of trials")
    plt.title(f"Avalanche Effect: Single-bit Plaintext Change ({trials} trials)")
    plt.legend()
    plt.tight_layout()
    plt.savefig(os.path.join(OUT, "chart_avalanche.png"), dpi=150)
    plt.close()
    return sum(diffs) / len(diffs)


if __name__ == "__main__":
    print("=== Timing Benchmark ===")
    timing = benchmark_timing()

    print("\n=== DNA Base Distribution ===")
    dist = dna_base_distribution()
    print(dist)

    print("\n=== Avalanche Effect ===")
    avg = avalanche_effect()
    print(f"Average bit change: {avg:.2f}%")

    summary = {"timing": timing, "dna_distribution": dist, "avalanche_avg_pct": avg}
    with open(os.path.join(OUT, "benchmark_summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print("\nAll charts saved to", OUT)
