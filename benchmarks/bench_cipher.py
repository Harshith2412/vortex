"""
benchmarks/bench_cipher.py

VORTEX-SC block cipher throughput benchmarks.

Measures:
  - Single-block encrypt / decrypt latency
  - Bulk throughput (MB/s) for a stream of blocks
  - Key schedule expansion time
  - S-box and MDS operation microbenchmarks

Run:
  python -m benchmarks.bench_cipher
"""

import os
import time
import statistics


WARMUP_ITERS  = 50
MEASURE_ITERS = 500
BLOCK_SIZE    = 32     # 256-bit
KEY_SIZE      = 64     # 512-bit
BULK_MB       = 64     # total data for throughput test


def _now() -> float:
    return time.perf_counter()


def bench_single_block_encrypt():
    from vortex.core.cipher import VortexSC
    key    = os.urandom(KEY_SIZE)
    block  = os.urandom(BLOCK_SIZE)
    cipher = VortexSC(key)

    # Warmup
    for _ in range(WARMUP_ITERS):
        cipher.encrypt_block(block)

    times = []
    for _ in range(MEASURE_ITERS):
        t0 = _now()
        cipher.encrypt_block(block)
        times.append(_now() - t0)

    median_us = statistics.median(times) * 1e6
    mean_us   = statistics.mean(times)   * 1e6
    print(f"[cipher] single block encrypt  median={median_us:.2f}µs  mean={mean_us:.2f}µs")


def bench_single_block_decrypt():
    from vortex.core.cipher import VortexSC
    key    = os.urandom(KEY_SIZE)
    block  = os.urandom(BLOCK_SIZE)
    cipher = VortexSC(key)
    ct     = cipher.encrypt_block(block)

    for _ in range(WARMUP_ITERS):
        cipher.decrypt_block(ct)

    times = []
    for _ in range(MEASURE_ITERS):
        t0 = _now()
        cipher.decrypt_block(ct)
        times.append(_now() - t0)

    median_us = statistics.median(times) * 1e6
    print(f"[cipher] single block decrypt  median={median_us:.2f}µs")


def bench_bulk_throughput():
    from vortex.core.cipher import VortexSC
    key    = os.urandom(KEY_SIZE)
    cipher = VortexSC(key)
    total  = BULK_MB * (1 << 20)
    blocks = [os.urandom(BLOCK_SIZE) for _ in range(total // BLOCK_SIZE)]

    t0 = _now()
    for b in blocks:
        cipher.encrypt_block(b)
    elapsed = _now() - t0

    throughput = (total / (1 << 20)) / elapsed
    print(f"[cipher] bulk encrypt  {BULK_MB}MB in {elapsed:.3f}s  →  {throughput:.1f} MB/s")


def bench_key_schedule():
    from vortex.core.key_schedule import KeySchedule

    for _ in range(WARMUP_ITERS):
        KeySchedule(os.urandom(KEY_SIZE))

    times = []
    for _ in range(MEASURE_ITERS):
        key = os.urandom(KEY_SIZE)
        t0  = _now()
        KeySchedule(key)
        times.append(_now() - t0)

    median_us = statistics.median(times) * 1e6
    print(f"[cipher] key schedule expand   median={median_us:.2f}µs")


def bench_sbox():
    from vortex.core.sbox import VortexSBox
    sbox = VortexSBox()
    data = os.urandom(256)

    times = []
    for _ in range(MEASURE_ITERS * 10):
        t0 = _now()
        for b in data:
            sbox.sub(b)
        times.append(_now() - t0)

    ns_per_byte = (statistics.median(times) / 256) * 1e9
    print(f"[cipher] S-box sub             {ns_per_byte:.1f} ns/byte")


def bench_mds():
    from vortex.core.mds import MDSMatrix
    mds  = MDSMatrix()
    rows = [os.urandom(8) for _ in range(MEASURE_ITERS)]

    t0 = _now()
    for r in rows:
        mds.multiply(r)
    elapsed = _now() - t0

    ns_per_op = (elapsed / MEASURE_ITERS) * 1e9
    print(f"[cipher] MDS multiply          {ns_per_op:.1f} ns/op")


if __name__ == "__main__":
    print("=" * 60)
    print("VORTEX-SC Cipher Benchmarks")
    print("=" * 60)
    bench_key_schedule()
    bench_single_block_encrypt()
    bench_single_block_decrypt()
    bench_bulk_throughput()
    bench_sbox()
    bench_mds()
    print("=" * 60)