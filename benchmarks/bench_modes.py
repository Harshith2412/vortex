"""
benchmarks/bench_modes.py

Per-mode latency and throughput benchmarks for VORTEX-SC modes.

Measures for each mode (CTR, CBC, SIV, GCM):
  - Encrypt latency (small payload: 256 B)
  - Decrypt latency (small payload: 256 B)
  - Throughput (MB/s) over a large payload

Run:
  python -m benchmarks.bench_modes
"""

import os
import time
import statistics

KEY        = os.urandom(64)
NONCE      = os.urandom(32)
SMALL_PT   = os.urandom(256)
LARGE_PT   = os.urandom(4 << 20)   # 4 MB
ITERS      = 300
WARMUP     = 30


def _bench(label: str, fn, iters: int = ITERS, warmup: int = WARMUP):
    for _ in range(warmup):
        fn()
    times = []
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t0)
    med = statistics.median(times) * 1e6
    p99 = sorted(times)[int(0.99 * len(times))] * 1e6
    print(f"  {label:<40} median={med:>8.1f}µs   p99={p99:>8.1f}µs")


def _throughput(label: str, fn, data_bytes: int, iters: int = 10):
    # warmup
    for _ in range(3):
        fn()
    t0 = time.perf_counter()
    for _ in range(iters):
        fn()
    elapsed = time.perf_counter() - t0
    mb_s = (data_bytes * iters / (1 << 20)) / elapsed
    print(f"  {label:<40} {mb_s:>8.1f} MB/s")


def bench_ctr():
    from vortex.modes.ctr import VortexCTR
    ctr = VortexCTR(KEY)
    ct  = ctr.encrypt(SMALL_PT, NONCE)
    print("\n[CTR]")
    _bench("encrypt 256B",  lambda: ctr.encrypt(SMALL_PT, NONCE))
    _bench("decrypt 256B",  lambda: ctr.decrypt(ct, NONCE))
    large_ct = ctr.encrypt(LARGE_PT, NONCE)
    _throughput("encrypt 4MB",   lambda: ctr.encrypt(LARGE_PT, NONCE), len(LARGE_PT))
    _throughput("decrypt 4MB",   lambda: ctr.decrypt(large_ct, NONCE), len(LARGE_PT))


def bench_cbc():
    from vortex.modes.cbc import VortexCBC
    cbc = VortexCBC(KEY)
    ct  = cbc.encrypt(SMALL_PT, NONCE)
    print("\n[CBC]")
    _bench("encrypt 256B",  lambda: cbc.encrypt(SMALL_PT, NONCE))
    _bench("decrypt 256B",  lambda: cbc.decrypt(ct, NONCE))
    large_ct = cbc.encrypt(LARGE_PT, NONCE)
    _throughput("encrypt 4MB",   lambda: cbc.encrypt(LARGE_PT, NONCE), len(LARGE_PT))
    _throughput("decrypt 4MB",   lambda: cbc.decrypt(large_ct, NONCE), len(LARGE_PT))


def bench_siv():
    from vortex.modes.siv import VortexSIV
    siv     = VortexSIV(KEY)
    context = b"bench:id=1"
    ct, iv  = siv.encrypt(SMALL_PT, context)
    print("\n[SIV]")
    _bench("encrypt 256B",  lambda: siv.encrypt(SMALL_PT, context))
    _bench("decrypt 256B",  lambda: siv.decrypt(ct, iv, context))
    large_ct, large_iv = siv.encrypt(LARGE_PT, context)
    _throughput("encrypt 4MB",   lambda: siv.encrypt(LARGE_PT, context),           len(LARGE_PT))
    _throughput("decrypt 4MB",   lambda: siv.decrypt(large_ct, large_iv, context), len(LARGE_PT))


def bench_gcm():
    from vortex.modes.gcm import VortexGCM
    gcm  = VortexGCM(KEY)
    aad  = b'{"filename":"bench.pdf"}'
    ct, tag = gcm.encrypt(SMALL_PT, NONCE, aad=aad)
    print("\n[GCM]")
    _bench("encrypt 256B + AAD",  lambda: gcm.encrypt(SMALL_PT, NONCE, aad=aad))
    _bench("decrypt 256B + AAD",  lambda: gcm.decrypt(ct, NONCE, tag, aad=aad))
    large_ct, large_tag = gcm.encrypt(LARGE_PT, NONCE, aad=aad)
    _throughput("encrypt 4MB + AAD",  lambda: gcm.encrypt(LARGE_PT, NONCE, aad=aad),              len(LARGE_PT))
    _throughput("decrypt 4MB + AAD",  lambda: gcm.decrypt(large_ct, NONCE, large_tag, aad=aad),   len(LARGE_PT))


if __name__ == "__main__":
    print("=" * 60)
    print("VORTEX-SC Mode Benchmarks")
    print("=" * 60)
    bench_ctr()
    bench_cbc()
    bench_siv()
    bench_gcm()
    print("\n" + "=" * 60)