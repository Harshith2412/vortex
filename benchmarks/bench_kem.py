"""
benchmarks/bench_kem.py

KEM encapsulation / decapsulation timing benchmarks.

Measures for ML-KEM-1024 and BIKE-L3:
  - Keypair generation time
  - Encapsulation time
  - Decapsulation time
  - Combined dual-KEM handshake time (as used in session bootstrap)
  - Ephemeral pool pre-generation cost

Run:
  python -m benchmarks.bench_kem
"""

import os
import time
import statistics

ITERS  = 50    # KEM ops are expensive; 50 iterations is sufficient
WARMUP = 5


def _bench(label: str, fn, iters: int = ITERS, warmup: int = WARMUP):
    for _ in range(warmup):
        fn()
    times = []
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t0)
    med_ms = statistics.median(times) * 1e3
    p99_ms = sorted(times)[int(0.99 * len(times))] * 1e3
    print(f"  {label:<45} median={med_ms:>7.2f}ms   p99={p99_ms:>7.2f}ms")


def bench_mlkem():
    from vortex.kem.mlkem import MLKEM
    pk, sk = MLKEM.generate_keypair()
    ct, _  = MLKEM.encapsulate(pk)
    print("\n[ML-KEM-1024]")
    _bench("keygen",           lambda: MLKEM.generate_keypair())
    _bench("encapsulate",      lambda: MLKEM.encapsulate(pk))
    _bench("decapsulate",      lambda: MLKEM.decapsulate(ct, sk))
    print(f"  {'pk size':<45} {len(pk)} bytes")
    print(f"  {'ct size':<45} {len(ct)} bytes")


def bench_bike():
    from vortex.kem.bike import BIKE
    pk, sk = BIKE.generate_keypair()
    ct, _  = BIKE.encapsulate(pk)
    print("\n[BIKE-L3]")
    _bench("keygen",           lambda: BIKE.generate_keypair())
    _bench("encapsulate",      lambda: BIKE.encapsulate(pk))
    _bench("decapsulate",      lambda: BIKE.decapsulate(ct, sk))
    print(f"  {'pk size':<45} {len(pk)} bytes")
    print(f"  {'ct size':<45} {len(ct)} bytes")


def bench_dual_kem_handshake():
    """
    Simulates the full dual-KEM encaps side of a session bootstrap:
    one ML-KEM-1024 encaps + one BIKE-L3 encaps + SHAKE-256 KDF.
    """
    from vortex.kem.mlkem       import MLKEM
    from vortex.kem.bike        import BIKE
    from vortex.session.kdf     import derive_session_keys
    from vortex.utils.constants import VORTEX_DOMAIN_TAG

    pk_lwe,  _  = MLKEM.generate_keypair()
    pk_bike, _  = BIKE.generate_keypair()
    nonce        = os.urandom(32)

    def _handshake():
        ct_lwe,  ss_lwe  = MLKEM.encapsulate(pk_lwe)
        ct_bike, ss_bike = BIKE.encapsulate(pk_bike)
        derive_session_keys(ss_lwe, ss_bike, nonce, domain=VORTEX_DOMAIN_TAG)

    print("\n[Dual-KEM handshake (encaps side)]")
    _bench("ML-KEM encaps + BIKE encaps + KDF", _handshake)


def bench_ephemeral_pool():
    from vortex.kem.pool import EphemeralPool
    print("\n[Ephemeral Pool]")

    for size in [4, 8, 16]:
        t0   = time.perf_counter()
        pool = EphemeralPool(size=size)
        elapsed_ms = (time.perf_counter() - t0) * 1e3
        print(f"  {'pre-generate pool size=' + str(size):<45} {elapsed_ms:.1f}ms")

    pool = EphemeralPool(size=16)
    times = []
    for _ in range(16):
        t0 = time.perf_counter()
        pool.consume()
        times.append((time.perf_counter() - t0) * 1e6)
    print(f"  {'consume from pool':<45} median={statistics.median(times):.1f}µs")


if __name__ == "__main__":
    print("=" * 60)
    print("VORTEX KEM Benchmarks")
    print("=" * 60)
    bench_mlkem()
    bench_bike()
    bench_dual_kem_handshake()
    bench_ephemeral_pool()
    print("\n" + "=" * 60)