"""
benchmarks/bench_e2e.py

End-to-end encrypt / decrypt benchmarks covering all use-case handlers.

Each benchmark measures the full stack:
  session bootstrap → Handler.encrypt() → Handler.decrypt()

Payload sizes tested:
  Message:   256 B, 64 KB
  File:      1 MB, 16 MB
  Directory: 10 files × 100 KB
  Database:  256 B record (SIV, deterministic)
  Document:  1 MB PDF body + metadata AAD

Run:
  python -m benchmarks.bench_e2e
"""

import os
import time
import statistics


# ---------------------------------------------------------------------------
# Session fixture (cached — session bootstrap is expensive)
# ---------------------------------------------------------------------------

_SESSION_CACHE: dict = {}


def _get_sessions(label: str):
    if label not in _SESSION_CACHE:
        from vortex.session.bootstrap import VortexSession
        from vortex.auth.identity     import VortexIdentity
        alice_id = VortexIdentity.generate()
        bob_id   = VortexIdentity.generate()
        alice    = VortexSession.bootstrap(
            peer_pk_lwe  = bob_id.pk_lwe,
            peer_pk_bike = bob_id.pk_bike,
            identity     = alice_id,
        )
        bob = VortexSession.accept(
            alice.handshake_message(),
            identity = bob_id,
        )
        _SESSION_CACHE[label] = (alice, bob)
    return _SESSION_CACHE[label]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _bench_e2e(label: str, enc_fn, dec_fn, data_bytes: int,
               iters: int = 20, warmup: int = 3):
    for _ in range(warmup):
        ct = enc_fn()
        dec_fn(ct)

    enc_times, dec_times = [], []
    for _ in range(iters):
        t0  = time.perf_counter()
        ct  = enc_fn()
        enc_times.append(time.perf_counter() - t0)

        t0  = time.perf_counter()
        dec_fn(ct)
        dec_times.append(time.perf_counter() - t0)

    def _fmt(times):
        med_ms = statistics.median(times) * 1e3
        mb_s   = (data_bytes / (1 << 20)) / statistics.median(times)
        return f"median={med_ms:>7.2f}ms  ({mb_s:>6.1f} MB/s)"

    print(f"  {label:<40}")
    print(f"    encrypt: {_fmt(enc_times)}")
    print(f"    decrypt: {_fmt(dec_times)}")


# ---------------------------------------------------------------------------
# Per-handler benchmarks
# ---------------------------------------------------------------------------

def bench_message():
    from vortex.handlers.message import MessageHandler
    alice, bob = _get_sessions("msg")
    enc = MessageHandler(alice)
    dec = MessageHandler(bob)

    print("\n[Message Handler — CTR]")
    for size, label in [(256, "256 B"), (65536, "64 KB")]:
        pt = os.urandom(size)
        _bench_e2e(label,
                   lambda pt=pt: enc.encrypt(pt),
                   lambda ct:    dec.decrypt(ct),
                   data_bytes=size)


def bench_file():
    from vortex.handlers.file import FileHandler
    alice, bob = _get_sessions("file")
    enc = FileHandler(alice)
    dec = FileHandler(bob)

    print("\n[File Handler — Chunked CBC]")
    for size, label in [(1 << 20, "1 MB"), (16 << 20, "16 MB")]:
        pt = os.urandom(size)
        _bench_e2e(label,
                   lambda pt=pt: enc.encrypt(pt),
                   lambda ct:    dec.decrypt(ct),
                   data_bytes=size, iters=5)


def bench_directory():
    from vortex.handlers.directory import DirectoryHandler
    alice, bob = _get_sessions("dir")
    enc = DirectoryHandler(alice)
    dec = DirectoryHandler(bob)

    files = {f"file_{i:02d}.bin": os.urandom(100 * 1024) for i in range(10)}
    total = sum(len(v) for v in files.values())

    print("\n[Directory Handler — Per-file CBC]")
    _bench_e2e("10 files × 100 KB",
               lambda: enc.encrypt(files),
               lambda ct: dec.decrypt(ct),
               data_bytes=total, iters=5)


def bench_database():
    from vortex.handlers.database import DatabaseHandler
    alice, bob = _get_sessions("db")
    enc = DatabaseHandler(alice)
    dec = DatabaseHandler(bob)

    record  = os.urandom(256)
    context = b"accounts:id=42:schema_v3"

    print("\n[Database Handler — SIV]")
    _bench_e2e("256 B record",
               lambda: enc.encrypt(record, context=context),
               lambda ct: dec.decrypt(ct),
               data_bytes=256, iters=100)


def bench_document():
    from vortex.handlers.document import DocumentHandler
    alice, bob = _get_sessions("doc")
    enc = DocumentHandler(alice)
    dec = DocumentHandler(bob)

    body = os.urandom(1 << 20)   # 1 MB
    meta = {"filename": "report.pdf", "author": "alice", "ts": "2025-01-01T00:00:00Z"}

    print("\n[Document Handler — GCM + AAD]")
    _bench_e2e("1 MB PDF body",
               lambda: enc.encrypt(body, metadata=meta),
               lambda ct: dec.decrypt(ct),
               data_bytes=len(body), iters=10)


def bench_session_bootstrap():
    """Cost of the full dual-KEM session bootstrap (not cached)."""
    from vortex.session.bootstrap import VortexSession
    from vortex.auth.identity     import VortexIdentity

    alice_id = VortexIdentity.generate()
    bob_id   = VortexIdentity.generate()

    times = []
    for _ in range(20):
        t0 = time.perf_counter()
        s  = VortexSession.bootstrap(
            peer_pk_lwe  = bob_id.pk_lwe,
            peer_pk_bike = bob_id.pk_bike,
            identity     = alice_id,
        )
        times.append(time.perf_counter() - t0)
        s.teardown()

    med_ms = statistics.median(times) * 1e3
    p99_ms = sorted(times)[int(0.99 * len(times))] * 1e3
    print(f"\n[Session Bootstrap — Dual KEM]")
    print(f"  bootstrap                                median={med_ms:.2f}ms   p99={p99_ms:.2f}ms")


if __name__ == "__main__":
    print("=" * 60)
    print("VORTEX End-to-End Benchmarks")
    print("=" * 60)
    bench_session_bootstrap()
    bench_message()
    bench_file()
    bench_directory()
    bench_database()
    bench_document()
    print("\n" + "=" * 60)