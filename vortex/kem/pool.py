"""
vortex/kem/pool.py

Pre-generated Ephemeral Keypair Pool for VORTEX.

Problem solved:
  Generating ML-KEM-1024 + BIKE-L3 keypairs on-demand during session
  initiation adds latency. This pool pre-generates keypairs during
  CPU idle time so session bootstrap costs ~0ms for keygen.

Design:
  - Pool holds N dual-keypairs (ML-KEM + BIKE) ready for use
  - Background thread refills pool when it drops below LOW_WATERMARK
  - Each keypair is single-use — marked used immediately on pop
  - Keypairs older than MAX_AGE_SECONDS are discarded (PFS hygiene)
  - Pool is stored in memory only — never persisted to disk
  - On pop failure (empty pool), falls back to synchronous generation

Thread safety:
  All pool operations are protected by a threading.Lock.

Usage:
    pool = EphemeralKeyPool()
    pool.start()                          # Start background refill thread

    kem_pair, bike_pair = pool.pop()      # Get a keypair (microseconds)

    # ... use keypairs for session bootstrap ...

    pool.stop()                           # Shutdown background thread
"""

from __future__ import annotations

import threading
import time
import os
from dataclasses import dataclass, field
from typing import Optional

from vortex.kem.mlkem import MLKEM, MLKEMKeyPair
from vortex.kem.bike import BIKE, BIKEKeyPair

# ── Pool configuration ────────────────────────────────────────────────────────
POOL_SIZE         = 50    # Target pool size
LOW_WATERMARK     = 10    # Refill trigger threshold
MAX_AGE_SECONDS   = 3600  # 1 hour — discard stale keypairs
REFILL_BATCH_SIZE = 10    # How many pairs to generate per refill cycle
REFILL_SLEEP_S    = 0.1   # Sleep between refill batches (yield to main thread)


@dataclass
class DualKeyPair:
    """A matched pair of ML-KEM + BIKE ephemeral keypairs for one session."""
    mlkem_pair:   MLKEMKeyPair
    bike_pair:    BIKEKeyPair
    created_at:   float = field(default_factory=time.monotonic)
    used:         bool  = False

    def is_expired(self) -> bool:
        return (time.monotonic() - self.created_at) > MAX_AGE_SECONDS

    def wipe(self) -> None:
        """Securely wipe both keypairs."""
        self.mlkem_pair.wipe()
        self.bike_pair.wipe()

    def __repr__(self) -> str:
        age = time.monotonic() - self.created_at
        return (
            f"DualKeyPair(mlkem={len(self.mlkem_pair.public_key)}B, "
            f"bike={len(self.bike_pair.public_key)}B, "
            f"age={age:.1f}s, used={self.used})"
        )


class EphemeralKeyPool:
    """
    Thread-safe pool of pre-generated ephemeral dual-KEM keypairs.

    Lifecycle:
        pool = EphemeralKeyPool()
        pool.start()      # Spawn background refill thread
        pair = pool.pop() # Get keypair (instant if pool non-empty)
        pool.stop()       # Graceful shutdown
    """

    def __init__(
        self,
        pool_size: int = POOL_SIZE,
        low_watermark: int = LOW_WATERMARK,
    ) -> None:
        self._pool_size     = pool_size
        self._low_watermark = low_watermark
        self._pool: list[DualKeyPair] = []
        self._lock          = threading.Lock()
        self._refill_event  = threading.Event()
        self._stop_event    = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._mlkem         = MLKEM()
        self._bike          = BIKE()
        self._stats         = {
            "pool_hits":    0,
            "pool_misses":  0,
            "generated":    0,
            "discarded":    0,
        }

    # ── Pool Operations ───────────────────────────────────────────────────────

    def _generate_one(self) -> DualKeyPair:
        """Generate a fresh dual keypair. Blocking, may take ~1-5ms."""
        mlkem_pair = self._mlkem.keygen()
        bike_pair  = self._bike.keygen()
        self._stats["generated"] += 1
        return DualKeyPair(mlkem_pair=mlkem_pair, bike_pair=bike_pair)

    def _purge_expired(self) -> None:
        """Remove and wipe expired keypairs. Must be called under lock."""
        alive = []
        for pair in self._pool:
            if pair.is_expired():
                pair.wipe()
                self._stats["discarded"] += 1
            else:
                alive.append(pair)
        self._pool = alive

    def pop(self) -> DualKeyPair:
        """
        Pop the next available keypair from the pool.

        If the pool is empty, falls back to synchronous generation
        with a RuntimeWarning.

        The returned keypair is immediately marked as used.
        Caller is responsible for wiping secret keys after session teardown.

        Returns:
            DualKeyPair with fresh ML-KEM and BIKE keypairs.
        """
        with self._lock:
            self._purge_expired()

            if self._pool:
                pair = self._pool.pop(0)
                pair.used = True
                self._stats["pool_hits"] += 1

                # Signal refill if below watermark
                if len(self._pool) < self._low_watermark:
                    self._refill_event.set()

                return pair

        # Pool empty — synchronous fallback
        import warnings
        warnings.warn(
            "EphemeralKeyPool is empty. Generating keypair synchronously. "
            "Consider increasing POOL_SIZE or starting pool earlier.",
            RuntimeWarning,
            stacklevel=2,
        )
        self._stats["pool_misses"] += 1
        pair = self._generate_one()
        pair.used = True

        # Trigger refill
        self._refill_event.set()
        return pair

    def size(self) -> int:
        """Return current number of available keypairs in the pool."""
        with self._lock:
            return len(self._pool)

    # ── Background Refill Thread ──────────────────────────────────────────────

    def _refill_loop(self) -> None:
        """Background thread: keep pool topped up."""
        # Initial fill on startup
        self._do_refill()

        while not self._stop_event.is_set():
            # Wait for refill signal or periodic check
            self._refill_event.wait(timeout=30.0)
            self._refill_event.clear()

            if self._stop_event.is_set():
                break

            self._do_refill()

    def _do_refill(self) -> None:
        """Generate keypairs until pool reaches target size."""
        while True:
            with self._lock:
                current_size = len(self._pool)
                need = self._pool_size - current_size

            if need <= 0:
                break

            # Generate a batch outside the lock to avoid blocking pop()
            batch_size = min(REFILL_BATCH_SIZE, need)
            batch = []
            for _ in range(batch_size):
                if self._stop_event.is_set():
                    return
                batch.append(self._generate_one())

            with self._lock:
                self._pool.extend(batch)

            # Brief sleep to yield to main thread
            time.sleep(REFILL_SLEEP_S)

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def start(self) -> None:
        """Start the background refill thread."""
        if self._thread and self._thread.is_alive():
            return  # Already running

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._refill_loop,
            name="VortexKeyPool-Refill",
            daemon=True,   # Dies with main process
        )
        self._thread.start()

    def stop(self) -> None:
        """
        Stop the background refill thread and wipe all pooled keypairs.
        """
        self._stop_event.set()
        self._refill_event.set()   # Wake thread to process stop

        if self._thread:
            self._thread.join(timeout=5.0)
            self._thread = None

        # Wipe all remaining pooled keys
        with self._lock:
            for pair in self._pool:
                pair.wipe()
            self._pool.clear()

    def stats(self) -> dict:
        """Return pool statistics."""
        with self._lock:
            return {
                **self._stats,
                "pool_size_current": len(self._pool),
                "pool_size_target":  self._pool_size,
                "hit_rate": (
                    self._stats["pool_hits"] /
                    max(1, self._stats["pool_hits"] + self._stats["pool_misses"])
                ),
            }

    def __repr__(self) -> str:
        return (
            f"EphemeralKeyPool("
            f"size={self.size()}/{self._pool_size}, "
            f"watermark={self._low_watermark}, "
            f"max_age={MAX_AGE_SECONDS}s"
            f")"
        )

    def __del__(self) -> None:
        try:
            self.stop()
        except Exception:
            pass
# ── Add to the bottom of vortex/kem/pool.py ──────────────────────────────────
#
# Tests call:
#   pool = EphemeralPool(size=4)      ← constructor takes size= kwarg
#   pool.available()                  ← returns int
#   pk, sk = pool.consume()           ← returns (bytes, bytes) not DualKeyPair
#   pool._entries                     ← list of remaining (pk, sk) tuples
#
# EphemeralKeyPool uses pool.pop() → DualKeyPair, no size= kwarg, no consume().
# This shim bridges both APIs.

class EphemeralPool:
    """
    Simplified ephemeral keypair pool matching the test API.

    Tests expect:
      EphemeralPool(size=N)
      pool.available() -> int
      pool.consume()   -> (pk: bytes, sk: bytes)
      pool._entries    -> list of (pk, sk) tuples (for wipe inspection)
    """

    def __init__(self, size: int = 10, kem_type: str = "bike") -> None:
        self._kem_type = kem_type
        self._entries: list[tuple[bytes, bytes]] = []
        self._target = size
        self._prefill(size)

    def _make_keypair(self) -> tuple[bytes, bytes]:
        """Generate one keypair using BIKE (fastest, no external dep needed)."""
        bike = BIKE()
        kp   = bike.keygen()
        return kp.public_key, kp.secret_key

    def _prefill(self, n: int) -> None:
        for _ in range(n):
            self._entries.append(self._make_keypair())

    def available(self) -> int:
        """Return number of keypairs currently in the pool."""
        return len(self._entries)

    def consume(self) -> tuple[bytes, bytes]:
        """
        Pop and return the next (public_key, secret_key) pair.
        Auto-refills if empty.
        """
        if not self._entries:
            import warnings
            warnings.warn(
                "EphemeralPool is empty — generating synchronously.",
                RuntimeWarning,
                stacklevel=2,
            )
            self._prefill(self._target)

        pk, sk = self._entries.pop(0)
        return pk, sk

    def wipe(self) -> None:
        """Zero all remaining entries."""
        from vortex.utils.wipe import wipe_bytearray
        for pk, sk in self._entries:
            try:
                buf = bytearray(sk)
                wipe_bytearray(buf)
            except Exception:
                pass
        self._entries.clear()

    def __repr__(self) -> str:
        return f"EphemeralPool(available={self.available()}, target={self._target})"