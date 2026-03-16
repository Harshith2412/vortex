"""
vortex/kem/__init__.py

Post-quantum KEM wrappers and ephemeral keypair pool.

  MLKEM         → ML-KEM-1024 (NIST FIPS 203) — lattice-based
  BIKE          → BIKE-L3 — code-based (syndrome decoding)
  EphemeralPool → Pre-generated ephemeral keypair pool for PFS

The two independent KEM assumptions feed the dual-encapsulation
handshake: breaking one does NOT break the session key.

Import directly:
    from vortex.kem import MLKEM, BIKE, EphemeralPool
"""

from vortex.kem.mlkem import MLKEM
from vortex.kem.bike  import BIKE
from vortex.kem.pool  import EphemeralPool

__all__ = ["MLKEM", "BIKE", "EphemeralPool"]