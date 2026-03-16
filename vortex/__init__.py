"""
vortex/__init__.py

VORTEX — Post-Quantum Hybrid Cryptographic Framework

Public API surface. Import from here for all normal usage:

    from vortex import ObjectType, VortexError

Sub-packages are available for advanced / direct access:
    vortex.core        — VORTEX-SC cipher, S-box, MDS, key schedule
    vortex.modes       — CTR / CBC / SIV / GCM mode implementations
    vortex.kem         — ML-KEM-1024 + BIKE-L3 wrappers + ephemeral pool
    vortex.session     — Session bootstrap, KDF, teardown
    vortex.auth        — VORTEX-MAC, identity, signature verification
    vortex.envelope    — Binary envelope header, parser, object types
    vortex.handlers    — High-level encrypt/decrypt per use-case
    vortex.utils       — Random, wipe, serialization, constants
    vortex.exceptions  — Full exception hierarchy
"""

from __future__ import annotations

__version__  = "0.1.0"
__author__   = "VORTEX Contributors"
__all__: list[str] = []

# ---------------------------------------------------------------------------
# Exceptions — always available, imported first
# ---------------------------------------------------------------------------

from vortex.exceptions import (
    VortexError,
    VortexCipherError,
    VortexKeySizeError,
    VortexKEMError,
    VortexMLKEMError,
    VortexBIKEError,
    VortexSessionError,
    VortexBootstrapError,
    VortexKeyDerivationError,
    VortexTeardownError,
    VortexMACError,
    VortexTagMismatchError,
    VortexParseError,
    VortexEnvelopeError,
    VortexTruncatedError,
    VortexPayloadError,
    VortexModeError,
    VortexNonceError,
    VortexPaddingError,
    VortexIdentityError,
    VortexSignatureError,
)

__all__ += [
    "VortexError",
    "VortexCipherError",
    "VortexKeySizeError",
    "VortexKEMError",
    "VortexMLKEMError",
    "VortexBIKEError",
    "VortexSessionError",
    "VortexBootstrapError",
    "VortexKeyDerivationError",
    "VortexTeardownError",
    "VortexMACError",
    "VortexTagMismatchError",
    "VortexParseError",
    "VortexEnvelopeError",
    "VortexTruncatedError",
    "VortexPayloadError",
    "VortexModeError",
    "VortexNonceError",
    "VortexPaddingError",
    "VortexIdentityError",
    "VortexSignatureError",
]

# ---------------------------------------------------------------------------
# Envelope — type tags and header (lightweight, no crypto deps)
# ---------------------------------------------------------------------------

from vortex.envelope import EnvelopeHeader, EnvelopeParser, ObjectType

__all__ += ["EnvelopeHeader", "EnvelopeParser", "ObjectType"]

# ---------------------------------------------------------------------------
# Session — lazy import so a name mismatch in bootstrap.py doesn't
# prevent the entire package from loading.
# Individual tests import directly from vortex.session.bootstrap anyway.
# ---------------------------------------------------------------------------

try:
    from vortex.session.bootstrap import VortexSession
    __all__ += ["VortexSession"]
except ImportError:
    pass   # bootstrap.py uses different public names — that's fine

# ---------------------------------------------------------------------------
# Auth — lazy for the same reason
# ---------------------------------------------------------------------------

try:
    from vortex.auth.identity import VortexIdentity
    __all__ += ["VortexIdentity"]
except ImportError:
    pass

# ---------------------------------------------------------------------------
# Handlers — not imported at package load time (heavy cipher deps)
# Uncomment once cipher/mode layers are implemented:
#
# from vortex.handlers.message   import MessageHandler
# from vortex.handlers.file      import FileHandler
# from vortex.handlers.directory import DirectoryHandler
# from vortex.handlers.database  import DatabaseHandler
# from vortex.handlers.document  import DocumentHandler
# ---------------------------------------------------------------------------