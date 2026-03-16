"""
vortex/exceptions.py

Exception hierarchy for the VORTEX cryptographic framework.

All VORTEX exceptions inherit from VortexError so callers can catch
the entire family with a single except clause when needed.

Hierarchy
---------
VortexError                         ← base for everything
│
├── VortexCipherError               ← VORTEX-SC block cipher faults
│   └── VortexKeySizeError          ← wrong key / block size passed in
│
├── VortexKEMError                  ← KEM encaps / decaps failures
│   ├── VortexMLKEMError            ← ML-KEM-1024 specific
│   └── VortexBIKEError             ← BIKE-L3 specific
│
├── VortexSessionError              ← session lifecycle faults
│   ├── VortexBootstrapError        ← handshake / key exchange failure
│   ├── VortexKeyDerivationError    ← MSK / KDF derivation failure
│   └── VortexTeardownError         ← key wipe / session cleanup failure
│
├── VortexMACError                  ← authentication / integrity faults
│   └── VortexTagMismatchError      ← MAC verification failed (tampered data)
│
├── VortexParseError                ← envelope parsing faults
│   ├── VortexEnvelopeError         ← bad magic, unsupported version, unknown type
│   ├── VortexTruncatedError        ← data too short to contain a valid header
│   └── VortexPayloadError          ← header valid but payload is empty / missing
│
├── VortexModeError                 ← cipher mode operation faults
│   ├── VortexNonceError            ← nonce size / reuse violation
│   └── VortexPaddingError          ← CBC padding fault
│
└── VortexIdentityError             ← long-term keypair / certificate faults
    └── VortexSignatureError        ← signature verification failed
"""

from __future__ import annotations


# ---------------------------------------------------------------------------
# Base
# ---------------------------------------------------------------------------

class VortexError(Exception):
    """Base class for all VORTEX framework exceptions."""


# ---------------------------------------------------------------------------
# Cipher
# ---------------------------------------------------------------------------

class VortexCipherError(VortexError):
    """Raised for VORTEX-SC block cipher faults."""

class VortexKeySizeError(VortexCipherError):
    """Raised when a key or block of the wrong size is passed to VORTEX-SC."""


# ---------------------------------------------------------------------------
# KEM
# ---------------------------------------------------------------------------

class VortexKEMError(VortexError):
    """Raised for KEM encapsulation / decapsulation failures."""

class VortexMLKEMError(VortexKEMError):
    """Raised for ML-KEM-1024 specific failures."""

class VortexBIKEError(VortexKEMError):
    """Raised for BIKE-L3 specific failures."""


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------

class VortexSessionError(VortexError):
    """Raised for session lifecycle faults."""

class VortexBootstrapError(VortexSessionError):
    """Raised when the dual-KEM handshake fails to complete."""

class VortexKeyDerivationError(VortexSessionError):
    """Raised when MSK or sub-key derivation via SHAKE-256 fails."""

class VortexTeardownError(VortexSessionError):
    """Raised when secure key wiping or session cleanup fails."""


# ---------------------------------------------------------------------------
# MAC / Authentication
# ---------------------------------------------------------------------------

class VortexMACError(VortexError):
    """Raised for authentication or integrity faults."""

class VortexTagMismatchError(VortexMACError):
    """
    Raised when VORTEX-MAC verification fails.

    This indicates the ciphertext or header has been tampered with.
    Callers MUST discard the associated payload immediately on this exception.
    """


# ---------------------------------------------------------------------------
# Envelope / Parsing
# ---------------------------------------------------------------------------

class VortexParseError(VortexError):
    """Base for all envelope parsing faults."""

class VortexEnvelopeError(VortexParseError):
    """Raised for invalid magic bytes, unsupported version, or unknown object type."""

class VortexTruncatedError(VortexParseError):
    """Raised when data is too short to contain a valid VORTEX header."""

class VortexPayloadError(VortexParseError):
    """Raised when the header parses successfully but no payload bytes follow."""


# ---------------------------------------------------------------------------
# Mode
# ---------------------------------------------------------------------------

class VortexModeError(VortexError):
    """Raised for cipher mode operation faults."""

class VortexNonceError(VortexModeError):
    """Raised on nonce size violations or detected nonce reuse."""

class VortexPaddingError(VortexModeError):
    """Raised on CBC unpadding failure (corrupted or malformed block)."""


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

class VortexIdentityError(VortexError):
    """Raised for long-term keypair or certificate faults."""

class VortexSignatureError(VortexIdentityError):
    """Raised when ephemeral public key signature verification fails."""