"""
vortex/utils/constants.py

Framework-wide constants for VORTEX.
All size values are in bytes unless noted.
"""

# ── Magic / versioning ────────────────────────────────────────────────────
ENVELOPE_MAGIC       = b"VRTX"
VORTEX_VERSION_BYTE  = 0x01

# ── Sizes ─────────────────────────────────────────────────────────────────
BLOCK_SIZE  = 32    # 256-bit VORTEX-SC block
KEY_SIZE    = 64    # 512-bit master/session key
NONCE_SIZE  = 32    # 256-bit nonce / IV
TAG_SIZE    = 32    # 256-bit VORTEX-MAC tag
SALT_SIZE   = 32    # 256-bit KDF salt

# ── KDF domain separation tags ────────────────────────────────────────────
# Both names exist so old and new code both work
VORTEX_DOMAIN_TAG = b"VORTEX-v1-MSK-DERIVATION-2025"
VORTEX_DOMAIN_KDF = b"VORTEX-v1-MSK-DERIVATION-2025"

# ── Session / KDF constants ───────────────────────────────────────────────
MSK_SIZE       = 64    # 512-bit Master Session Key
ENC_KEY_SIZE   = 32    # 256-bit encryption key  (MSK[0:32])
AUTH_KEY_SIZE  = 32    # 256-bit auth key         (MSK[32:64])

ROLE_INITIATOR = b"INITIATOR"
ROLE_RESPONDER = b"RESPONDER"

# ── Envelope object-type tags ─────────────────────────────────────────────
TYPE_MESSAGE   = 0x01
TYPE_FILE      = 0x02
TYPE_DATABASE  = 0x03
TYPE_DOCUMENT  = 0x04
TYPE_DIRECTORY = 0x05

TYPE_NAMES: dict[int, str] = {
    TYPE_MESSAGE:   "MESSAGE",
    TYPE_FILE:      "FILE",
    TYPE_DATABASE:  "DATABASE",
    TYPE_DOCUMENT:  "DOCUMENT",
    TYPE_DIRECTORY: "DIRECTORY",
}

# ── Cipher / mode parameters ──────────────────────────────────────────────
VORTEX_SC_ROUNDS   = 24        # number of Feistel-SPN rounds
VORTEX_SC_BRANCHES = 4         # Type-II Generalized Feistel branches
CBC_CHUNK_SIZE     = 1 << 20   # 1 MB per file chunk
VORTEX_DOMAIN_MAC = b"VORTEX-v1-MAC-2025"
# ── Mode domain separation tags ───────────────────────────────────────────────
VORTEX_DOMAIN_CTR = b"VORTEX-v1-CTR-2025"
VORTEX_DOMAIN_CBC = b"VORTEX-v1-CBC-2025"
VORTEX_DOMAIN_SIV = b"VORTEX-v1-SIV-2025"
VORTEX_DOMAIN_GCM = b"VORTEX-v1-GCM-2025"
VORTEX_DOMAIN_MAC = b"VORTEX-v1-MAC-2025"

# ── File / chunk sizes ────────────────────────────────────────────────────────
FILE_CHUNK_SIZE  = 1 << 20   # 1 MB  (alias for CBC_CHUNK_SIZE)
CHUNK_SIZE       = 1 << 20   # 1 MB

# ── GCM / AEAD ────────────────────────────────────────────────────────────────
GCM_TAG_SIZE     = 32        # 256-bit GCM authentication tag

# ── Padding ───────────────────────────────────────────────────────────────────
PAD_BYTE              = 0x80   # ISO/IEC 7816-4 padding marker

# ── Additional domain tags ────────────────────────────────────────────────────
VORTEX_DOMAIN_CHUNK   = b"VORTEX-v1-CHUNK-IV-2025"
VORTEX_DOMAIN_FILE    = b"VORTEX-v1-FILE-2025"
VORTEX_DOMAIN_DIR     = b"VORTEX-v1-DIR-2025"
VORTEX_DOMAIN_DB      = b"VORTEX-v1-DB-2025"
VORTEX_DOMAIN_DOC     = b"VORTEX-v1-DOC-2025"
VORTEX_DOMAIN_MSG     = b"VORTEX-v1-MSG-2025"
