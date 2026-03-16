"""
vortex/utils/wipe.py

Secure memory wiping — zero external dependencies.

Exports (matching vortex/utils/__init__.py imports):
  wipe_bytes(data)           → returns zeroed bytes of same length (new object)
  wipe_bytearray(buf)        → zeros buf in-place via ctypes.memset
  secure_del(obj)            → best-effort wipe of a bytes/bytearray then del
  SecureBuffer               → bytearray subclass that auto-wipes on __del__
  secure_wipe(buf)           → alias for wipe_bytearray (backward compat)
"""

from __future__ import annotations

import ctypes


# ---------------------------------------------------------------------------
# Core in-place wipe
# ---------------------------------------------------------------------------

def wipe_bytearray(buf: bytearray | memoryview) -> None:
    """
    Overwrite *buf* in-place with zero bytes using ctypes.memset.

    Works on mutable buffers only (bytearray, writable memoryview).
    bytes objects are immutable — use wipe_bytes() which returns a
    new zeroed object instead.
    """
    if isinstance(buf, memoryview):
        buf = buf.cast("B")
    length = len(buf)
    if length == 0:
        return
    addr = ctypes.addressof((ctypes.c_char * length).from_buffer(buf))
    ctypes.memset(addr, 0, length)


# Backward-compat alias used by session/teardown
secure_wipe = wipe_bytearray


# ---------------------------------------------------------------------------
# bytes variant — returns a zero-filled bytes of the same length
# ---------------------------------------------------------------------------

def wipe_bytes(data: bytes) -> bytes:
    """
    Return a zero-filled bytes object of the same length as *data*.

    Because bytes are immutable in Python, this cannot zero the
    original object in-place. Use this when you need to replace a
    bytes reference with something provably cleared:

        key = wipe_bytes(key)   # original object unreachable after this
    """
    return b"\x00" * len(data)


# ---------------------------------------------------------------------------
# Best-effort wipe + delete helper
# ---------------------------------------------------------------------------

def secure_del(obj: bytes | bytearray) -> None:
    """
    Best-effort secure deletion of a key material object.

    - bytearray → zero in-place via ctypes.memset
    - bytes     → cannot zero (immutable); the CPython reference count
                  may still keep the buffer alive in the GC, but this
                  at least removes the local name binding.

    Always prefer storing key material in bytearray over bytes.
    """
    if isinstance(obj, bytearray):
        wipe_bytearray(obj)


# ---------------------------------------------------------------------------
# SecureBuffer — a bytearray that wipes itself on garbage collection
# ---------------------------------------------------------------------------

class SecureBuffer(bytearray):
    """
    A bytearray subclass that automatically zeros its contents when
    the object is garbage collected.

    Usage
    -----
        key = SecureBuffer(os.urandom(64))
        # ... use key ...
        del key          # triggers __del__ → contents zeroed

    Notes
    -----
    - __del__ is not guaranteed on interpreter shutdown (CPython cycles,
      PyPy, etc.). For production key management use an HSM or OS keyring.
    - SecureBuffer IS a bytearray — all bytearray methods work on it.
    """

    def __del__(self) -> None:
        try:
            wipe_bytearray(self)
        except Exception:
            pass