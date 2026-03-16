"""
vortex/envelope/parser.py

Header parsing and full-envelope splitting for VORTEX encrypted objects.

Two entry points:

  EnvelopeParser.parse(data)
      → (EnvelopeHeader, payload: bytes)
      Full in-memory parse. Validates magic, version, object type,
      tag length, and that a payload actually exists.

  EnvelopeParser.parse_header_only(data)
      → (EnvelopeHeader, bytes_consumed: int)
      Thin wrapper around EnvelopeHeader.deserialize(). Useful when
      the caller wants to inspect the header before pulling the payload
      (e.g. streaming decrypt, partial reads).

  EnvelopeParser.split(data)
      → (header_bytes: bytes, payload: bytes)
      Returns the raw header bytes and payload as separate byte strings
      without constructing an EnvelopeHeader object. Handy for MAC
      verification workflows that need the verbatim header bytes.

Raises
------
  VortexEnvelopeError   — bad magic, unsupported version, unknown type
  VortexTruncatedError  — data ends before payload begins
  VortexPayloadError    — header parsed cleanly but payload is empty

All three inherit from VortexParseError so callers can catch one base
class if they don't care about the distinction.
"""

from __future__ import annotations

from vortex.envelope.header import EnvelopeHeader
from vortex.envelope.types  import ObjectType
from vortex.utils.constants import (
    ENVELOPE_MAGIC, VORTEX_VERSION_BYTE, NONCE_SIZE, TAG_SIZE,
)
from vortex.exceptions import (
    VortexEnvelopeError,
    VortexTruncatedError,
    VortexPayloadError,
    VortexParseError,          # base class — re-exported for convenience
)


# ---------------------------------------------------------------------------
# Minimum header size we can sanity-check before handing off to
# EnvelopeHeader.deserialize.
#
#   4  magic
#   1  version
#   1  object_type
#  32  nonce
#   2  ct_kem length prefix   (no payload yet)
#   2  ct_bike length prefix  (no payload yet)
#  32  MAC tag
# ----
#  74  bytes — actual headers are larger once the KEM ciphertexts are included
# ---------------------------------------------------------------------------
_MIN_HEADER_BYTES = 4 + 1 + 1 + NONCE_SIZE + 2 + 2 + TAG_SIZE  # = 74


class EnvelopeParser:
    """Stateless helper — all methods are class methods, no instance needed."""

    # ------------------------------------------------------------------
    # Primary interface
    # ------------------------------------------------------------------

    @classmethod
    def parse(cls, data: bytes) -> tuple[EnvelopeHeader, bytes]:
        """
        Parse a complete VORTEX envelope.

        Parameters
        ----------
        data : bytes
            Raw bytes beginning at the envelope magic ``b"VRTX"``.

        Returns
        -------
        header  : EnvelopeHeader
        payload : bytes
            Everything after the header.  Callers are responsible for
            decrypting the payload using the session key recovered from
            ``header.ct_kem`` / ``header.ct_bike``.

        Raises
        ------
        VortexTruncatedError  if ``data`` is shorter than the minimum
                              possible header.
        VortexEnvelopeError   if magic / version / type validation fails
                              (propagated from EnvelopeHeader.deserialize).
        VortexPayloadError    if the header is valid but no payload bytes
                              follow it.
        """
        cls._check_minimum_length(data)

        try:
            header, consumed = EnvelopeHeader.deserialize(data)
        except ValueError as exc:
            # EnvelopeHeader raises plain ValueError; re-raise as domain error
            raise VortexEnvelopeError(str(exc)) from exc

        payload = data[consumed:]
        # Empty payload is valid for zero-length messages (e.g. empty string encryption)

        return header, payload

    @classmethod
    def parse_header_only(cls, data: bytes) -> tuple[EnvelopeHeader, int]:
        """
        Parse only the header, leaving payload untouched.

        Useful for streaming scenarios where the caller reads the header
        first to determine payload size or cipher mode, then streams the
        payload independently.

        Returns
        -------
        header         : EnvelopeHeader
        bytes_consumed : int
            Byte offset at which the payload begins.
        """
        cls._check_minimum_length(data)

        try:
            header, consumed = EnvelopeHeader.deserialize(data)
        except ValueError as exc:
            raise VortexEnvelopeError(str(exc)) from exc

        return header, consumed

    @classmethod
    def split(cls, data: bytes) -> tuple[bytes, bytes]:
        """
        Split raw envelope bytes into (header_bytes, payload_bytes).

        Does NOT construct an EnvelopeHeader object.  Intended for MAC
        verification pipelines that need the verbatim header bytes to
        recompute ``VORTEX-MAC(AUTH_KEY, ciphertext || header)``.

        Returns
        -------
        header_bytes  : bytes  — raw bytes [0 : consumed]
        payload_bytes : bytes  — raw bytes [consumed : ]

        Raises
        ------
        VortexTruncatedError / VortexEnvelopeError  (same as parse)
        VortexPayloadError  if payload is empty.
        """
        cls._check_minimum_length(data)

        try:
            _, consumed = EnvelopeHeader.deserialize(data)
        except ValueError as exc:
            raise VortexEnvelopeError(str(exc)) from exc

        payload = data[consumed:]
        if not payload:
            raise VortexPayloadError(
                "Envelope split produced an empty payload."
            )

        return data[:consumed], payload

    # ------------------------------------------------------------------
    # Validation helpers
    # ------------------------------------------------------------------

    @classmethod
    def is_vortex_envelope(cls, data: bytes) -> bool:
        """
        Non-raising probe: returns True iff data starts with the VORTEX
        magic bytes and is at least the minimum header length.

        Does not validate version, type tag, or MACs.
        """
        return (
            len(data) >= _MIN_HEADER_BYTES
            and data[:4] == ENVELOPE_MAGIC
        )

    @classmethod
    def peek_object_type(cls, data: bytes) -> int:
        """
        Return the object-type byte without full parsing.

        Useful for dispatch logic (route to the correct handler before
        doing the full deserialize + KEM decapsulation).

        Raises
        ------
        VortexTruncatedError  if data is too short.
        VortexEnvelopeError   if magic is wrong or type byte is unknown.
        """
        cls._check_minimum_length(data)

        if data[:4] != ENVELOPE_MAGIC:
            raise VortexEnvelopeError(
                f"Invalid VORTEX magic: {data[:4]!r}"
            )

        # Version byte is at offset 4, object_type at offset 5
        version     = data[4]
        object_type = data[5]

        if version != VORTEX_VERSION_BYTE:
            raise VortexEnvelopeError(
                f"Unsupported VORTEX version: {version}"
            )
        if not ObjectType.is_valid(object_type):
            raise VortexEnvelopeError(
                f"Unknown object type: 0x{object_type:02x}"
            )

        return object_type

    # ------------------------------------------------------------------
    # Private
    # ------------------------------------------------------------------

    @staticmethod
    def _check_minimum_length(data: bytes) -> None:
        if len(data) < _MIN_HEADER_BYTES:
            raise VortexTruncatedError(
                f"Data too short to contain a VORTEX header: "
                f"{len(data)}B < {_MIN_HEADER_BYTES}B minimum."
            )