"""
vortex/handlers/directory.py

Directory encryption: per-file keys derived from MSK + filepath.

Design
------
  - Each file inside the directory is encrypted independently using
    VORTEX-SC-CBC with a per-file key:
        file_key_i = SHAKE-256(MSK || filepath_i || dir_nonce)[:64]
    This means all files are bound to the same session, but compromising
    one file key does not expose any other file's key.
  - The directory nonce (256-bit random) is stored in the envelope header
    and is the same for every file in a single encrypt() call.
  - The payload is a serialised manifest of (filepath, encrypted_blob)
    pairs so the entire directory can be reconstructed on decrypt().

Envelope payload layout:
  [4B ] file_count                      (big-endian uint32)
  For each file i:
    [2B ] path_len_i                    (big-endian uint16)
    [NB ] path_i                        (UTF-8 encoded relative filepath)
    [4B ] blob_len_i                    (big-endian uint32)
    [NB ] blob_i                        (full FileHandler envelope for that file)

Usage
-----
  handler = DirectoryHandler(session)

  # files = { "relative/path.txt": b"file bytes", ... }
  envelope = handler.encrypt(files)
  recovered = handler.decrypt(envelope)   # → same dict
"""

from __future__ import annotations

import os
import struct

from vortex.session.bootstrap import VortexSession
from vortex.modes.cbc         import VortexCBC
from vortex.auth.mac          import VortexMAC
from vortex.envelope.header   import EnvelopeHeader
from vortex.envelope.parser   import EnvelopeParser
from vortex.envelope.types    import ObjectType
from vortex.utils.constants   import NONCE_SIZE
from vortex.exceptions        import VortexTagMismatchError, VortexPayloadError


def _derive_file_key(msk: bytes, filepath: str, dir_nonce: bytes) -> bytes:
    """Derive a 512-bit (64-byte) per-file encryption key."""
    from hashlib import shake_256
    h = shake_256()
    h.update(msk)
    h.update(filepath.encode("utf-8"))
    h.update(dir_nonce)
    return h.digest(64)  # 512-bit key for VORTEX-SC


class DirectoryHandler:
    """Encrypt / decrypt an entire directory (mapping of path → bytes)."""

    def __init__(self, session: VortexSession) -> None:
        self._session = session

    # ------------------------------------------------------------------
    # Encrypt
    # ------------------------------------------------------------------

    def encrypt(self, files: dict[str, bytes]) -> bytes:
        """
        Encrypt a collection of files.

        Parameters
        ----------
        files : dict[str, bytes]
            Mapping of relative file path → raw file bytes.

        Returns
        -------
        bytes
            Single VORTEX envelope containing the full directory manifest.
        """
        auth_key  = self._session.auth_key
        msk       = self._session.msk
        dir_nonce = os.urandom(NONCE_SIZE)   # shared across all files

        # Build manifest
        payload = struct.pack(">I", len(files))
        for filepath, data in files.items():
            file_key   = _derive_file_key(msk, filepath, dir_nonce)
            # Each file gets its own random IV
            file_iv    = os.urandom(NONCE_SIZE)
            ciphertext = VortexCBC(file_key).encrypt(data, file_iv)
            # Store IV prepended to ciphertext so it travels with the blob
            blob       = file_iv + ciphertext

            path_bytes = filepath.encode("utf-8")
            payload   += struct.pack(">H", len(path_bytes))
            payload   += path_bytes
            payload   += struct.pack(">I", len(blob))
            payload   += blob

        # MAC over dir_nonce || payload (dir_nonce authenticates key derivation)
        tag = VortexMAC(auth_key).compute(dir_nonce + payload)

        header = EnvelopeHeader(
            object_type=ObjectType.DIRECTORY,
            nonce=dir_nonce,
            ct_kem=self._session.ct_kem,
            ct_bike=self._session.ct_bike,
            tag=tag,
        )
        return header.serialize() + payload

    # ------------------------------------------------------------------
    # Decrypt
    # ------------------------------------------------------------------

    def decrypt(self, envelope: bytes) -> dict[str, bytes]:
        """
        Decrypt a directory envelope.

        Returns
        -------
        dict[str, bytes]
            Mapping of relative file path → decrypted file bytes.

        Raises
        ------
        VortexTagMismatchError  — MAC verification failed.
        VortexPayloadError      — Manifest structure is invalid.
        """
        header, payload = EnvelopeParser.parse(envelope)
        auth_key        = self._session.auth_key
        msk             = self._session.msk
        dir_nonce       = header.nonce

        # 1. Verify MAC
        expected_tag = VortexMAC(auth_key).compute(dir_nonce + payload)
        if not VortexMAC.constant_time_compare(header.tag, expected_tag):
            raise VortexTagMismatchError(
                "Directory MAC verification failed — envelope may be tampered."
            )

        # 2. Parse manifest
        offset = 0

        if len(payload) < 4:
            raise VortexPayloadError("Directory payload too short.")

        file_count = struct.unpack_from(">I", payload, offset)[0]; offset += 4
        files: dict[str, bytes] = {}

        for i in range(file_count):
            if offset + 2 > len(payload):
                raise VortexPayloadError(f"Truncated path length at file {i}.")
            path_len = struct.unpack_from(">H", payload, offset)[0]; offset += 2

            if offset + path_len > len(payload):
                raise VortexPayloadError(f"Truncated path bytes at file {i}.")
            filepath = payload[offset:offset + path_len].decode("utf-8"); offset += path_len

            if offset + 4 > len(payload):
                raise VortexPayloadError(f"Truncated blob length at file {i}.")
            blob_len = struct.unpack_from(">I", payload, offset)[0]; offset += 4

            if offset + blob_len > len(payload):
                raise VortexPayloadError(f"Truncated blob at file {i}.")
            blob = payload[offset:offset + blob_len]; offset += blob_len

            # First NONCE_SIZE bytes of blob are the file IV
            if len(blob) < NONCE_SIZE:
                raise VortexPayloadError(f"Blob too short to contain IV at file {i}.")
            file_iv    = blob[:NONCE_SIZE]
            ciphertext = blob[NONCE_SIZE:]

            file_key        = _derive_file_key(msk, filepath, dir_nonce)
            files[filepath] = VortexCBC(file_key).decrypt(ciphertext, file_iv)

        return files