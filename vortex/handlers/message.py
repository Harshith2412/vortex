"""
vortex/handlers/message.py

Real-time message encryption via VORTEX-SC-CTR + VORTEX-MAC.

Design
------
  - Stream-friendly: no padding, parallelisable decryption.
  - Each message gets a fresh 256-bit nonce from secure random.
  - MAC is computed over (nonce || ciphertext) BEFORE the envelope
    header is assembled, so the tag covers both the KEM ciphertexts
    and the actual payload bytes.
  - Decryption verifies the MAC first (authenticate-then-decrypt);
    plaintext is NEVER returned on a tag mismatch.

Envelope layout (after EnvelopeHeader):
  [ ciphertext bytes ]          ← raw CTR output, no padding

Usage
-----
  session = VortexSession.bootstrap(peer_pub_lwe, peer_pub_bike)
  handler = MessageHandler(session)

  envelope = handler.encrypt(b"hello world")
  plaintext = handler.decrypt(envelope)
"""

from __future__ import annotations

import os

from vortex.session.bootstrap  import VortexSession
from vortex.modes.ctr          import VortexCTR
from vortex.auth.mac           import VortexMAC
from vortex.envelope.header    import EnvelopeHeader
from vortex.envelope.parser    import EnvelopeParser
from vortex.envelope.types     import ObjectType
from vortex.utils.constants    import NONCE_SIZE
from vortex.exceptions         import VortexTagMismatchError


class MessageHandler:
    """Encrypt / decrypt real-time messages over an active VortexSession."""

    def __init__(self, session: VortexSession) -> None:
        self._session = session

    # ------------------------------------------------------------------
    # Encrypt
    # ------------------------------------------------------------------

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encrypt a message.

        Parameters
        ----------
        plaintext : bytes
            Raw message bytes.

        Returns
        -------
        bytes
            Complete VORTEX envelope (header + ciphertext).
        """
        nonce = os.urandom(NONCE_SIZE)
        enc_key, auth_key = self._session.msk, self._session.auth_key

        # 1. Encrypt
        ciphertext = VortexCTR(enc_key).encrypt(plaintext, nonce)

        # 2. MAC over nonce || ciphertext
        tag = VortexMAC(auth_key).compute(nonce + ciphertext)

        # 3. Assemble envelope
        header = EnvelopeHeader(
            object_type=ObjectType.MESSAGE,
            nonce=nonce,
            ct_kem=self._session.ct_kem,
            ct_bike=self._session.ct_bike,
            tag=tag,
        )
        return header.serialize() + ciphertext

    # ------------------------------------------------------------------
    # Decrypt
    # ------------------------------------------------------------------

    def decrypt(self, envelope: bytes) -> bytes:
        """
        Decrypt a message envelope.

        Raises
        ------
        VortexTagMismatchError
            If MAC verification fails. The returned plaintext is never
            accessible when this exception is raised.
        VortexEnvelopeError / VortexTruncatedError
            If the envelope header is malformed.
        """
        header, ciphertext = EnvelopeParser.parse(envelope)
        enc_key, auth_key  = self._session.msk, self._session.auth_key

        # 1. Verify MAC before touching ciphertext
        expected_tag = VortexMAC(auth_key).compute(header.nonce + ciphertext)
        if not VortexMAC.constant_time_compare(header.tag, expected_tag):
            raise VortexTagMismatchError(
                "Message MAC verification failed — envelope may be tampered."
            )

        # 2. Decrypt
        return VortexCTR(enc_key).decrypt(ciphertext, header.nonce)