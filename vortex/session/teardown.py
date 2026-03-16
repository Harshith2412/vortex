"""
vortex/session/teardown.py

Secure session teardown and key wiping for VORTEX.
Ensures PFS by wiping all ephemeral session material after use.
"""

from __future__ import annotations
from vortex.session.bootstrap import SessionContext
from vortex.utils.wipe import wipe_bytes, wipe_bytearray
import gc


def teardown_session(ctx: SessionContext) -> None:
    """
    Securely wipe all session key material.

    After calling this, past session is protected even if long-term
    keys are later compromised (Perfect Forward Secrecy).

    Args:
        ctx: SessionContext to wipe
    """
    ctx.wipe()
    del ctx
    gc.collect()


def wipe_secret_keys(mlkem_sk: bytes, bike_sk: bytes) -> None:
    """
    Wipe ephemeral secret keys after session establishment.
    Call immediately after decapsulation is complete.
    """
    wipe_bytes(mlkem_sk)
    wipe_bytes(bike_sk)