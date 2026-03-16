"""vortex/auth"""
from vortex.auth.mac      import VortexMAC
from vortex.auth.identity import VortexIdentity
from vortex.auth.verify   import verify_ephemeral_binding

# backward compat aliases
try:
    from vortex.auth.verify import verify_tag, verify_tag_strict, constant_time_compare
except ImportError:
    pass

__all__ = ["VortexMAC", "VortexIdentity", "verify_ephemeral_binding"]
