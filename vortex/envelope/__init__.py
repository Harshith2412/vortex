"""
vortex/envelope/__init__.py

Public surface for the VORTEX envelope subsystem.

Exports:
  EnvelopeHeader  — binary header serialization / deserialization
  EnvelopeParser  — streaming header parser + payload splitter
  ObjectType      — use-case type tag constants + helpers
"""

from vortex.envelope.header import EnvelopeHeader
from vortex.envelope.parser import EnvelopeParser
from vortex.envelope.types  import ObjectType

__all__ = [
    "EnvelopeHeader",
    "EnvelopeParser",
    "ObjectType",
]