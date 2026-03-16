"""
vortex/envelope/types.py

Use-case type tags for VORTEX envelope headers.
"""
from __future__ import annotations
from vortex.utils.constants import (
    TYPE_MESSAGE, TYPE_FILE, TYPE_DATABASE, TYPE_DOCUMENT, TYPE_DIRECTORY, TYPE_NAMES
)

class ObjectType:
    MESSAGE   = TYPE_MESSAGE
    FILE      = TYPE_FILE
    DATABASE  = TYPE_DATABASE
    DOCUMENT  = TYPE_DOCUMENT
    DIRECTORY = TYPE_DIRECTORY

    @staticmethod
    def name(type_tag: int) -> str:
        return TYPE_NAMES.get(type_tag, f"UNKNOWN(0x{type_tag:02x})")

    @staticmethod
    def is_valid(type_tag: int) -> bool:
        return type_tag in TYPE_NAMES