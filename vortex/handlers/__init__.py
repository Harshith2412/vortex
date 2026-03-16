"""
vortex/handlers/__init__.py

Use-case handler registry for the VORTEX framework.

Each handler exposes a symmetric encrypt() / decrypt() interface
over a live VortexSession. Mode selection is baked into each handler:

  MessageHandler   → VORTEX-SC-CTR  + streaming VORTEX-MAC
  FileHandler      → VORTEX-SC-CBC  chunked (1 MB chunks, per-chunk IV)
  DirectoryHandler → VORTEX-SC-CBC  per-file key derived from MSK + path
  DatabaseHandler  → VORTEX-SC-SIV  nonce-misuse resistant
  DocumentHandler  → VORTEX-SC-GCM  authenticated encryption + AAD
"""

from vortex.handlers.message   import MessageHandler
from vortex.handlers.file      import FileHandler
from vortex.handlers.directory import DirectoryHandler
from vortex.handlers.database  import DatabaseHandler
from vortex.handlers.document  import DocumentHandler

__all__ = [
    "MessageHandler",
    "FileHandler",
    "DirectoryHandler",
    "DatabaseHandler",
    "DocumentHandler",
]