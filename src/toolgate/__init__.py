"""A runtime permission gateway that sits between AI agents and the tools they call."""

from .audit import AuditLog
from .capability import Grant, Ledger, Scope
from .gateway import Decision, Gateway, Request
from .rules import ArgRule
from .store import FileAuditLog, load_ledger, read_anchor, save_ledger, verify_file, write_anchor

__all__ = [
    "AuditLog",
    "ArgRule",
    "Decision",
    "FileAuditLog",
    "Gateway",
    "Grant",
    "Ledger",
    "Request",
    "Scope",
    "load_ledger",
    "read_anchor",
    "save_ledger",
    "verify_file",
    "write_anchor",
]
__version__ = "0.3.0"
