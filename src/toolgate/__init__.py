"""A runtime permission gateway that sits between AI agents and the tools they call."""

from .audit import AuditLog
from .capability import Grant, Ledger, Scope
from .gateway import Decision, Gateway, Request
from .resilience import CircuitBreaker, CircuitOpen, RetryPolicy
from .rules import ArgRule
from .screen import scan
from .store import FileAuditLog, load_ledger, read_anchor, save_ledger, verify_file, write_anchor

__all__ = [
    "AuditLog",
    "ArgRule",
    "CircuitBreaker",
    "CircuitOpen",
    "RetryPolicy",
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
    "scan",
    "verify_file",
    "write_anchor",
]
__version__ = "0.3.0"
