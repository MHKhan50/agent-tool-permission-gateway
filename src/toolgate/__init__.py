"""A runtime permission gateway that sits between AI agents and the tools they call."""

from .audit import AuditLog
from .capability import Grant, Ledger, Scope
from .gateway import Decision, Gateway, Request
from .rules import ArgRule

__all__ = ["AuditLog", "ArgRule", "Decision", "Gateway", "Grant", "Ledger", "Request", "Scope"]
__version__ = "0.1.0"
