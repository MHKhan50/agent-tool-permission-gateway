"""Argument rules: what a tool call's arguments may contain, checked against trusted context, not the prompt."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Sequence


@dataclass
class ArgRule:
    tool: str
    must_equal_context: Dict[str, str] = field(default_factory=dict)   # arg -> context key with the trusted value
    allowed: Dict[str, Sequence[Any]] = field(default_factory=dict)    # arg -> allowed values
    pattern: Dict[str, str] = field(default_factory=dict)              # arg -> full-match regex
    max_len: Dict[str, int] = field(default_factory=dict)              # arg -> maximum string length

    def check(self, args: Dict[str, Any], context: Dict[str, Any]) -> Optional[str]:
        for a, key in self.must_equal_context.items():
            if key not in context:
                return f"no trusted value for {a}"
            if args.get(a) != context[key]:
                return f"{a} does not match the trusted {key}"
        for a, vals in self.allowed.items():
            if args.get(a) not in vals:
                return f"{a} not in the allowed values"
        for a, rx in self.pattern.items():
            if not isinstance(args.get(a), str) or not re.fullmatch(rx, args[a]):
                return f"{a} has the wrong format"
        for a, n in self.max_len.items():
            if len(str(args.get(a, ""))) > n:
                return f"{a} is too long"
        return None
