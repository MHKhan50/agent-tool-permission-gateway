"""Tamper-evident audit log: each record carries the SHA-256 of the previous one.

Editing, deleting or reordering any record breaks the chain. Cutting records off the end does not, unless the
latest head hash is also kept somewhere the agent cannot write (an "anchor").
"""

from __future__ import annotations

import hashlib
import json
from typing import Dict, List, Optional, Tuple

GENESIS = "0" * 64


def _digest(prev: str, body: Dict) -> str:
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()


class AuditLog:
    def __init__(self):
        self.records: List[Dict] = []

    @property
    def head(self) -> str:
        return self.records[-1]["hash"] if self.records else GENESIS

    def append(self, **body) -> Dict:
        rec = {"seq": len(self.records), "prev": self.head, "body": body}
        rec["hash"] = _digest(rec["prev"], {"seq": rec["seq"], "body": body})
        self.records.append(rec)
        return rec

    @staticmethod
    def verify(records: List[Dict], anchor: Optional[str] = None) -> Tuple[bool, str]:
        prev = GENESIS
        for i, r in enumerate(records):
            if r.get("seq") != i or r.get("prev") != prev:
                return False, f"chain broken at record {i}"
            if _digest(prev, {"seq": r["seq"], "body": r["body"]}) != r.get("hash"):
                return False, f"record {i} was altered"
            prev = r["hash"]
        if anchor is not None and prev != anchor:
            return False, "log does not end at the anchored head (records missing from the end)"
        return True, "ok"

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(r, sort_keys=True) for r in self.records)
