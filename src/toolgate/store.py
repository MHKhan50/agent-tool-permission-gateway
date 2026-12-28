"""Keeping the gateway's state on disk, for use inside a real application.

- `save_ledger` / `load_ledger`: grants (with revocations and delegation links) as a JSON file.
- `FileAuditLog`: the same hash-chained audit log, written through to a JSON-lines file as each decision is made,
  and continued (not restarted) when the application starts again.
- `write_anchor` / `read_anchor`: the latest head hash in a separate file (ideally somewhere the agent cannot
  write), so that records cut off the end of the log are detected by `verify_file`.
"""

from __future__ import annotations

import itertools
import json
from pathlib import Path
from typing import Optional, Tuple, Union

from .audit import AuditLog
from .capability import Grant, Ledger, Scope

PathLike = Union[str, Path]


def save_ledger(ledger: Ledger, path: PathLike) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    grants = [
        {
            "id": g.id,
            "holder": g.holder,
            "scope": str(g.scope),
            "expires": g.expires,
            "parent": g.parent,
            "revoked": g.revoked,
            "children": list(g.children),
        }
        for g in ledger.grants.values()
    ]
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps({"version": 1, "grants": grants}, indent=2), encoding="utf-8")
    tmp.replace(p)  # atomic on the same disk: a crash never leaves half a ledger
    return p


def load_ledger(path: PathLike) -> Ledger:
    led = Ledger()
    p = Path(path)
    if not p.exists():
        return led
    data = json.loads(p.read_text(encoding="utf-8"))
    for d in data.get("grants", []):
        led._add(
            Grant(
                d["id"],
                d["holder"],
                Scope.parse(d["scope"]),
                d["expires"],
                d.get("parent"),
                d.get("revoked", False),
                list(d.get("children", [])),
            )
        )
    led._ids = itertools.count(max(led.grants, default=0) + 1)
    return led


class FileAuditLog(AuditLog):
    """An audit log that appends every record to a JSON-lines file and resumes the chain from it."""

    def __init__(self, path: PathLike):
        super().__init__()
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self.records.append(json.loads(line))
            ok, why = AuditLog.verify(self.records)
            if not ok:
                raise ValueError(f"audit log {self.path} failed verification: {why}")

    def append(self, **body):
        rec = super().append(**body)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
        return rec


def write_anchor(log: AuditLog, path: PathLike) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(log.head + "\n", encoding="utf-8")
    return log.head


def read_anchor(path: PathLike) -> Optional[str]:
    p = Path(path)
    return p.read_text(encoding="utf-8").strip() if p.exists() else None


def verify_file(path: PathLike, anchor: Optional[str] = None) -> Tuple[bool, str, int]:
    """Checks a JSON-lines audit file; returns (ok, reason, number of records)."""
    lines = [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines() if x.strip()]
    ok, why = AuditLog.verify(lines, anchor)
    return ok, why, len(lines)
