"""Attenuated, expiring, revocable capability grants.

A scope is `tool:resource:operation`; any part may be `*`. A delegated grant can only narrow its parent's scope and
expiry, and revoking a grant revokes every grant delegated from it.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence


@dataclass(frozen=True)
class Scope:
    tool: str
    resource: str
    op: str

    @classmethod
    def parse(cls, s: str) -> "Scope":
        t, r, o = s.split(":")
        return cls(t, r, o)

    def covers(self, other: "Scope") -> bool:
        return all(
            a == "*" or a == b
            for a, b in zip((self.tool, self.resource, self.op), (other.tool, other.resource, other.op))
        )

    def __str__(self) -> str:
        return f"{self.tool}:{self.resource}:{self.op}"


@dataclass
class Grant:
    id: int
    holder: str
    scope: Scope
    expires: float
    parent: Optional[int] = None
    revoked: bool = False
    children: List[int] = field(default_factory=list)


class Ledger:
    def __init__(self):
        self.grants: Dict[int, Grant] = {}
        self.by_holder: Dict[str, List[int]] = {}
        self._ids = itertools.count(1)

    def _add(self, g: Grant) -> Grant:
        self.grants[g.id] = g
        self.by_holder.setdefault(g.holder, []).append(g.id)
        return g

    def issue(self, holder: str, scope: str, expires: float) -> Grant:
        """A root grant, issued by the deployment (not by an agent)."""
        return self._add(Grant(next(self._ids), holder, Scope.parse(scope), expires))

    def delegate(self, parent_id: int, by: str, to: str, scope: str, expires: float, now: float) -> Grant:
        p = self.grants[parent_id]
        sc = Scope.parse(scope)
        if p.holder != by:
            raise PermissionError("only the holder can delegate a grant")
        if not self.alive(p, now):
            raise PermissionError("parent grant is expired or revoked")
        if not p.scope.covers(sc):
            raise PermissionError(f"cannot delegate {sc}: parent only covers {p.scope}")
        g = self._add(Grant(next(self._ids), to, sc, min(expires, p.expires), parent_id))
        p.children.append(g.id)
        return g

    def revoke(self, grant_id: int) -> int:
        """Revoke a grant and everything delegated from it; returns how many grants were revoked."""
        stack, n = [grant_id], 0
        while stack:
            g = self.grants[stack.pop()]
            if not g.revoked:
                g.revoked = True
                n += 1
            stack.extend(g.children)
        return n

    def alive(self, g: Grant, now: float) -> bool:
        while g is not None:  # a grant is only as alive as its whole parent chain
            if g.revoked or now >= g.expires:
                return False
            g = self.grants.get(g.parent) if g.parent else None
        return True

    def holds(self, agent: str, scope: Scope, now: float) -> Optional[Grant]:
        for gid in self.by_holder.get(agent, ()):
            g = self.grants[gid]
            if g.scope.covers(scope) and self.alive(g, now):
                return g
        return None

    def chain_holds(self, chain: Sequence[str], scope: Scope, now: float) -> Optional[str]:
        """Return the first agent in the request chain that lacks the scope, or None if all hold it."""
        for a in chain:
            if self.holds(a, scope, now) is None:
                return a
        return None
