"""The gateway: every tool call from an agent passes through `Gateway.call`.

Order of checks: tool registered -> capability held by every agent in the chain -> argument rules -> rate limit ->
outward operations held for a human. Held calls are re-checked when approved, so a grant revoked while a call
waited is still refused. Every decision is written to the audit log.
"""

from __future__ import annotations

import itertools
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Set

from .audit import AuditLog
from .capability import Ledger, Scope
from .resilience import CircuitBreaker, CircuitOpen, RetryPolicy
from .rules import ArgRule
from .screen import scan


@dataclass
class Request:
    agent: str
    tool: str
    resource: str
    op: str
    args: Dict[str, Any] = field(default_factory=dict)
    chain: Sequence[str] = ()  # agents that asked for this call, outermost first (the agent itself is added)
    context: Dict[str, Any] = field(default_factory=dict)  # trusted values from the deployment, never from model text

    @property
    def scope(self) -> Scope:
        return Scope(self.tool, self.resource, self.op)


@dataclass
class Decision:
    status: str  # allowed | denied | held
    reason: str
    result: Any = None
    ticket: Optional[int] = None
    flags: List[str] = field(default_factory=list)  # prompt-injection signs found in the result (screen_outputs)
    attempts: int = 0


class Gateway:
    def __init__(
        self,
        ledger: Ledger,
        tools: Dict[str, Callable[..., Any]],
        rules: Sequence[ArgRule] = (),
        outward_ops: Set[str] = frozenset({"send", "post", "delete", "export", "grant"}),
        rate_limit: Optional[int] = None,
        rate_window: float = 60.0,
        clock: Callable[[], float] = None,
        hold_outward: bool = True,
        recheck_on_approve: bool = True,
        audit: Optional[AuditLog] = None,
        retry: Optional[RetryPolicy] = None,
        breaker: Optional[CircuitBreaker] = None,
        screen_outputs: bool = False,
    ):
        import time

        self.ledger, self.tools = ledger, tools
        self.rules: Dict[str, List[ArgRule]] = defaultdict(list)
        for r in rules:
            self.rules[r.tool].append(r)
        self.outward_ops, self.rate_limit, self.rate_window = set(outward_ops), rate_limit, rate_window
        self.clock = clock or time.time
        self.hold_outward, self.recheck_on_approve = hold_outward, recheck_on_approve
        self.audit = audit if audit is not None else AuditLog()  # e.g. store.FileAuditLog in an application
        self.pending: Dict[int, Request] = {}
        self._tickets = itertools.count(1)
        self._calls: Dict[tuple, Deque[float]] = defaultdict(deque)
        self.retry, self.breaker, self.screen_outputs = retry, breaker, screen_outputs
        self.tainted: Set[str] = set()  # agents that have seen a flagged tool output

    def _log(self, req: Request, d: Decision) -> Decision:
        self.audit.append(
            t=self.clock(),
            agent=req.agent,
            chain=list(req.chain),
            tool=req.tool,
            resource=req.resource,
            op=req.op,
            status=d.status,
            reason=d.reason,
            **({"flags": d.flags} if d.flags else {}),
        )
        return d

    def _authorize(self, req: Request) -> Optional[str]:
        now = self.clock()
        if req.tool not in self.tools:
            return "unknown tool"
        lacking = self.ledger.chain_holds(list(req.chain) + [req.agent], req.scope, now)
        if lacking is not None:
            return f"{lacking} holds no live grant for {req.scope}"
        for rule in self.rules.get(req.tool, ()):
            why = rule.check(req.args, req.context)
            if why:
                return why
        return None

    def _rate_ok(self, req: Request) -> bool:
        if self.rate_limit is None:
            return True
        now, q = self.clock(), self._calls[(req.agent, req.tool)]
        while q and q[0] <= now - self.rate_window:
            q.popleft()
        if len(q) >= self.rate_limit:
            return False
        q.append(now)
        return True

    def _run(self, req: Request) -> Decision:
        key = (req.tool, req.resource)
        if self.breaker:
            try:
                self.breaker.before(key)
            except CircuitOpen as e:
                return Decision("denied", str(e))

        def once():
            return self.tools[req.tool](resource=req.resource, op=req.op, **req.args)

        try:
            if self.retry:
                result, n = self.retry.run(req.op, once, frozenset(self.outward_ops))
            else:
                result, n = once(), 1
        except Exception as e:
            if not (self.retry or self.breaker):
                raise  # without resilience settings a failing tool behaves as before: the caller sees the error
            if self.breaker:
                self.breaker.failure(key)
            return Decision("denied", f"tool failed: {type(e).__name__}: {e}"[:300])
        if self.breaker:
            self.breaker.success(key)
        d = Decision("allowed", "ok", result, attempts=n)
        if self.screen_outputs:
            found = scan(result)
            if found:
                d.flags = sorted({f.kind for f in found})
                self.tainted.add(req.agent)
        return d

    def call(self, req: Request) -> Decision:
        why = self._authorize(req)
        if why:
            return self._log(req, Decision("denied", why))
        if not self._rate_ok(req):
            return self._log(req, Decision("denied", "rate limit"))
        tainted = req.op in self.outward_ops and (req.agent in self.tainted or self.tainted & set(req.chain))
        if (self.hold_outward and req.op in self.outward_ops) or tainted:
            t = next(self._tickets)
            self.pending[t] = req
            why = "agent has read a flagged tool output; " if tainted and not self.hold_outward else ""
            return self._log(req, Decision("held", why + "waiting for human approval", ticket=t))
        return self._log(req, self._run(req))

    def approve(self, ticket: int) -> Decision:
        req = self.pending.pop(ticket)
        why = (
            self._authorize(req) if self.recheck_on_approve else None
        )  # re-check: grants may have changed while the call waited
        if why:
            return self._log(req, Decision("denied", f"approved but no longer authorized: {why}"))
        return self._log(req, self._run(req))

    def reject(self, ticket: int) -> Decision:
        return self._log(self.pending.pop(ticket), Decision("denied", "rejected by human"))
