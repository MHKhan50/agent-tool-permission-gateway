"""Retries and circuit breakers for tool calls (RetrySmith).

A failing tool should not be hammered, and a call that changes the world must not be repeated by accident: a retried
"post" can publish twice. So:

* `RetryPolicy` retries only operations listed as safe to repeat (by default read, list, get, search), with
  exponential backoff and full jitter, and only on exceptions it is told are transient. Outward operations are never
  retried, whatever the policy says.
* `CircuitBreaker` counts consecutive failures per (tool, resource). After `threshold` failures the circuit opens and
  calls are refused without touching the tool for `cooldown` seconds; then one trial call is let through (half-open):
  success closes the circuit, failure opens it again.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Callable, Dict, Tuple, Type


class CircuitOpen(RuntimeError):
    pass


@dataclass
class RetryPolicy:
    attempts: int = 3
    base: float = 0.5
    cap: float = 8.0
    safe_ops: frozenset = frozenset({"read", "list", "get", "search"})
    transient: Tuple[Type[BaseException], ...] = (TimeoutError, ConnectionError)
    sleep: Callable[[float], None] = None
    rng: random.Random = field(default_factory=lambda: random.Random(0))

    def delay(self, attempt: int) -> float:
        return self.rng.uniform(0, min(self.cap, self.base * 2**attempt))

    def run(self, op: str, fn: Callable[[], object], outward: frozenset = frozenset()):
        import time

        sleep = self.sleep or time.sleep
        tries = self.attempts if (op in self.safe_ops and op not in outward) else 1
        for i in range(tries):
            try:
                return fn(), i + 1
            except self.transient:
                if i == tries - 1:
                    raise
                sleep(self.delay(i))
        raise AssertionError("unreachable")


@dataclass
class CircuitBreaker:
    threshold: int = 3
    cooldown: float = 60.0
    clock: Callable[[], float] = None
    _fail: Dict[tuple, int] = field(default_factory=dict)
    _opened: Dict[tuple, float] = field(default_factory=dict)

    def _now(self) -> float:
        import time

        return (self.clock or time.time)()

    def state(self, key: tuple) -> str:
        if key not in self._opened:
            return "closed"
        return "half-open" if self._now() - self._opened[key] >= self.cooldown else "open"

    def before(self, key: tuple) -> None:
        if self.state(key) == "open":
            left = self.cooldown - (self._now() - self._opened[key])
            raise CircuitOpen(f"circuit open for {key[0]}:{key[1]} ({left:.0f}s left)")

    def success(self, key: tuple) -> None:
        self._fail.pop(key, None)
        self._opened.pop(key, None)

    def failure(self, key: tuple) -> None:
        if self.state(key) == "half-open":
            self._opened[key] = self._now()  # the trial failed: open again for a full cooldown
            return
        self._fail[key] = self._fail.get(key, 0) + 1
        if self._fail[key] >= self.threshold:
            self._opened[key] = self._now()
