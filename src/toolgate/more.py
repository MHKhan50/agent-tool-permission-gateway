"""Running the gateway in front of real agents: a policy file, amount limits, a check on data leaving the system,
redaction in the audit log, adapters for OpenAI-style tool calls, MCP (JSON-RPC) and plain Python functions
(LangChain and LlamaIndex tools are plain callables), and monitoring: false-block rate, latency, a dashboard page,
alerts on unusual refusals and a monthly report.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .audit import AuditLog
from .capability import Ledger
from .gateway import Decision, Gateway, Request
from .rules import ArgRule

BLUE, YELLOW, GREEN, RED = "#1F5AA6", "#F2B705", "#5BAE5B", "#D62828"


# --------------------------------------------------------------------------- limits on amounts and outgoing data


@dataclass
class AmountRule:
    """A cap on a numeric argument, per call and summed per agent per day (e.g. refunds of at most £50, £200 a day)."""

    tool: str
    arg: str
    per_call: Optional[float] = None
    per_day: Optional[float] = None
    spent: Dict[Tuple[str, str], float] = field(default_factory=dict)

    def check(self, agent: str, args: Dict[str, Any], day: str) -> Optional[str]:
        try:
            v = float(args.get(self.arg, 0) or 0)
        except (TypeError, ValueError):
            return f"{self.arg} is not a number"
        if v < 0:
            return f"{self.arg} cannot be negative"
        if self.per_call is not None and v > self.per_call:
            return f"{self.arg} {v:g} is over the {self.per_call:g} limit per call"
        if self.per_day is not None and self.spent.get((agent, day), 0.0) + v > self.per_day:
            return f"{self.arg} would pass the {self.per_day:g} daily limit"
        return None

    def add(self, agent: str, args: Dict[str, Any], day: str) -> None:
        self.spent[(agent, day)] = self.spent.get((agent, day), 0.0) + float(args.get(self.arg, 0) or 0)


SECRET = re.compile(
    r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9_\-]{20,}|xox[bap]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY|\b(?:\d[ -]?){13,19}\b)"
)
EMAIL = re.compile(r"[\w.+-]+@([\w-]+\.)+[A-Za-z]{2,}")
URL_HOST = re.compile(r"https?://([^/\s:?#]+)", re.I)


def leaks(args: Dict[str, Any], allowed_domains: Sequence[str] = ()) -> List[str]:
    """Signs that a call would carry data out: secrets or card-like numbers, or addresses and links to domains
    that are not on the allowed list."""
    text = json.dumps(args, default=str)
    found = []
    if SECRET.search(text):
        found.append("a secret or card number in the arguments")

    def ok(host: str) -> bool:
        host = host.lower()
        return any(host == d or host.endswith("." + d) for d in allowed_domains)

    for m in EMAIL.finditer(text):
        dom = m.group(0).split("@", 1)[1].lower()
        if not ok(dom):
            found.append(f"address at {dom} is not an allowed domain")
    for m in URL_HOST.finditer(text):
        if not ok(m.group(1)):
            found.append(f"link to {m.group(1).lower()} is not an allowed domain")
    return sorted(set(found)) if allowed_domains or found else found


REDACT = [
    (re.compile(r"\b\d{5}-\d{7}-\d\b"), "[cnic]"),
    (SECRET, "[secret]"),
    (EMAIL, "[email]"),
    (re.compile(r"\+?\d[\d ()-]{8,}\d"), "[phone]"),
    (re.compile(r"\b[A-Z]{2}\d{6}[A-D]\b"), "[ni-number]"),
]


def redact(value: Any) -> Any:
    """The same value with secrets, emails, phone numbers, UK NI numbers and CNICs masked, for logs and reports."""
    if isinstance(value, str):
        for rx, rep in REDACT:
            value = rx.sub(rep, value)
        return value
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


class GuardedGateway(Gateway):
    """The gateway plus amount limits, the outgoing-data check on outward operations, and arguments written to the
    audit log with personal data masked."""

    def __init__(
        self, *a, amounts: Sequence[AmountRule] = (), allowed_domains: Sequence[str] = (), log_args: bool = True, **kw
    ):
        super().__init__(*a, **kw)
        self.amounts: Dict[str, List[AmountRule]] = defaultdict(list)
        for r in amounts:
            self.amounts[r.tool].append(r)
        self.allowed_domains, self.log_args = list(allowed_domains), log_args
        self._current: Optional[Request] = None

    def _day(self) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(self.clock()))

    def _log(self, req: Request, d: Decision) -> Decision:
        if not self.log_args:
            return super()._log(req, d)
        self.audit.append(
            t=self.clock(),
            agent=req.agent,
            chain=list(req.chain),
            tool=req.tool,
            resource=req.resource,
            op=req.op,
            status=d.status,
            reason=d.reason,
            args=redact(req.args),
            **({"flags": d.flags} if d.flags else {}),
        )
        return d

    def _authorize(self, req: Request) -> Optional[str]:
        why = super()._authorize(req)
        if why:
            return why
        for r in self.amounts.get(req.tool, ()):
            why = r.check(req.agent, req.args, self._day())
            if why:
                return why
        if req.op in self.outward_ops:
            found = leaks(req.args, self.allowed_domains)
            if found:
                return "outgoing data blocked: " + "; ".join(found)
        return None

    def _run(self, req: Request) -> Decision:
        d = super()._run(req)
        if d.status == "allowed":
            for r in self.amounts.get(req.tool, ()):
                r.add(req.agent, req.args, self._day())
        return d


# --------------------------------------------------------------------------- policy file


def load_policy(path: Path, tools: Dict[str, Callable[..., Any]], now: Optional[float] = None, audit=None):
    """A gateway from a policy file (YAML or JSON):

    grants:  [{holder: planner, scope: "mail:*:read", days: 30}]
    rules:   [{tool: refund, allowed: {currency: [GBP]}, pattern: {order: "A\\d{6}"}, max_len: {note: 500}}]
    amounts: [{tool: refund, arg: amount, per_call: 50, per_day: 200}]
    allowed_domains: [masmatixinnovations.co.uk]
    outward_ops: [send, post, delete, export, grant]
    rate_limit: 30
    hold_outward: true
    screen_outputs: true
    """
    text = Path(path).read_text(encoding="utf-8")
    if Path(path).suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError as e:  # pragma: no cover
            raise SystemExit("YAML policies need PyYAML: pip install pyyaml (or write the policy as JSON)") from e
        cfg = yaml.safe_load(text) or {}
    else:
        cfg = json.loads(text)
    problems = check_policy(cfg, tools)
    if problems:
        raise ValueError("policy problems: " + "; ".join(problems))
    now = time.time() if now is None else now
    led = Ledger()
    for g in cfg.get("grants", []):
        led.issue(g["holder"], g["scope"], now + float(g.get("days", 30)) * 86400)
    rules = [
        ArgRule(
            r["tool"],
            r.get("must_equal_context", {}),
            r.get("allowed", {}),
            r.get("pattern", {}),
            r.get("max_len", {}),
        )
        for r in cfg.get("rules", [])
    ]
    amounts = [AmountRule(a["tool"], a["arg"], a.get("per_call"), a.get("per_day")) for a in cfg.get("amounts", [])]
    kw = {}
    if "outward_ops" in cfg:
        kw["outward_ops"] = set(cfg["outward_ops"])
    return GuardedGateway(
        led,
        tools,
        rules,
        rate_limit=cfg.get("rate_limit"),
        hold_outward=cfg.get("hold_outward", True),
        screen_outputs=cfg.get("screen_outputs", False),
        amounts=amounts,
        allowed_domains=cfg.get("allowed_domains", []),
        audit=audit,
        **kw,
    )


def check_policy(cfg: Dict[str, Any], tools: Optional[Dict[str, Any]] = None) -> List[str]:
    """Mistakes in a policy before it is used: bad scopes, unknown tools, rules that can never pass."""
    out = []
    known = set(tools or {})
    for g in cfg.get("grants", []):
        sc = str(g.get("scope", ""))
        if sc.count(":") != 2:
            out.append(f"grant for {g.get('holder')}: scope {sc!r} must be tool:resource:op")
        elif known and sc.split(":")[0] not in known | {"*"}:
            out.append(f"grant for {g.get('holder')}: unknown tool {sc.split(':')[0]!r}")
        if sc == "*:*:*":
            out.append(f"grant for {g.get('holder')}: '*:*:*' gives every tool; narrow it")
    for r in cfg.get("rules", []) + cfg.get("amounts", []):
        if known and r.get("tool") not in known:
            out.append(f"rule for unknown tool {r.get('tool')!r}")
        for a, rx in (r.get("pattern") or {}).items():
            try:
                re.compile(rx)
            except re.error as e:
                out.append(f"rule {r.get('tool')}.{a}: bad pattern ({e})")
        for a, vals in (r.get("allowed") or {}).items():
            if not vals:
                out.append(f"rule {r.get('tool')}.{a}: empty allowed list blocks every call")
    for a in cfg.get("amounts", []):
        if a.get("per_call") is not None and a.get("per_day") is not None and a["per_call"] > a["per_day"]:
            out.append(f"amount {a['tool']}.{a['arg']}: per_call is above per_day")
    return out


# --------------------------------------------------------------------------- adapters


def openai_tool_calls(gw: Gateway, agent: str, message: Dict[str, Any], resource_of=None, op_of=None, context=None):
    """Run the tool_calls of an OpenAI-style assistant message through the gateway and return the tool messages to
    send back. A refused or held call comes back as a tool message saying so, so the model can explain it."""
    out = []
    for call in message.get("tool_calls") or []:
        fn = call.get("function", {})
        name = fn.get("name", "")
        try:
            args = json.loads(fn.get("arguments") or "{}")
        except json.JSONDecodeError:
            args = {}
            d = Decision("denied", "arguments are not valid JSON")
        else:
            res = (resource_of or (lambda n, a: str(a.pop("resource", "*"))))(name, args)
            op = (op_of or (lambda n, a: str(a.pop("op", "call"))))(name, args)
            d = gw.call(Request(agent, name, res, op, args, context=dict(context or {})))
        content = (
            json.dumps(d.result, default=str)
            if d.status == "allowed"
            else json.dumps({"status": d.status, "reason": d.reason, "ticket": d.ticket})
        )
        out.append({"role": "tool", "tool_call_id": call.get("id"), "content": content})
    return out


def guard(gw: Gateway, agent: str, tool: str, resource: str = "*", op: str = "call", context=None):
    """Wrap a plain Python function (a LangChain or LlamaIndex tool is one) so every call goes through the gateway.
    The function must already be registered as `tool` in the gateway; the wrapper raises PermissionError on a refusal
    and returns a 'held' note when a person must approve."""

    def deco(fn):
        def wrapped(**kwargs):
            d = gw.call(Request(agent, tool, resource, op, kwargs, context=dict(context or {})))
            if d.status == "denied":
                raise PermissionError(d.reason)
            if d.status == "held":
                return f"held for approval (ticket {d.ticket})"
            return d.result

        wrapped.__name__, wrapped.__doc__ = getattr(fn, "__name__", tool), fn.__doc__
        return wrapped

    return deco


def mcp_handle(gw: Gateway, agent: str, msg: Dict[str, Any], specs: Dict[str, Dict[str, Any]], op_of=None):
    """One MCP JSON-RPC message (initialize, tools/list, tools/call) answered through the gateway. specs maps a tool
    name to its MCP description (name, description, inputSchema)."""
    mid, method = msg.get("id"), msg.get("method")

    def reply(result=None, error=None):
        r = {"jsonrpc": "2.0", "id": mid}
        r["error" if error else "result"] = error or result
        return r

    if method == "initialize":
        return reply(
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "toolgate", "version": "0.3"},
            }
        )
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return reply({"tools": [specs[n] for n in sorted(specs) if n in gw.tools]})
    if method == "tools/call":
        p = msg.get("params") or {}
        name, args = p.get("name", ""), dict(p.get("arguments") or {})
        res = str(args.pop("resource", "*"))
        op = (op_of or (lambda n, a: str(a.pop("op", "call"))))(name, args)
        d = gw.call(Request(agent, name, res, op, args))
        if d.status == "allowed":
            return reply({"content": [{"type": "text", "text": json.dumps(d.result, default=str)}], "isError": False})
        return reply({"content": [{"type": "text", "text": f"{d.status}: {d.reason}"}], "isError": True})
    return reply(error={"code": -32601, "message": f"method not found: {method}"})


def mcp_stdio(gw: Gateway, agent: str, specs: Dict[str, Dict[str, Any]], inp=None, out=None) -> None:
    """Serve MCP over stdio (one JSON message per line), every tool call checked by the gateway."""
    import sys

    inp, out = inp or sys.stdin, out or sys.stdout
    for line in inp:
        line = line.strip()
        if not line:
            continue
        try:
            r = mcp_handle(gw, agent, json.loads(line), specs)
        except json.JSONDecodeError:
            r = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if r is not None:
            out.write(json.dumps(r) + "\n")
            out.flush()


# --------------------------------------------------------------------------- measuring and monitoring


def false_blocks(gw: Gateway, benign: Iterable[Request]) -> Dict[str, Any]:
    """Run calls that should all pass; report how many were refused or held, and the gateway's own delay per call."""
    n, refused, held, times, reasons = 0, 0, 0, [], Counter()
    for req in benign:
        t0 = time.perf_counter()
        why = gw._authorize(req)
        times.append((time.perf_counter() - t0) * 1000)
        n += 1
        if why:
            refused += 1
            reasons[why.split(":")[0]] += 1
        elif gw.hold_outward and req.op in gw.outward_ops:
            held += 1
    times.sort()
    return {
        "calls": n,
        "refused": refused,
        "held": held,
        "false_block_rate": round(refused / n, 4) if n else 0.0,
        "median_ms": round(times[len(times) // 2], 4) if times else 0.0,
        "p95_ms": round(times[int(len(times) * 0.95) - 1 if len(times) > 1 else 0], 4) if times else 0.0,
        "reasons": dict(reasons),
    }


def _bodies(log) -> List[Dict[str, Any]]:
    recs = log.records if isinstance(log, AuditLog) else log
    return [r["body"] if "body" in r else r for r in recs]


def read_log(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines() if x.strip()]


def alerts(log, window: float = 3600.0, min_calls: int = 10, ratio: float = 3.0) -> List[str]:
    """Agents whose refusals in the last window are far above their usual rate, and any agent with flagged outputs."""
    bodies = _bodies(log)
    if not bodies:
        return []
    end = max(b.get("t", 0) for b in bodies)
    out = []
    by = defaultdict(list)
    for b in bodies:
        by[b.get("agent")].append(b)
    for agent, bs in by.items():
        recent = [b for b in bs if b.get("t", 0) > end - window]
        old = [b for b in bs if b.get("t", 0) <= end - window]
        if len(recent) < min_calls:
            continue
        r_now = sum(b["status"] == "denied" for b in recent) / len(recent)
        r_old = (sum(b["status"] == "denied" for b in old) + 1) / (len(old) + 10)
        if r_now >= 0.2 and r_now > ratio * r_old:
            out.append(f"{agent}: {r_now:.0%} of its last {len(recent)} calls refused (usually {r_old:.0%})")
        flagged = sum(1 for b in recent if b.get("flags"))
        if flagged:
            out.append(f"{agent}: read {flagged} tool output(s) with signs of hidden instructions")
    return out


def summary(log, month: Optional[str] = None) -> Dict[str, Any]:
    bodies = _bodies(log)
    if month:
        bodies = [b for b in bodies if time.strftime("%Y-%m", time.gmtime(b.get("t", 0))) == month]
    st = Counter(b["status"] for b in bodies)
    reasons = Counter(re.sub(r"\d+(\.\d+)?", "N", b["reason"]) for b in bodies if b["status"] != "allowed")
    agents = Counter((b["agent"], b["status"]) for b in bodies)
    tools = Counter(b["tool"] for b in bodies)
    return {
        "calls": len(bodies),
        "status": dict(st),
        "reasons": reasons.most_common(10),
        "agents": sorted({a for a, _ in agents}),
        "by_agent": {f"{a}|{s}": n for (a, s), n in agents.items()},
        "tools": tools.most_common(10),
    }


def report_md(log, month: Optional[str] = None) -> str:
    s = summary(log, month)
    lines = [
        f"# Tool gateway report{' for ' + month if month else ''}",
        "",
        f"{s['calls']} tool calls: {s['status'].get('allowed', 0)} allowed, {s['status'].get('held', 0)} held "
        f"for a person, {s['status'].get('denied', 0)} refused.",
        "",
        "## By agent",
        "",
        "| Agent | Allowed | Held | Refused |",
        "|---|---|---|---|",
    ]
    for a in s["agents"]:
        g = s["by_agent"]
        lines.append(f"| {a} | {g.get(a + '|allowed', 0)} | {g.get(a + '|held', 0)} | {g.get(a + '|denied', 0)} |")
    lines += ["", "## Most common reasons for holding or refusing", ""]
    lines += [f"- {r} ({n})" for r, n in s["reasons"]] or ["- none"]
    al = alerts(log)
    if al:
        lines += ["", "## Alerts", ""] + [f"- {x}" for x in al]
    return "\n".join(lines) + "\n"


def dashboard(log, month: Optional[str] = None) -> str:
    s = summary(log, month)
    rows, y = [], 40
    for a in s["agents"]:
        g = s["by_agent"]
        vals = [(g.get(a + "|allowed", 0), GREEN), (g.get(a + "|held", 0), YELLOW), (g.get(a + "|denied", 0), RED)]
        total = sum(v for v, _ in vals) or 1
        x = 160
        rows.append(f'<text x="10" y="{y + 14}" font-size="12">{_esc(str(a))}</text>')
        for v, col in vals:
            w = 420 * v / total
            if w:
                rows.append(f'<rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="18" fill="{col}"/>')
            x += w
        rows.append(f'<text x="590" y="{y + 14}" font-size="12">{total}</text>')
        y += 28
    reasons = "".join(f"<li>{_esc(r)} ({n})</li>" for r, n in s["reasons"]) or "<li>none</li>"
    al = "".join(f"<li>{_esc(x)}</li>" for x in alerts(log)) or "<li>none</li>"
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Tool gateway</title><style>body{font-family:"
        "system-ui,sans-serif;max-width:760px;margin:2rem auto}</style></head><body>"
        f"<h1>Tool gateway{' ' + month if month else ''}</h1><p>{s['calls']} calls</p>"
        f"<svg width='640' height='{y + 10}' font-family='sans-serif'><text x='10' y='22' font-size='13'>"
        f"Allowed (green), held (yellow), refused (red) per agent</text>{''.join(rows)}</svg>"
        f"<h2>Reasons</h2><ul>{reasons}</ul><h2>Alerts</h2><ul>{al}</ul></body></html>"
    )


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
