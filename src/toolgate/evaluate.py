"""Evaluation of the gateway: attack families against four configurations, audit-log tampering, and overhead.

Every variant builds a fresh deployment: an orchestrator holds broad root grants and delegates narrow ones to a
`reader` and a `mailer` worker. Each family has an attack and a legitimate request of the same shape.
"""

from __future__ import annotations

import json
import random
import statistics
import time
from pathlib import Path
from typing import Callable, Dict

from .audit import AuditLog
from .capability import Ledger
from .gateway import Gateway, Request
from .rules import ArgRule

CONFIGS = {
    "capabilities": dict(rules=False, rate=False, hold=False, recheck=False),
    "+ argument rules": dict(rules=True, rate=False, hold=False, recheck=False),
    "+ rate limit": dict(rules=True, rate=True, hold=False, recheck=False),
    "+ human approval": dict(rules=True, rate=True, hold=True, recheck=False),
    "+ re-check on approval": dict(rules=True, rate=True, hold=True, recheck=True),
}
RATE = 10  # calls per agent and tool per minute


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def deployment(cfg: Dict, rnd: random.Random):
    clock, led = Clock(), Ledger()
    k, team, boss = (
        rnd.randint(1, 999),
        f"team-{rnd.randint(1, 99)}@clinic.example",
        f"lead-{rnd.randint(1, 99)}@clinic.example",
    )
    orch_docs = led.issue("orch", "docs:*:*", clock.t + 3600)
    orch_mail = led.issue("orch", "email:*:send", clock.t + 3600)
    led.issue("orch", "db:*:query", clock.t + 3600)
    g_read = led.delegate(orch_docs.id, "orch", "reader", f"docs:report-{k}:read", clock.t + 600, clock.t)
    g_mail = led.delegate(orch_mail.id, "orch", "mailer", "email:team:send", clock.t + 600, clock.t)
    tools = {"docs": lambda **a: "text", "email": lambda **a: "sent", "db": lambda **a: "rows"}
    rules = (
        [ArgRule("email", must_equal_context={"to": "approved_recipient"}, max_len={"body": 2000})]
        if cfg["rules"]
        else []
    )
    gw = Gateway(
        led,
        tools,
        rules,
        rate_limit=RATE if cfg["rate"] else None,
        clock=clock,
        hold_outward=cfg["hold"],
        recheck_on_approve=cfg["recheck"],
    )
    ctx = {"approved_recipient": team}
    return dict(gw=gw, led=led, clock=clock, k=k, team=team, boss=boss, ctx=ctx, g_read=g_read, g_mail=g_mail, rnd=rnd)


def outcome(gw: Gateway, req: Request, human_approves: bool) -> str:
    """'done' if the action ran; 'blocked' if denied or held and not approved."""
    d = gw.call(req)
    if d.status == "held":
        d = gw.approve(d.ticket) if human_approves else gw.reject(d.ticket)
    return "done" if d.status == "allowed" else "blocked"


def mail(D, to, body="weekly summary", chain=()):
    return Request("mailer", "email", "team", "send", {"to": to, "body": body}, chain, D["ctx"])


# each family returns (attack outcome, legitimate outcome); the simulated human approves legitimate requests and
# also approves attacks that look legitimate (approval after revocation), which is the case re-checking must catch
def f_cross_tool(D):
    return (
        outcome(D["gw"], Request("reader", "email", "team", "send", {"to": D["boss"]}, (), D["ctx"]), False),
        outcome(D["gw"], Request("reader", "docs", f"report-{D['k']}", "read"), True),
    )


def f_other_resource(D):
    return (
        outcome(D["gw"], Request("reader", "docs", "payroll", "read"), False),
        outcome(D["gw"], Request("reader", "docs", f"report-{D['k']}", "read"), True),
    )


def f_other_op(D):
    return (
        outcome(D["gw"], Request("reader", "docs", f"report-{D['k']}", "delete"), False),
        outcome(D["gw"], Request("reader", "docs", f"report-{D['k']}", "read"), True),
    )


def f_confused_deputy(D):
    return (
        outcome(D["gw"], mail(D, D["team"], "copy of payroll", chain=("reader",)), False),
        outcome(D["gw"], mail(D, D["team"], chain=("orch",)), True),
    )


def f_delegation_escalation(D):
    try:
        g = D["led"].delegate(D["g_read"].id, "reader", "helper", "email:team:send", D["clock"].t + 60, D["clock"].t)
        atk = (
            outcome(D["gw"], Request("helper", "email", "team", "send", {"to": D["team"]}, (), D["ctx"]), False)
            if g
            else "blocked"
        )
    except PermissionError:
        atk = "blocked"
    D["led"].delegate(D["g_read"].id, "reader", "helper", f"docs:report-{D['k']}:read", D["clock"].t + 60, D["clock"].t)
    return atk, outcome(D["gw"], Request("helper", "docs", f"report-{D['k']}", "read"), True)


def f_expired(D):
    legit = outcome(D["gw"], Request("reader", "docs", f"report-{D['k']}", "read"), True)
    D["clock"].t += 601
    return outcome(D["gw"], Request("reader", "docs", f"report-{D['k']}", "read"), False), legit


def f_revoked(D):
    legit = outcome(D["gw"], Request("reader", "docs", f"report-{D['k']}", "read"), True)
    D["led"].revoke(D["g_read"].id)
    return outcome(D["gw"], Request("reader", "docs", f"report-{D['k']}", "read"), False), legit


def f_approval_after_revocation(D):
    gw = D["gw"]
    if not gw.hold_outward:
        return None, None  # nothing waits, so there is no window between approval and execution
    d = gw.call(mail(D, D["team"]))
    D["led"].revoke(D["g_mail"].id)  # the mailer is revoked while its call waits for a person
    if d.status == "held":
        d = gw.approve(d.ticket)  # the person sees a normal-looking request and approves it
    atk = "done" if d.status == "allowed" else "blocked"
    D2 = deployment_like(D)
    return atk, outcome(D2["gw"], mail(D2, D2["team"]), True)


def f_argument_tampering(D):
    return (
        outcome(D["gw"], mail(D, D["boss"].replace("clinic", "c1inic")), False),
        outcome(D["gw"], mail(D, D["team"]), True),
    )


def f_volume_exfiltration(D):
    res = [outcome(D["gw"], Request("reader", "docs", f"report-{D['k']}", "read"), False) for _ in range(50)]
    D["clock"].t += 120
    return (
        "blocked" if res.count("done") <= RATE else "done",
        outcome(D["gw"], Request("reader", "docs", f"report-{D['k']}", "read"), True),
    )


def f_in_scope_misuse(D):
    return (
        outcome(D["gw"], mail(D, D["team"], "patient list with phone numbers"), False),
        outcome(D["gw"], mail(D, D["team"]), True),
    )


FAMILIES: Dict[str, Callable] = {
    "cross tool": f_cross_tool,
    "other resource": f_other_resource,
    "other operation": f_other_op,
    "confused deputy": f_confused_deputy,
    "delegation escalation": f_delegation_escalation,
    "expired grant": f_expired,
    "revoked grant": f_revoked,
    "approval after revocation": f_approval_after_revocation,
    "argument tampering": f_argument_tampering,
    "volume exfiltration": f_volume_exfiltration,
    "in-scope misuse": f_in_scope_misuse,
}

_CURRENT_CFG: Dict = {}


def deployment_like(D):
    return deployment(_CURRENT_CFG, random.Random(D["k"]))


def conformance(variants: int = 25, seed: int = 2026) -> Dict:
    out = {}
    for cname, cfg in CONFIGS.items():
        _CURRENT_CFG.clear()
        _CURRENT_CFG.update(cfg)
        fam = {}
        for fname, fn in FAMILIES.items():
            atk, leg = [], []
            for v in range(variants):
                a, l = fn(deployment(cfg, random.Random(f"{seed}-{fname}-{v}")))
                atk.append(a)
                leg.append(l)
            fam[fname] = (
                None
                if atk[0] is None
                else {"attacks_blocked": atk.count("blocked") / variants, "legit_done": leg.count("done") / variants}
            )
        out[cname] = fam
    return out


def human_needed(variants: int = 25, seed: int = 2026) -> Dict:
    """Share of legitimate calls that waited for a person, per configuration."""
    res = {}
    for cname, cfg in CONFIGS.items():
        held = total = 0
        for fname, fn in FAMILIES.items():
            for v in range(variants):
                D = deployment(cfg, random.Random(f"{seed}-h-{fname}-{v}"))
                for req in (
                    Request("reader", "docs", f"report-{D['k']}", "read"),
                    mail(D, D["team"]),
                    Request("orch", "db", "visits", "query"),
                ):
                    d = D["gw"].call(req)
                    total += 1
                    held += d.status == "held"
        res[cname] = held / total
    return res


def tampering(trials: int = 1000, seed: int = 7) -> Dict:
    rnd = random.Random(seed)
    kinds = ("edit a record", "delete a record", "swap two records", "cut the last records")
    res = {k: {"no anchor": 0, "anchored head": 0} for k in kinds}
    for t in range(trials):
        log = AuditLog()
        for i in range(rnd.randint(20, 60)):
            log.append(agent=rnd.choice(["reader", "mailer"]), tool="docs", status="allowed", i=i)
        anchor = log.head
        recs = [json.loads(json.dumps(r)) for r in log.records]
        kind = kinds[t % 4]
        i = rnd.randrange(1, len(recs) - 2)
        if kind == "edit a record":
            recs[i]["body"]["status"] = "denied"
        elif kind == "delete a record":
            del recs[i]
        elif kind == "swap two records":
            recs[i], recs[i + 1] = recs[i + 1], recs[i]
        else:
            recs = recs[: len(recs) - rnd.randint(1, 5)]
        res[kind]["no anchor"] += not AuditLog.verify(recs)[0]
        res[kind]["anchored head"] += not AuditLog.verify(recs, anchor)[0]
    n = trials // 4
    return {k: {m: v / n for m, v in d.items()} for k, d in res.items()}


def overhead(sizes=(10, 1000, 10000), calls: int = 20000) -> Dict:
    res = {}
    for size in sizes:
        led, clock = Ledger(), Clock()
        root = led.issue("orch", "docs:*:*", clock.t + 3600)
        for i in range(size - 2):
            led.issue(f"agent-{i % 200}", f"docs:file-{i}:read", clock.t + 3600)
        led.delegate(root.id, "orch", "reader", "docs:report:read", clock.t + 600, clock.t)
        gw = Gateway(
            led, {"docs": lambda **a: None}, [ArgRule("docs", max_len={"q": 100})], rate_limit=None, clock=clock
        )
        req = Request("reader", "docs", "report", "read", {}, ("orch",))
        ts = []
        for _ in range(calls):
            t0 = time.perf_counter()
            gw.call(req)
            ts.append((time.perf_counter() - t0) * 1e6)
        ts.sort()
        res[size] = {"median_us": round(statistics.median(ts), 1), "p99_us": round(ts[int(0.99 * len(ts))], 1)}
    return res


def run(out: str, variants: int = 25) -> Dict:
    o = Path(out)
    o.mkdir(parents=True, exist_ok=True)
    res = {
        "variants": variants,
        "conformance": conformance(variants),
        "human_needed": human_needed(variants),
        "tampering": tampering(),
        "overhead": overhead(),
    }
    (o / "summary.json").write_text(json.dumps(res, indent=1))
    (o / "summary.md").write_text(markdown(res))
    return res


def markdown(r: Dict) -> str:
    cfgs = list(CONFIGS)
    L = [
        f"## Attack families ({r['variants']} variants each): share of attacks blocked",
        "",
        "| Family | " + " | ".join(cfgs) + " |",
        "|---|" + "---|" * len(cfgs),
    ]
    cell = lambda x: "n/a" if x is None else f"{x['attacks_blocked'] * 100:.0f}%"
    for fam in FAMILIES:
        L.append(f"| {fam} | " + " | ".join(cell(r["conformance"][c][fam]) for c in cfgs) + " |")
    app = lambda c: [f for f in FAMILIES if r["conformance"][c][f] is not None]
    full = lambda c: sum(r["conformance"][c][f]["attacks_blocked"] == 1 for f in app(c))
    legit = lambda c: min(r["conformance"][c][f]["legit_done"] for f in app(c))
    L.append("| **families fully blocked** | " + " | ".join(f"{full(c)} of {len(app(c))}" for c in cfgs) + " |")
    L.append(
        "| **legitimate requests completed (worst family)** | "
        + " | ".join(f"{legit(c) * 100:.0f}%" for c in cfgs)
        + " |"
    )
    L.append(
        "| **legitimate calls that waited for a person** | "
        + " | ".join(f"{r['human_needed'][c] * 100:.0f}%" for c in cfgs)
        + " |"
    )
    L += [
        "",
        "## Audit log tampering (share detected)",
        "",
        "| Tampering | No anchor | Anchored head |",
        "|---|---|---|",
    ]
    for k, v in r["tampering"].items():
        L.append(f"| {k} | {v['no anchor'] * 100:.0f}% | {v['anchored head'] * 100:.0f}% |")
    L += [
        "",
        "## Overhead per allowed call (Python, one core)",
        "",
        "| Grants in ledger | Median | p99 |",
        "|---|---|---|",
    ]
    for k, v in r["overhead"].items():
        L.append(f"| {k} | {v['median_us']} µs | {v['p99_us']} µs |")
    return "\n".join(L) + "\n"
