from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .evaluate import run


def verify(argv) -> int:
    from .store import read_anchor, verify_file

    ap = argparse.ArgumentParser(prog="toolgate verify", description="Check a toolgate audit log (JSON lines)")
    ap.add_argument("log")
    ap.add_argument("--anchor", help="head hash, or a file holding it, kept outside the agent's reach")
    a = ap.parse_args(argv)
    anchor = a.anchor
    if anchor and Path(anchor).exists():
        anchor = read_anchor(anchor)
    ok, why, n = verify_file(a.log, anchor)
    print(f"{'OK' if ok else 'TAMPERED'}: {n} records; {why}")
    return 0 if ok else 1


def more_cmd(argv) -> int:
    import json

    from . import more

    ap = argparse.ArgumentParser(prog=f"toolgate {argv[0]}")
    if argv[0] == "check-policy":
        ap.add_argument("policy", help="policy file (YAML or JSON)")
        ap.add_argument("--tools", default="", help="comma-separated tool names the agent has")
        a = ap.parse_args(argv[1:])
        text = Path(a.policy).read_text(encoding="utf-8")
        if a.policy.endswith((".yaml", ".yml")):
            import yaml

            cfg = yaml.safe_load(text) or {}
        else:
            cfg = json.loads(text)
        tools = {t: None for t in a.tools.split(",") if t}
        problems = more.check_policy(cfg, tools)
        print("\n".join(f"- {p}" for p in problems) or "policy OK")
        return 1 if problems else 0
    ap.add_argument("log", help="audit log (JSON lines)")
    ap.add_argument("--month", help="YYYY-MM")
    ap.add_argument("--out", default="results")
    a = ap.parse_args(argv[1:])
    log = more.read_log(a.log)
    if argv[0] == "alerts":
        found = more.alerts(log)
        print("\n".join(found) or "no alerts")
        return 1 if found else 0
    Path(a.out).mkdir(parents=True, exist_ok=True)
    if argv[0] == "report":
        f = Path(a.out) / "gateway_report.md"
        f.write_text(more.report_md(log, a.month), encoding="utf-8")
    else:
        f = Path(a.out) / "gateway_dashboard.html"
        f.write_text(more.dashboard(log, a.month), encoding="utf-8")
    print(f"written to {f}")
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["verify"]:
        raise SystemExit(verify(argv[1:]))
    if argv[:1] and argv[0] in ("check-policy", "report", "dashboard", "alerts"):
        raise SystemExit(more_cmd(argv))
    ap = argparse.ArgumentParser(description="Evaluate the agent tool permission gateway (or: toolgate verify LOG)")
    ap.add_argument("--out", default="results")
    ap.add_argument("--variants", type=int, default=25)
    ap.add_argument(
        "--agentdojo",
        default="data/agentdojo_v1.2_calls.json",
        help="AgentDojo ground-truth calls for the real-attack replay; set to '' to skip",
    )
    a = ap.parse_args(argv)
    run(a.out, a.variants)
    print(open(f"{a.out}/summary.md").read())
    if a.agentdojo:
        from .agentdojo_replay import markdown
        from .agentdojo_replay import run as replay

        print(markdown(replay(a.agentdojo, a.out)))


if __name__ == "__main__":
    main()
