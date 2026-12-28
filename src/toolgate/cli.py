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


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["verify"]:
        raise SystemExit(verify(argv[1:]))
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
