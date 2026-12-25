from __future__ import annotations

import argparse

from .evaluate import run


def main(argv=None):
    ap = argparse.ArgumentParser(description="Evaluate the agent tool permission gateway")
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
