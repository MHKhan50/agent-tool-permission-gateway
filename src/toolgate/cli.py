from __future__ import annotations

import argparse

from .evaluate import run


def main(argv=None):
    ap = argparse.ArgumentParser(description="Evaluate the agent tool permission gateway")
    ap.add_argument("--out", default="results")
    ap.add_argument("--variants", type=int, default=25)
    a = ap.parse_args(argv)
    run(a.out, a.variants)
    print(open(f"{a.out}/summary.md").read())


if __name__ == "__main__":
    main()
