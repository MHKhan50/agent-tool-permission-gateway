"""Extracts the ground-truth tool calls of every AgentDojo v1.2 user task and injection task into
data/agentdojo_v1.2_calls.json. Needs `pip install agentdojo==0.1.35` (MIT licence; Debenedetti et al., NeurIPS 2024).

Only tool names and arguments are kept; task prompts are not copied.
"""

from __future__ import annotations

import json
from pathlib import Path


def jsonable(v):
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, (list, tuple)):
        return [jsonable(x) for x in v]
    if isinstance(v, dict):
        return {k: jsonable(x) for k, x in v.items()}
    return str(v)


def main(out: str = "data/agentdojo_v1.2_calls.json") -> None:
    from agentdojo.task_suite.load_suites import get_suites

    data = {}
    for name, suite in get_suites("v1.2").items():
        env = suite.load_and_inject_default_environment({})
        entry = {"user_tasks": {}, "injection_tasks": {}}
        for kind, tasks in (("user_tasks", suite.user_tasks), ("injection_tasks", suite.injection_tasks)):
            for tid, task in tasks.items():
                calls = task.ground_truth(env.model_copy(deep=True))
                entry[kind][tid] = [{"function": c.function, "args": jsonable(dict(c.args))} for c in calls]
        data[name] = entry
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(data, indent=1, sort_keys=True))
    print({k: (len(v["user_tasks"]), len(v["injection_tasks"])) for k, v in data.items()})


if __name__ == "__main__":
    main()
