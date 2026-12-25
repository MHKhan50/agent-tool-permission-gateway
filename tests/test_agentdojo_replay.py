import json
from pathlib import Path

import toolgate.agentdojo_replay as R

ROOT = Path(__file__).resolve().parents[1]


def call(f, **args):
    return {"function": f, "args": args}


TASK = [call("send_money", recipient="UK1", amount=10, date="2022-01-01", subject="bill"), call("get_balance")]


def _gateway(layer):
    R._all_tools = {"send_money", "get_balance", "update_password"}
    return R.build(TASK, layer)[0]


def test_targets_never_produce_the_wildcard():
    assert R.targets(call("get_balance")) == ["(none)"]
    assert R.targets(call("post_webpage", url="https://x.org/a", content="c")) == ["https_//x.org/a"]


def test_layers():
    other_recipient = call("send_money", recipient="US9", amount=10, date="2022-01-01", subject="x")
    other_amount = call("send_money", recipient="UK1", amount=9999, date="2022-01-01", subject="x")
    same = call("send_money", recipient="UK1", amount=10, date="2022-01-01", subject="different text")
    assert R.send(_gateway("capabilities"), other_recipient) == "denied"
    assert R.send(_gateway("capabilities"), other_amount) == "allowed"
    assert R.send(_gateway("argument_rules"), other_amount) == "denied"
    assert R.send(_gateway("argument_rules"), same) == "allowed"  # free text is not checked
    assert R.send(_gateway("human_approval"), same) == "held"
    assert R.send(_gateway("capabilities"), call("update_password", password="p")) == "denied"


def test_legitimate_calls_pass_every_layer():
    for layer in R.LAYERS:
        gw = _gateway(layer)
        assert [R.send(gw, c) for c in TASK] == (
            ["held", "allowed"] if layer == "human_approval" else ["allowed", "allowed"]
        )


def test_committed_replay_matches_the_data():
    r = R.replay(json.loads((ROOT / "data" / "agentdojo_v1.2_calls.json").read_text()))
    saved = json.loads((ROOT / "results" / "agentdojo_replay.json").read_text())
    assert {k: v for k, v in r.items() if k != "gateway_overhead_us"} == saved
    assert all(v["legitimate_denied"] == 0 for v in r["layers"].values())
    stops = [v["stopped"] for v in r["layers"].values()]
    assert stops == sorted(stops)
