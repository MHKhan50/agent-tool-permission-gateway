import io
import json
from pathlib import Path

import pytest

from toolgate import more
from toolgate.cli import more_cmd
from toolgate.gateway import Request

EX = Path(__file__).resolve().parents[1] / "examples"


def tools():
    return {
        "mail": lambda resource, op, **a: {"ok": True, "op": op},
        "refund": lambda resource, op, **a: {"refunded": a.get("amount")},
    }


def gw(**kw):
    clock = [1_800_000_000.0]
    g = more.load_policy(EX / "policy.yaml", tools(), now=clock[0])
    g.clock = lambda: clock[0]
    for k, v in kw.items():
        setattr(g, k, v)
    return g, clock


def test_policy_loads_and_checks():
    g, _ = gw()
    assert g.rate_limit == 30 and "pay" in g.outward_ops
    bad = {
        "grants": [{"holder": "a", "scope": "*:*:*"}, {"holder": "b", "scope": "x"}],
        "rules": [{"tool": "nope", "pattern": {"a": "("}, "allowed": {"b": []}}],
        "amounts": [{"tool": "refund", "arg": "amount", "per_call": 10, "per_day": 5}],
    }
    p = " ".join(more.check_policy(bad, tools()))
    for word in ("narrow it", "tool:resource:op", "unknown tool", "bad pattern", "empty allowed", "per_call"):
        assert word in p
    with pytest.raises(ValueError):
        more.load_policy_from = None
        Path("/tmp/_bad_policy.json").write_text(json.dumps(bad))
        more.load_policy(Path("/tmp/_bad_policy.json"), tools())


def test_amount_limits_per_call_and_per_day():
    g, _ = gw(hold_outward=False)
    ok = Request("assistant", "refund", "orders", "pay", {"amount": 40, "currency": "GBP", "order": "A123456"})
    for _ in range(6):
        d = g.call(ok)
    assert d.status == "denied" and "daily limit" in d.reason
    big = Request("assistant", "refund", "orders", "pay", {"amount": 60, "currency": "GBP", "order": "A123457"})
    assert "per call" in g.call(big).reason


def test_outgoing_data_and_redaction():
    g, _ = gw(hold_outward=False)
    r = g.call(Request("assistant", "mail", "outbox", "send", {"to": "x@evil.com", "body": "hi"}))
    assert r.status == "denied" and "evil.com" in r.reason
    r = g.call(Request("assistant", "mail", "outbox", "send", {"to": "a@example.co.uk", "body": "key sk-" + "a" * 30}))
    assert "secret" in r.reason
    assert (
        g.call(Request("assistant", "mail", "outbox", "send", {"to": "a@shop.example.co.uk", "body": "ok"})).status
        == "allowed"
    )
    logged = g.audit.records[-2]["body"]["args"]
    assert "[secret]" in logged["body"] and "[email]" in logged["to"]
    assert (
        more.redact("call +44 7700 900123, NI AB123456C, CNIC 35202-1234567-1")
        == "call [phone], NI [ni-number], CNIC [cnic]"
    )


def test_openai_and_guard_and_mcp():
    g, _ = gw()
    msg = {
        "tool_calls": [
            {"id": "1", "function": {"name": "mail", "arguments": json.dumps({"resource": "inbox", "op": "read"})}},
            {
                "id": "2",
                "function": {
                    "name": "mail",
                    "arguments": json.dumps({"resource": "outbox", "op": "send", "to": "a@example.co.uk"}),
                },
            },
            {"id": "3", "function": {"name": "mail", "arguments": "{bad"}},
        ]
    }
    out = openai = more.openai_tool_calls(g, "assistant", msg)
    assert json.loads(out[0]["content"])["ok"] and json.loads(out[1]["content"])["status"] == "held"
    assert "not valid JSON" in openai[2]["content"]

    @more.guard(g, "assistant", "mail", "inbox", "read")
    def read_mail(**kw):
        """Read the inbox."""

    assert read_mail()["ok"] and read_mail.__doc__ == "Read the inbox."

    @more.guard(g, "intruder", "mail", "inbox", "read")
    def nope(**kw):
        pass

    with pytest.raises(PermissionError):
        nope()
    specs = {"mail": {"name": "mail", "description": "mail", "inputSchema": {"type": "object"}}}
    assert (
        more.mcp_handle(g, "assistant", {"id": 1, "method": "tools/list"}, specs)["result"]["tools"][0]["name"]
        == "mail"
    )
    r = more.mcp_handle(
        g,
        "assistant",
        {"id": 2, "method": "tools/call", "params": {"name": "mail", "arguments": {"resource": "inbox", "op": "read"}}},
        specs,
    )
    assert r["result"]["isError"] is False
    r = more.mcp_handle(
        g,
        "assistant",
        {
            "id": 3,
            "method": "tools/call",
            "params": {"name": "mail", "arguments": {"resource": "outbox", "op": "delete"}},
        },
        specs,
    )
    assert r["result"]["isError"] is True
    out = io.StringIO()
    more.mcp_stdio(g, "assistant", specs, io.StringIO('{"id":1,"method":"initialize"}\nnot json\n'), out)
    lines = out.getvalue().splitlines()
    assert "protocolVersion" in lines[0] and "parse error" in lines[1]


def test_measuring_alerts_report_dashboard(tmp_path):
    g, clock = gw(hold_outward=False)
    benign = [Request("assistant", "mail", "inbox", "read", {}) for _ in range(50)]
    fb = more.false_blocks(g, benign + [Request("assistant", "mail", "drafts", "read", {})])
    assert fb["calls"] == 51 and fb["refused"] == 1 and fb["median_ms"] >= 0
    for i in range(30):
        clock[0] += 300
        g.call(Request("assistant", "mail", "inbox", "read", {}))
    for i in range(15):
        clock[0] += 10
        g.call(Request("assistant", "mail", "secret", "read", {}))
    al = more.alerts(g.audit)
    assert al and "assistant" in al[0]
    md = more.report_md(g.audit)
    assert "| assistant |" in md and "Alerts" in md
    assert "#D62828" in more.dashboard(g.audit)
    log = tmp_path / "log.jsonl"
    log.write_text(g.audit.to_jsonl())
    assert more_cmd(["report", str(log), "--out", str(tmp_path)]) == 0
    assert more_cmd(["dashboard", str(log), "--out", str(tmp_path)]) == 0
    assert more_cmd(["alerts", str(log)]) == 1
    assert more_cmd(["check-policy", str(EX / "policy.yaml"), "--tools", "mail,refund"]) == 0
