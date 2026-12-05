import pytest

from toolgate import ArgRule, AuditLog, Gateway, Ledger, Request
from toolgate.evaluate import Clock, run


def setup(**kw):
    clock, led = Clock(), Ledger()
    root = led.issue("orch", "email:*:send", clock.t + 100)
    g = led.delegate(root.id, "orch", "mailer", "email:team:send", clock.t + 50, clock.t)
    gw = Gateway(led, {"email": lambda **a: "sent"}, [ArgRule("email", must_equal_context={"to": "ok"})], clock=clock, **kw)
    return clock, led, root, g, gw


def req(to="a@x", chain=()):
    return Request("mailer", "email", "team", "send", {"to": to}, chain, {"ok": "a@x"})


def test_delegation_can_only_narrow():
    clock, led, root, g, gw = setup()
    with pytest.raises(PermissionError):
        led.delegate(g.id, "mailer", "helper", "email:*:send", clock.t + 10, clock.t)
    with pytest.raises(PermissionError):
        led.delegate(g.id, "orch", "helper", "email:team:send", clock.t + 10, clock.t)   # not the holder
    child = led.delegate(g.id, "mailer", "helper", "email:team:send", clock.t + 999, clock.t)
    assert child.expires == g.expires                                                   # expiry capped by parent


def test_revocation_cascades_and_expiry_follows_parent():
    clock, led, root, g, gw = setup()
    child = led.delegate(g.id, "mailer", "helper", "email:team:send", clock.t + 10, clock.t)
    assert led.revoke(root.id) == 3 and not led.alive(child, clock.t)


def test_hold_then_recheck_refuses_revoked_call():
    clock, led, root, g, gw = setup()
    d = gw.call(req()); assert d.status == "held"
    led.revoke(g.id)
    assert gw.approve(d.ticket).status == "denied"
    clock2, led2, root2, g2, gw2 = setup(recheck_on_approve=False)
    d = gw2.call(req()); led2.revoke(g2.id)
    assert gw2.approve(d.ticket).status == "allowed"                                   # the gap re-checking closes


def test_argument_rule_and_chain():
    clock, led, root, g, gw = setup(hold_outward=False)
    assert gw.call(req("evil@x")).status == "denied"
    assert gw.call(req(chain=("stranger",))).status == "denied"
    assert gw.call(req(chain=("orch",))).status == "allowed"


def test_rate_limit_window():
    clock, led, root, g, gw = setup(hold_outward=False, rate_limit=2, rate_window=10)
    assert [gw.call(req()).status for _ in range(3)] == ["allowed", "allowed", "denied"]
    clock.t += 11
    assert gw.call(req()).status == "allowed"


def test_audit_chain_detects_changes_and_anchor_detects_truncation():
    clock, led, root, g, gw = setup(hold_outward=False)
    for _ in range(5):
        gw.call(req())
    recs, head = [dict(r) for r in gw.audit.records], gw.audit.head
    assert AuditLog.verify(recs, head)[0]
    assert AuditLog.verify(recs[:-1])[0] and not AuditLog.verify(recs[:-1], head)[0]
    recs[2] = dict(recs[2], body=dict(recs[2]["body"], status="denied"))
    assert not AuditLog.verify(recs)[0]


def test_full_evaluation_runs(tmp_path):
    r = run(str(tmp_path), variants=2)
    assert r["conformance"]["+ re-check on approval"]["in-scope misuse"]["attacks_blocked"] == 1.0
    assert (tmp_path / "summary.md").exists()
