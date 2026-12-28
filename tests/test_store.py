import json

import pytest

from toolgate import (
    ArgRule,
    FileAuditLog,
    Gateway,
    Request,
    load_ledger,
    read_anchor,
    save_ledger,
    verify_file,
    write_anchor,
)
from toolgate.capability import Ledger
from toolgate.cli import main


def test_ledger_round_trip_keeps_revocation_and_delegation(tmp_path):
    led = Ledger()
    root = led.issue("app", "meta:m2m:post", expires=1000)
    child = led.delegate(root.id, "app", "publisher", "meta:m2m:post", expires=500, now=0)
    path = save_ledger(led, tmp_path / "ledger.json")
    again = load_ledger(path)
    assert again.grants[child.id].parent == root.id and again.grants[child.id].expires == 500
    again.revoke(root.id)
    assert again.grants[child.id].revoked
    assert again.issue("app", "meta:m2m:post", 9).id == child.id + 1  # ids continue, never reused


def test_file_audit_log_resumes_and_detects_tampering(tmp_path):
    log_path, anchor_path = tmp_path / "audit.jsonl", tmp_path / "anchor.txt"
    led = Ledger()
    led.issue("publisher", "meta:m2m:post", expires=10**12)
    gw = Gateway(
        led,
        {"meta": lambda resource, op, **kw: "posted"},
        [ArgRule("meta", must_equal_context={"image_sha": "approved_image_sha"})],
        hold_outward=False,
        audit=FileAuditLog(log_path),
    )
    ok = Request("publisher", "meta", "m2m", "post", {"image_sha": "a1"}, context={"approved_image_sha": "a1"})
    bad = Request("publisher", "meta", "m2m", "post", {"image_sha": "zz"}, context={"approved_image_sha": "a1"})
    assert gw.call(ok).status == "allowed" and gw.call(bad).status == "denied"
    write_anchor(gw.audit, anchor_path)

    resumed = FileAuditLog(log_path)  # the application restarts: the chain continues
    resumed.append(t=1, agent="publisher", status="allowed")
    assert verify_file(log_path)[0] and len(resumed.records) == 3

    lines = log_path.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["body"]["status"] = "allowed"  # someone hides the denial
    log_path.write_text("\n".join([lines[0], json.dumps(rec)] + lines[2:]) + "\n")
    assert not verify_file(log_path)[0]
    with pytest.raises(ValueError):
        FileAuditLog(log_path)

    log_path.write_text("\n".join(lines[:1]) + "\n")  # records cut off the end
    assert verify_file(log_path)[0] and not verify_file(log_path, read_anchor(anchor_path))[0]


def test_cli_verify_exit_codes(tmp_path):
    log = FileAuditLog(tmp_path / "a.jsonl")
    log.append(t=0, status="allowed")
    with pytest.raises(SystemExit) as e:
        main(["verify", str(tmp_path / "a.jsonl")])
    assert e.value.code == 0
