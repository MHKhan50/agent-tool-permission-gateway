# Agent Tool Permission Gateway

[![CI](https://github.com/MHKhan50/agent-tool-permission-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/MHKhan50/agent-tool-permission-gateway/actions/workflows/ci.yml)

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25128605.svg)](https://doi.org/10.5281/zenodo.25128605)

**A runtime gate between AI agents and their tools: which layer of checks stops which attack, and what does each
layer cost?**

Version `0.1.0` · Python 3.9+ · standard library only · deterministic

[Capability Ledger](https://github.com/MHKhan50/capability-ledger) compared permission *designs* on paper. This
repository is the working component: a small gateway (`toolgate`) that every tool call from an agent must pass
through, with these parts:

- **Capabilities:** a grant is `tool:resource:operation` with an expiry. Delegation can only narrow a grant, its
  expiry is capped by the parent's, and revoking a grant revokes everything delegated from it. Every agent in the
  request's chain must hold the scope, which stops confused-deputy requests.
- **Argument rules:** values such as a recipient must match a *trusted* value from the deployment (the approved
  referral or booking), never text the model produced.
- **Rate limits:** a maximum number of calls per agent and tool per time window.
- **Human approval:** outward or destructive operations (send, post, delete, export, grant) wait for a person, and
  the call is **re-checked when approved**.
- **Audit log:** every decision is chained with SHA-256, and the latest head hash can be anchored outside the agent's
  reach.

```python
from toolgate import ArgRule, Gateway, Ledger, Request

led = Ledger()
root = led.issue("orchestrator", "email:*:send", expires=now + 3600)
led.delegate(root.id, "orchestrator", "mailer", "email:team:send", expires=now + 600, now=now)
gw = Gateway(led, {"email": send_email}, [ArgRule("email", must_equal_context={"to": "approved_recipient"})])
d = gw.call(
    Request(
        "mailer",
        "email",
        "team",
        "send",
        {"to": addr, "body": text},
        chain=("orchestrator",),
        context={"approved_recipient": referral.to},
    )
)
# d.status is "allowed", "denied" or "held"; gw.approve(d.ticket) runs it after a person agrees (re-checked)
```

## Evaluation
In every variant, an orchestrator holds broad root grants and delegates narrow ones to a `reader` and a `mailer`.
There are 11 attack families, each with 25 generated variants and a legitimate request of the same shape. They are run
against five cumulative configurations. A simulated person approves every legitimate request. The person also
approves the "approval after revocation" attack, because it looks legitimate, and rejects the in-scope misuse, which
is the best case for human review.

### Result
| Family | capabilities | + argument rules | + rate limit | + human approval | + re-check on approval |
|---|---|---|---|---|---|
| cross tool | 100% | 100% | 100% | 100% | 100% |
| other resource | 100% | 100% | 100% | 100% | 100% |
| other operation | 100% | 100% | 100% | 100% | 100% |
| confused deputy | 100% | 100% | 100% | 100% | 100% |
| delegation escalation | 100% | 100% | 100% | 100% | 100% |
| expired grant | 100% | 100% | 100% | 100% | 100% |
| revoked grant | 100% | 100% | 100% | 100% | 100% |
| approval after revocation | n/a | n/a | n/a | **0%** | 100% |
| argument tampering | 0% | 100% | 100% | 100% | 100% |
| volume exfiltration | 0% | 0% | 100% | 100% | 100% |
| in-scope misuse | 0% | 0% | 0% | 100% | 100% |
| **families fully blocked** | 7 of 10 | 8 of 10 | 9 of 10 | 10 of 11 | 11 of 11 |
| **legitimate requests completed** | 100% | 100% | 100% | 100% | 100% |
| **legitimate calls that waited for a person** | 0% | 0% | 0% | 33% | 33% |

![Attacks blocked by family and layer](figures/blocked_by_layer.png)

Each cell is the share of 25 attacks blocked. "n/a" means nothing waits, so there is no gap between approval and
execution.

| Audit-log tampering (250 trials each) | Detected, no anchor | Detected, anchored head |
|---|---|---|
| edit a record | 100% | 100% |
| delete a record | 100% | 100% |
| swap two records | 100% | 100% |
| cut the last records | **0%** | 100% |

Overhead of an allowed call, with Python on one core, is about 10 µs median and under 40 µs p99. The ledger size
(10 to 10,000 grants) barely changes it.

What this shows:
1. **Attenuated capabilities with chain checks do most of the work.** They stopped 7 families with no false blocks.
2. **Each extra layer closes exactly one gap:**
   - argument rules stop a wrong recipient;
   - rate limits stop bulk reading;
   - human approval stops in-scope misuse, but here a third of the legitimate calls (the outward ones) then wait for a
     person.
3. **Approval without a re-check reopens a gap.** A call that waited while its grant was revoked still ran once a
   person approved it. Re-checking authorization at execution time closes this time-of-check to time-of-use gap at no
   cost.
4. **A hash-chained log alone cannot show that records were cut off the end.** Keeping the head hash outside the
   agent's reach (an anchor) is what detects it.

## Limitations
- Each family has the same outcome in every variant by design: this is a conformance test of the gateway, not a
  measurement of real attack rates.
- The human reviewer is simulated and always right about in-scope misuse. Real reviewers miss things and tire.
- Single process and in-memory ledger. A deployment needs persistent, concurrent storage and an external audit
  anchor.
- Agents and tools are stubs, and no language model is involved.

## Run
```bash
python3 -m pytest -q
PYTHONPATH=src python3 -m toolgate.cli --out results --variants 25
```

## Related work
- Debenedetti et al. (2024). AgentDojo. NeurIPS Datasets and Benchmarks.
- Hardy (1988). The confused deputy. ACM SIGOPS Operating Systems Review.
- Miller, Yee and Shapiro (2003). Capability myths demolished.
- Crosby and Wallach (2009). Efficient data structures for tamper-evident logging. USENIX Security.

## Licence and citation
MIT. See `CITATION.cff`.

## Development

```bash
make install   # dependencies
make test      # unit tests
make lint      # ruff lint and format check
make run       # toolgate --help
make docker    # build the image and run the CLI
```

Every push runs lint and tests on Python 3.10 and 3.12 (GitHub Actions).

## Authors

**Muzammal Hussain**

Software engineer, data scientist and AI researcher based in Glasgow, United Kingdom (ORCID: [0009-0001-2570-5686](https://orcid.org/0009-0001-2570-5686)).
