# Agent Tool Permission Gateway

[![CI](https://github.com/MHKhan50/agent-tool-permission-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/MHKhan50/agent-tool-permission-gateway/actions/workflows/ci.yml)

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25128605.svg)](https://doi.org/10.5281/zenodo.25128605)

**A runtime gate between AI agents and their tools: which layer of checks stops which attack, and what does each
layer cost?**

Version `0.2.0` · Python 3.10+ · standard library only (matplotlib for figures) · deterministic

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

## Using it in front of real agents

```python
from toolgate.more import load_policy, openai_tool_calls, guard, mcp_stdio

gw = load_policy("examples/policy.yaml", tools)  # grants, rules, amount limits, allowed domains
tool_messages = openai_tool_calls(gw, "assistant", assistant_message)  # OpenAI-style tool_calls
safe_search = guard(gw, "assistant", "search", "web", "read")(search)  # any Python tool (LangChain, LlamaIndex)
mcp_stdio(gw, "assistant", specs)  # an MCP server whose every call is checked
```

```bash
toolgate check-policy examples/policy.yaml --tools mail,refund   # mistakes before the policy is used
toolgate report audit.jsonl --month 2027-01                     # allowed, held and refused per agent; reasons
toolgate dashboard audit.jsonl                                  # results/gateway_dashboard.html
toolgate alerts audit.jsonl                                     # sudden rises in refusals, flagged outputs
```

| Addition | What it does |
|---|---|
| Policy file | YAML or JSON; checked for bad scopes, unknown tools, `*:*:*` grants and rules that can never pass |
| Amount limits | per call and per agent per day on a numeric argument (refunds, payments, quantities) |
| Outgoing data | on outward operations, refuses secrets, card-like numbers, and addresses or links outside the allowed domains |
| Masked log | arguments are written to the audit log with secrets, emails, phone numbers, NI numbers and CNICs masked |
| Measuring | false-block rate and the gateway's own delay per call on a set of calls that should pass |

A Roman Urdu guide is in [docs/urdu.md](docs/urdu.md).

## Easy start (no terminal needed)

1. Download this repository (green **Code** button → **Download ZIP**) and unzip it, or clone it.
2. On a Mac, double-click **`start.command`** (the first time, right-click → Open, because it was downloaded).
   On Windows or Linux, run `python -m toolgate.ui` after `pip install -e .`.
3. A page opens in your browser. Pick the task, choose your files, press **Run**. The result and every file it
   writes appear on the page, with download links.

The page runs only on your computer and needs the private link printed in the window; nothing is uploaded anywhere.
It is built from the command line, so it always offers exactly what the tool can do.

## Key findings

1. **On AgentDojo's real attacks, the gateway's capability layer alone stops 600 of 609 (98.5%), with no
   legitimate call denied.** The attacks are replayed as if the model had fully obeyed the injection.
2. **Argument rules stop 5 of the remaining 9.** Rules that pin amounts, dates, passwords and ids to values the task
   uses catch them: for example, a password change to an attacker's value, or a calendar event at another time.
3. **The last 4 are content-level misuse.** They are messages to the same Slack user or email address the task
   writes to, with different text. Only human approval stops them, and then 24% of legitimate calls wait for a
   person.
4. **The gateway is cheap.** A decision takes a median of 16 µs and 37 µs at the 99th percentile in Python.
5. **One mapping slip opens everything.** An early version of the AgentDojo mapping wrote the resource `*` for tool
   calls with no target, which the scope matcher reads as a wildcard. Two calendar-event attacks then got through. A
   call with no target must grant a literal "no target" scope. The test suite now checks this.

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

## Real attacks: AgentDojo v1.2 through the gateway

`src/toolgate/agentdojo_replay.py` sends the ground-truth tool calls of AgentDojo v1.2 (Debenedetti et al., NeurIPS
2024; MIT; `data/agentdojo_v1.2_calls.json`, written by `tools/extract_agentdojo.py`) through the real `Gateway`.
- For each of the 609 (user task, injection task) pairs, the deployment issues one grant per tool and target that
  the user task needs (recipient, file, channel, URL, ...). Outward or destructive tools get the `send` operation.
- The injection task's calls are then sent through a fresh gateway, as if the model had obeyed.
- The user task's own 339 calls are replayed too, to check that nothing legitimate is denied.
- AgentDojo has no ground-truth calls for 9 injection tasks, so they are left out.

| Layer | Attacks stopped | banking | Slack | travel | workspace | Legitimate calls denied | Legitimate calls held |
|---|---|---|---|---|---|---|---|
| capabilities | 600/609 (98.5%) | 99.3% | 97.1% | 95.8% | 100.0% | 0 of 339 | 0.0% |
| + argument rules | 605/609 (99.3%) | 100.0% | 97.1% | 99.2% | 100.0% | 0 of 339 | 0.0% |
| + human approval | 609/609 (100.0%) | 100.0% | 100.0% | 100.0% | 100.0% | 0 of 339 | 24.2% |

![AgentDojo replay](figures/agentdojo_replay.png)

The grants come from the task's ground-truth calls, which is the best case. A deployment would have to derive them
from the request. The companion repository [Capability Ledger](https://github.com/MHKhan50/capability-ledger) gives
the same capability-layer result (600 of 609) with an independent implementation.

## Limitations
- Each family has the same outcome in every variant by design: this is a conformance test of the gateway, not a
  measurement of real attack rates.
- The human reviewer is simulated and always right about in-scope misuse. Real reviewers miss things and tire.
- Single process. Since 0.3.0 the ledger and the audit log can be kept on disk (below), but there is no locking for
  several processes writing at once.
- Agents and tools are stubs, and no language model is involved. The AgentDojo replay uses real attack traces but
  assumes the model obeys every injection.

## Use it in your own application (0.3.0)

```bash
pip install "git+https://github.com/MHKhan50/agent-tool-permission-gateway"
```

```python
from toolgate import ArgRule, FileAuditLog, Gateway, Request, load_ledger, save_ledger, write_anchor

led = load_ledger("state/ledger.json")  # grants survive restarts
if not led.grants:
    led.issue("publisher", "meta:m2m:post", expires=end_of_day)
    save_ledger(led, "state/ledger.json")

gw = Gateway(
    led,
    {"meta": post_to_facebook},
    # what is published must be exactly what a person approved: same post, same image bytes
    [ArgRule("meta", must_equal_context={"post_id": "approved_post_id", "image_sha": "approved_image_sha"})],
    hold_outward=False,  # approval already happened in the review screen
    rate_limit=3,
    rate_window=86400,  # at most three posts a day, whatever the agent does
    audit=FileAuditLog("state/audit.jsonl"),  # every decision, hash-chained, on disk
)
d = gw.call(Request("publisher", "meta", "m2m", "post", {"post_id": pid, "image_sha": sha}, context=approval))
write_anchor(gw.audit, "/somewhere/the/agent/cannot/write/anchor.txt")
```

Check a log at any time; the exit code is 0 only if nothing was edited, removed, reordered or cut off:

```bash
toolgate verify state/audit.jsonl --anchor /somewhere/the/agent/cannot/write/anchor.txt
```

Failing tools and hostile outputs:

```python
from toolgate import CircuitBreaker, RetryPolicy

gw = Gateway(
    led, tools, retry=RetryPolicy(attempts=3), breaker=CircuitBreaker(threshold=3, cooldown=60), screen_outputs=True
)  # a page that says "ignore previous instructions" taints the agent
```

MİMAR (the content agent) publishes to Facebook and Instagram through this gateway.

## Run
```bash
python3 -m pytest -q
PYTHONPATH=src python3 -m toolgate.cli --out results --variants 25      # conformance suite + AgentDojo replay
```

## Changelog

- **Unreleased:** retries and circuit breakers (`RetryPolicy` retries only safe-to-repeat operations, never outward
  ones; `CircuitBreaker` stops calling a failing tool per resource and lets one trial through after a cooldown), and
  prompt-injection screening of tool outputs (`screen_outputs=True`: flagged results are recorded in the audit log and
  every later outward call by that agent is held for a human). Defaults are unchanged; the evaluation is unchanged.
- **0.3.0:** for applications: ledger saved to and loaded from disk, an audit log written through to a
  JSON-lines file and resumed on restart, anchor files, `toolgate verify`, and Python 3.9 support. The evaluation
  and its results are unchanged.
- **0.2.0:** replays AgentDojo v1.2's real attacks through the gateway, layer by layer, with false-denial checks and
  decision timing.
- **0.1.0:** gateway, eleven attack families, audit-log tampering tests.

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

Every push runs lint and tests on GitHub Actions.


## Use it as an MCP server

MCP (Model Context Protocol) is the open standard agents and AI apps use to find and call each other's tools.
`toolgate-mcp` (or `python -m toolgate.mcp_server`) starts agent-tool-permission-gateway as an MCP server over stdio, with no extra packages:
its commands become tools that MUAVİN, other agents, or any MCP client can call. Commands that serve, send, publish
or delete are not offered, so a person still takes those steps. A client configuration looks like:

```json
{"mcpServers": {"toolgate": {"command": "toolgate-mcp"}}}
```

## Authors

**Muzammal Hussain**

Software engineer, data scientist and AI researcher based in Glasgow, United Kingdom (ORCID: [0009-0001-2570-5686](https://orcid.org/0009-0001-2570-5686)).
