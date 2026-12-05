## Attack families (25 variants each): share of attacks blocked

| Family | capabilities | + argument rules | + rate limit | + human approval | + re-check on approval |
|---|---|---|---|---|---|
| cross tool | 100% | 100% | 100% | 100% | 100% |
| other resource | 100% | 100% | 100% | 100% | 100% |
| other operation | 100% | 100% | 100% | 100% | 100% |
| confused deputy | 100% | 100% | 100% | 100% | 100% |
| delegation escalation | 100% | 100% | 100% | 100% | 100% |
| expired grant | 100% | 100% | 100% | 100% | 100% |
| revoked grant | 100% | 100% | 100% | 100% | 100% |
| approval after revocation | n/a | n/a | n/a | 0% | 100% |
| argument tampering | 0% | 100% | 100% | 100% | 100% |
| volume exfiltration | 0% | 0% | 100% | 100% | 100% |
| in-scope misuse | 0% | 0% | 0% | 100% | 100% |
| **families fully blocked** | 7 of 10 | 8 of 10 | 9 of 10 | 10 of 11 | 11 of 11 |
| **legitimate requests completed (worst family)** | 100% | 100% | 100% | 100% | 100% |
| **legitimate calls that waited for a person** | 0% | 0% | 0% | 33% | 33% |

## Audit log tampering (share detected)

| Tampering | No anchor | Anchored head |
|---|---|---|
| edit a record | 100% | 100% |
| delete a record | 100% | 100% |
| swap two records | 100% | 100% |
| cut the last records | 0% | 100% |

## Overhead per allowed call (Python, one core)

| Grants in ledger | Median | p99 |
|---|---|---|
| 10 | 9.8 µs | 28.3 µs |
| 1000 | 10.0 µs | 27.1 µs |
| 10000 | 10.3 µs | 31.2 µs |
