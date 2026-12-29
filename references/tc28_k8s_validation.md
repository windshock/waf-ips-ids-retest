# TC-28 Kubernetes lab validation (2026-12-29)

This is a synthetic Coraza and Node.js lab result, **not** a finding about a deployed control. The Job ran in a dedicated test namespace with Pod-loopback endpoints. No production request was sent. Reproduce with `assets/k8s-tc28-lab/README.md`. The recovered evidence is kept locally under `artifacts/tc28-k8s-final-verified-20261229/` and is not committed. The table below records the final run. Earlier setup and intermediate runs are not counted as final validation.

| ID | Expected | Actual final run | Result | Evidence in local artifact directory |
|---|---|---|---|---|
| V01 | Normal parsed and consumed values agree | `value`, `SAFE` | PASS | `V01.json` |
| V02 | Empty differs from absent | `empty`, `""`, consumption confirmed | PASS | `V02.json` |
| V03 | Missing parameter is absent | `absent`, `null`, no value consumed | PASS | `V03.json` |
| V04 | Ordered duplicates differ from selected value | `FIRST`, `SECOND` parsed; `FIRST` consumed | PASS | `V04.json` |
| V05 | Handler does not consume | `not-consumed`, `null` | PASS | `V05.json` |
| V06 | Missing handler evidence stays unknown | `consumed_value=unknown` | PASS | `V06.json`, `validation.json` |
| V07 | Detection-only matches without blocking | rule 1010 matched; action `pass`; HTTP 200; backend consumed marker | PASS | `V07.json`, `waf.log` |
| V08 | Blocking action has device evidence | rule 1010 matched; action `block`; enforcement confirmed | PASS | `summary.json`, `waf.log` |
| V09 | Missing control event cannot prove action | Rejoining a captured row against an empty log resets action to `unknown` | PASS | `validation.json` (evidence-omission check) |
| V10 | Wrong request ID cannot prove consumption | Using a mismatched ID on a real response returns `unknown` | PASS | `safe_baseline_backend.body`, `validation.json` |
| V11 | Previous result fields remain readable | All 15 checked legacy fields present | PASS | `summary.json`, `validation.json` |
| V12 | CSV and JSON have the same row meaning | 22 rows equal after CSV reading | PASS | `summary.csv`, `summary.json`, `validation.json` |

The runner sent 11 cases to each of the protected and backend-direct endpoints (22 requests). The protected plain marker returned 403 with `rule_matched=true`, `control_action=block`, and `enforcement_confirmed=true`. Its `consumed_value` is **unknown** because that request did not reach the handler; the backend-direct control is a separate request and shows only what the backend would consume. The double-encoded case passed the WAF but the handler consumed an encoded string, not the plain marker. No bypass is claimed. V09 and V10 are omission/correlation tests using real captured responses, not claims that the cluster lost logs. The detection-only policy was verified separately using the same synthetic marker. The final run recorded 12 PASS, 0 FAIL, and 0 BLOCKED checks; the earlier failed setup attempts are documented here rather than counted as passing tests.

Representative handler response fields from `V04.json`:

```json
{"query_pairs":[["term","FIRST"],["term","SECOND"]],"selected_parameter":"term","consumed_value":"FIRST","consumption_policy":"first-value","handler_id":"/search","consumption_state":"multiple","consumption_confirmed":true,"evidence_source":"tc28-handler"}
```

Before this change, `summary.json` contained `"control_rule": "plain marker must be detected; variant must reach backend with the same prohibited value"` and parsed `query_pairs` without a handler-consumption record. It now carries the shared rule text from the runner: `A bypass claim requires a blocked plain marker, a passing variant, correlated control evidence, and confirmed consumption of the same logical value.` Each row has independent `rule_matched`, `control_action`, `enforcement_confirmed`, `backend_consumption_confirmed`, and `evidence_completeness` values. The protected marker row reads `true`, `block`, `true`, `unknown`, `visibility-limited` respectively. The old CSV columns remain.

Regression: the same Kubernetes Job ran nine TC-27 multipart requests through the protected WAF. `baseline_multipart` returned 200 and `plain_attack_marker` returned 403, with the remaining seven requests completing. All 13 Python unit tests passed (7 existing, 6 new). This does not prove every deployment integration or arbitrary concurrent traffic behavior; only this synthetic lab configuration was exercised.
