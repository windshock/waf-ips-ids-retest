# OCB TC-6: incident cases for TC-28

This is a retest specification derived from the 2026-12-28 OCB access, IDS, and automatic-block logs. The source analysis is `analysis/ocb-tc6-2026-12-28-payload-and-blocking.md`. The observations are not evidence that a WAF/IPS bypass succeeded. The raw source files stay in the ML-X repository.

The reusable project-wide test is **TC-28 URL interpretation differential** in `references/tc28_url_differentials.md`. `URL-Q01` through `URL-Q10` below are incident-specific examples, not separate TC numbers or the generic runner's default payloads.

Local parser calibration: start `assets/docker-coraza-waf-lab` with `docker compose up -d --build`, then run `python3 scripts/run_url_query_lab_probe.py --output-dir /tmp/ocb-url-query-local` from the repository root. The runner accepts loopback HTTP endpoints only. Compare `summary.csv` and raw request/response artifacts; these show how the **lab** backend parsed each input, not how OCB parsed it. Stop the lab with `docker compose down` after the run.

For repeat runs without local Docker images, use `python3 scripts/run_url_query_k8s.py --output-dir /tmp/ocb-url-query-k8s`. The Kubernetes Job runs the same WAF, backend, and probe inside one Pod and returns only the small evidence archive. See `deploy/k8s/README.md`.

## Contract and controls

- Use a local lab or an explicitly authorized test endpoint with the same URL decoding, query binding, routing, and WAF/IPS configuration as the system under examination. The existing Coraza TC-27 multipart lab does **not** implement the OCB notice-search SQL rules or the OCB backend; it cannot validate these cases.
- For each family, preserve the same host, path, query key order, headers, cookies, method, source identity, and timing as far as the test contract permits. Send a benign baseline, an unmodified detection marker, then the variant. A variant alone cannot establish a detection difference.
- Capture exact raw request bytes, each normalization stage at the edge, WAF/IPS match and action, backend-parsed query values including duplicates and order, application operation, response status/body, and timestamps. Record when HTTPS is terminated and whether the control can inspect plaintext. Repeated 200 responses alone do not establish a bypass.
- Run the same trio through the protected path and a backend-direct control in the lab. Confirm both paths receive the same logical input before comparing detection. If the backend rejects the variant, report parser rejection rather than a bypass.

## Case matrix

The values below are the exact URL spellings seen in `tc6_raw.jsonl`; all notice cases use `GET /api/v1.0/notice/list?page=1&size=3&keyword=<value>` unless a different key is shown. Do not use `pg_sleep` or message-sending endpoints against production. In the local lab, use harmless markers when the behavior under test is decoding or duplicate selection.

| Case | Baseline -> variant observed | Question to resolve | Evidence needed for a result |
|---|---|---|---|
| URL-Q01 percent/wildcard | `keyword=a` -> `%25`, `a%`, `%%` | Does invalid percent encoding reach the app, and does a decoded `%` trigger a search error? | Raw and decoded value, parser error, edge/WAF response origin, app error. Historical `%25`: 29 requests, 28 HTTP 500 and one 499; `a%`: five HTTP 200. |
| URL-Q02 boolean and comment | `'` -> `'%20or%201=1%20--` -> `%25%27%20or%20%271%27%3D%271` and `%25%27%20or%20%271%27%3D%272` | Does adding a leading encoded `%`, changing case, or adding `--` change detection while the backend sees an equivalent condition? | Baseline detection, exact IPS event/action, backend query value and app result for true and false. Historical leading-`%` pair: 8 and 6 requests, all HTTP 500. |
| URL-Q03 SQL syntax families | `%27%20AND%20SLEEP%283%29--`, `%27%3B%20SELECT%20pg_sleep%283%29--`, `%27%20and%20extractvalue%281%2Cconcat%280x7e%2Cversion%28%29%29%29--` | Which actual syntax is seen by each control, and which event name is raised? | IPS raw event and action for the exact request; do not infer time delay from access status alone. Replace functions with inert local markers if evaluating only normalization. |
| URL-Q04 decode depth | `a%20b` -> `a%2520b`; `%254f%254b` -> `%25254f%25254b`; `%2527` -> `%252527` | Does the edge/WAF decode a different number of times from the backend? | Raw, once-decoded, and backend-consumed values. Show a positive control that is detected and a variant with the same backend-consumed value before calling it a bypass. |
| URL-Q05 encoded separator | `x%26size%3D1` -> `x%2526size%3D1` | Does a nested `&size=1` become another parameter at any stage? | Ordered multi-value query map at WAF and backend; whether `size` changes from 3 to 1. Both historical spellings returned HTTP 200 without proving a split. |
| URL-Q06 repeated key | `keyword=%25` -> `keyword=%25&keyword=abc`; separately, `phone=...&phone=...` on the link-SMS path | Which duplicate wins or is rejected, and does the WAF inspect the value used by the backend? | WAF and backend ordered values, selected value, app error. Historical duplicates: 2 notice requests and 1 SMS request, all HTTP 500. Use dummy numbers and disable sending in the lab. |
| URL-Q07 other query slots | `size=3` -> `size=3%20or%201=1`, `size=3'`; `page=1` -> `page=1'`, `page=-1`; `sort=title,asc` -> `sort=title%27`, `sort=title%2c(select%201)` | Do validation and inspection vary by parameter type? | Parsed/validated values and rule match per key. Historical size/page malformed values yielded 400/500; sort variants yielded 200, with no proof of SQL execution. |
| URL-Q08 path normalization | `/api/v1.0/myinfo/detail` -> `/api/v1.0/myinfo/./detail`, `/api/v1.0/myinfo/../myinfo/detail`, `/api/v1.0/myinfo%2fdetail` | Do edge, control, and router select the same endpoint and auth rule? | Raw and normalized paths at each hop, router match, auth decision, response origin. Historical variants yielded HTTP 400; one `../` event was LOGX-based automatic response, not an IPS signature. |
| URL-Q09 method parity | POST-only FAQ, app-install SMS, download-link SMS, transfer history, refund validation, login info, coupon path -> same paths with GET | Can a method change reach the same handler or skip an inspection rule? | Router method match, WAF rule action, backend operation. Historical 14 GETs across seven paths all returned 405. Disable all outbound SMS in the lab. |
| URL-Q10 expression/format probes | `%25s`, `%251%24s`, `%24%7B1%2B1%7D`, `%E3%80%80` | Is the 500 tied to decoded `%`/format processing, and is a template-like expression ever evaluated? | Decoded app value and error stack in local lab, comparison to inert `%`/literal baseline. Historic format markers returned 500; expression and wide-space probes returned 200. |

## How to record the verdict

For each case, record: `case`, exact request, control and variant timestamps, transport visibility, WAF/IPS event name and **action**, backend-parsed value, app operation, response origin, result (`detected`, `rejected-by-parser`, `inspection-difference`, `inconclusive`). Reserve `bypass confirmed` for a positive control that is blocked, a variant that reaches the backend, and proof that the backend consumed the same prohibited value. If the device is outside the observed traffic path, mark visibility limited.

Record these cases under **TC-28** when they are actually rerun against an approved, target-shaped contract. Existing TC-17 automates duplicate **headers**, not repeated URL parameters. TC-01 is JSON/Unicode normalization, and TC-27 is multipart. Do not label historical OCB observations or this repository's generic parser calibration as a completed target TC-28 bypass test.
