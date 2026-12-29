# TC-29 Kubernetes synthetic lab validation

Run date: 2026-12-30. This is an actual Kubernetes Job run in a dedicated test namespace, using a **synthetic, in-Pod HTTP blocking model**. It is not a real WAF/IPS, vendor manager, or production enforcement measurement. The Job used only loopback HTTP with no Service or externally exposed endpoint.

Evidence: [recovered K8s artifacts](../assets/examples/tc29-k8s-evidence/), especially `validation.json` (runtime and Pod name), `http_requests.json`, `events.jsonl`, `result/summary.json`, and `result/timeline.json`. Reproduction: [K8s lab README](../assets/k8s-tc29-lab/README.md).

| Check | Observed result | Assessment |
|---|---|---|
| Job completion and HTTP checks | Job completed; 47/47 checks passed, 0 failed | PASS for this synthetic model |
| Normal two-device case (DB-01) | Before application, two requests reached the origin (`200`, `synthetic-origin-ok`); after application, each device returned `403`, `synthetic-device-block`, with request-specific T8 records | PASS for evidence correlation; not a device performance claim |
| Ten-subject batch (DB-05) | Ten subjects triggered the model, shared one batch job, and each had per-device block records; all ten groups had complete chains | PASS for batch grouping |
| Missing device (DB-07) | `sensor-a` blocked; `sensor-b` still forwarded to origin; summary: `missing_devices=sensor-b`, `execution_status=inconclusive`, `t2_to_all_block_ms=unknown` | PASS for conservative interpretation |
| Unaffected control (DB-10) | Three origin responses; `enforcement_confirmed=not-applicable` | PASS for control separation |
| CSV/JSON and archive | 13 groups, 12 evidence-complete, one incomplete; recovered seven files; CSV cases match JSON cases | PASS for artifact consistency |

The model's observed T2-to-all-block time was 5 ms for DB-01; the 11 measured groups had P95 17 ms. These numbers describe only local Python handlers on one Pod and **must not** be used as expected IPS latency. `pass` denotes a complete normalized evidence chain, not a performance target met. One incomplete group and the unaffected control are excluded from the all-block percentile denominator (11 measured groups, not 13).

The first Job execution completed but its detailed files could not be copied from a completed Pod. Evidence archive recovery was added, then the Job was rerun. The committed artifacts come from the final run, which also records `runtime=kubernetes` and the Pod name. Real device configuration, distribution queue, clock synchronization across hosts, expiry, existing sessions, and actual traffic path remain unverified.
