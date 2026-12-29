# TC-29 SOC handoff example (synthetic only)

This is a formatting example from `tc29-synthetic-result/`, not a live device measurement.

- Run: `synthetic-tc29`; case: `DB-01`; cycle: `1`; anonymized subject: `synthetic-client-001`
- Scope/version: `web-lab` / `synthetic-v1`; two expected sensors; UTC timestamps; stated clock uncertainty: 0 ms
- Observation end: `2026-01-02T00:00:00+00:00`; completed evidence chains: 1/1; missing devices: 0
- Detection and threshold: T1 `synthetic-client-001-1-T1-0`, T2 `synthetic-client-001-1-T2-1`
- Submission, acceptance, distribution: T3 `synthetic-client-001-1-T3-2`, T4 `synthetic-client-001-1-T4-3`, T5 `synthetic-client-001-1-T5-4`; job `job-001-1`
- Device application: T6 `synthetic-client-001-1-T6-6` on `sensor-a`, `synthetic-client-001-1-T6-8` on `sensor-b`
- Origin observation: T7 `synthetic-client-001-1-T7-5` on a new connection through `sensor-a` at T2+4,000 ms
- Request-specific blocks: T8 `synthetic-client-001-1-T8-7` on `sensor-a` at T2+8,000 ms and `synthetic-client-001-1-T8-9` on `sensor-b` at T2+9,000 ms
- Interpretation: the comparable origin/block observations bound the `sensor-a` observation window to T2+4,000 through T2+8,000 ms. They do not identify the exact internal activation time. No real device or production path was tested.
- Evidence: `tc29-synthetic/contract.json`, `tc29-synthetic/events.jsonl`, and `tc29-synthetic-result/{summary.json,summary.csv,timeline.json}`
