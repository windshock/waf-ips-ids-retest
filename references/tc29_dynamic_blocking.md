# TC-29: dynamic IP enforcement timing

TC-29 separates a detection from an IP registration, management-system receipt, device application, and the first request-specific block. The generic workflow is product-independent. It accepts only an approved isolated lab export or anonymized offline records. It never sends traffic, registers an IP, or changes a policy. The historical distributed-web example is [anonymized](../analysis/distributed-web-incident-2026-12-28.md); its post-registration web arrivals are not a measured enforcement delay.

## Contract and evidence

The contract JSON fixes `run_id`, `policy_scope` (destination, port, protocol, direction and segment), `policy_version`, `expected_devices`, `observation_end`, and `clock_uncertainty_ms`. Event JSONL is one object per record. Each record needs `event_id`, `run_id`, `case_id` (`DB-01` through `DB-10`), anonymized `subject_key`, `cycle_id`, `policy_scope`, `policy_version`, `stage`, timezone-aware `timestamp`, and `evidence_source`. Repeated cycles stay separate. Raw IPs and production credentials do not belong in this export.

| Stage | Meaning | Required evidence in normalized export |
|---|---|---|
| T1 | First matched detection | `detector-log`, `rule_matched=true` |
| T2 | Policy threshold met | `detector-log`, `threshold_met=true` |
| T3 | Automation submitted | `job_id`, `stage_state=submitted` |
| T4 | Manager accepted | same `job_id`, `stage_state=accepted` |
| T5 | Distribution started | same `job_id`, `stage_state=started` |
| T6 | Device applied | `device-state`, `device_id`, `application_state=applied` |
| T7 | Origin saw a request | `origin-log`, `request_id`, `origin_seen=true`; record `device_id` and `connection_state` (`new` or `existing`) when known |
| T8 | Device blocked an exact request | `device-log`, `device_id`, `request_id`, `control_action=block` |

The input is a **normalized evidence contract**, not a parser for arbitrary vendor exports. Verify each source's time meaning and device/path identity before mapping it. A submitted API call is T3, not T6 or T8. A `200`, `403`, timeout, missing origin record, or device log with no correlated request ID does not create T8. A request may have been blocked by an unrelated rule; verify the policy version and scope. `device_id` in T7 is the observed path only when the export can establish it.

`summary.json` and `summary.csv` retain the standard evidence columns, use `tc=TC-29` and `case_id=DB-xx`, and add stage intervals in milliseconds. `timeline.json` keeps the event IDs and sources for review. `pass` means the normalized evidence chain is complete, **not** that the block met a performance target. It requires all expected devices to have T6 and T8 evidence plus T1-T5; one blocked device with another missing is `inconclusive`, though that one request's block remains observed. DB-10 is an unaffected control: two or more origin response records and no enforcement stages constitute a complete control observation, with enforcement fields `not-applicable`. Missing evidence is `unknown`, never zero. A negative stage interval, a block before device application, or multiple job IDs in one cycle downgrades the timing to `unknown`.

`enforcement_window_lower_ms` is the last *new-connection* T7 on the same device before the first T8, measured from T2. `enforcement_window_upper_ms` is that first T8 from T2. They bound an observation window, not the exact internal activation instant. They stay `unknown` when the comparable T7 is absent. `clock_uncertainty_ms` is recorded alongside every time difference; a difference no larger than twice that uncertainty is `unknown`. The population summary uses only complete groups with a measured all-device T8 time; it reports the denominator and never inserts unfinished groups as zero. P50/P95/P99 use nearest-rank percentiles.

## Case families

| ID | Comparison | Required distinction |
|---|---|---|
| DB-01 | One subject | Detection, threshold, application, first block, expiry |
| DB-02 | 1/10/50/100/200/500 subjects | Subject count vs job count, incomplete denominator |
| DB-03 | End-to-end timing | Stage intervals, timezones, clock uncertainty |
| DB-04 | Distribution queue | T4 receipt vs T5 start and queue recovery |
| DB-05 | Individual vs batch | Same subject set and policy; compare distinct job IDs, not just elapsed time |
| DB-06 | Existing connections | New and existing connection arrivals after application |
| DB-07 | Multiple devices | First and last application, missing members |
| DB-08 | Status integrity | Registration, device state, request-level block, duplicate and expired entries |
| DB-09 | Queue recovery | Input end, final completion, retries, stalled head job |
| DB-10 | Legitimate control | Unaffected client's response count, errors and latency |

The shipped analyzer covers these families **partially**: it computes the available stage intervals, device coverage, job count, post-application origin arrivals, and DB-10 control response count/error/P95. It does not infer TTL expiry, queue depth, policy exceptions, actual traffic path, or a product's internal activation from missing records. Collect those manually or extend the normalized export before claiming the corresponding DB case is complete.

## Offline run

```sh
python3 scripts/generate_tc29_fixtures.py --count 10 --scenario normal --output-dir /tmp/tc29-input
python3 scripts/analyze_tc29_enforcement.py --contract /tmp/tc29-input/contract.json --events /tmp/tc29-input/events.jsonl --output-dir /tmp/tc29-output
```

The generator supports six sizes and `normal`, `aggregate-wait`, `queue-stall`, `partial-device`, `existing-session`, `missing-action`, `clock-skew`, `duplicate`, `batch`, `individual`, and `unaffected-control` scenarios. These are **synthetic** records, not vendor performance measurements. See [TippingPoint notes](tc29_tippingpoint_notes.md) only when the actual path and product/version are confirmed.

A synthetic [SOC handoff example](../assets/examples/tc29_soc_handoff.example.md) shows how to retain event IDs, denominators, and the observation window without implying a live enforcement measurement.

The [Kubernetes synthetic HTTP lab](../assets/k8s-tc29-lab/README.md) also checks that real HTTP requests inside one Pod produce origin-arrival and request-specific block events that the analyzer can distinguish. Its [measured model result](tc29_k8s_validation.md) is **not** a real device timing result. Actual queue, policy deployment, expiry and traffic-path measurements still require an approved device-specific lab.
