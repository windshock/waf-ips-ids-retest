# Changelog

## 2026-12-30

### Added

- TC-29 partial offline analysis for dynamic IP enforcement timing, synthetic 1/10/50/100/200/500-subject fixtures, event correlation tests, and product-specific evidence notes. It does not change policies or send traffic.
- A loopback-only Kubernetes HTTP model for TC-29, request/device-correlated T1-T8 records, completed-Job evidence recovery, and a measured synthetic-lab result. No production policy or device is exercised.

## 2026-12-29

### Added

- TC-28 as a reusable URL query, path, and method interpretation differential test with an inert raw-HTTP runner, contract/readiness guidance, evidence rules, and Kubernetes lab control

### Changed

- TC-28 now separates parsed query pairs from handler-consumed values and rule matches from enforced actions; unknown evidence stays unknown. Added a Kubernetes-only evidence lab and twelve verification checks.
- TC-27 now includes a plain marker positive detection control before evaluating multipart variants
- Suricata sensor base moved to Debian trixie after its bookworm package became unavailable

## 2026-09-30

### Added

- `references/trendmicro-tippingpoint-deflate-bypass.md`: disclosure reference for Trend Micro TippingPoint IPS deflate-encoding inspection bypass submitted to PSIRT on 2026-03-26; documents the root cause, PoC results, suggested remediation, and relationship to TC-18
- `scripts/tippingpoint_deflate_poc.py`: sanitized minimal PoC script from the PSIRT submission; sends plain, gzip, and deflate variants of the same JNDI payload to compare IPS detection behavior

### Changed

- linked TippingPoint deflate bypass disclosure to TC-18 reference and vendor decompression settings table

## 2026-05-06

### Added

- `scripts/run_tc27_multipart_probe.py`: automated runner for TC-27 multipart/form-data parsing differentials covering 8 variants (baseline, duplicate-boundary-param, non-UTF8-header-byte, garbage-before-boundary, garbage-after-final, utf16le-part-charset, duplicate-part-content-type, trailing-space-end-marker); includes per-case fail-open classification with `failopen` and `failopen_signal` columns in summary.csv
- `assets/docker-coraza-waf-lab/`: white-box Coraza WAF lab (Executor :8009 -> Coraza proxy :9091 -> Node.js busboy backend :3009); architecture based on https://github.com/HacktronAI/skills/tree/main/environments/vercel-waf-env; `waf/coraza.conf` is intentionally exposed so Claude can read detection logic and design targeted variants - the key difference from black-box testing
- documented `garbage_after_final` as a WAF inspection gap, not a confirmed bypass: Coraza v3.2.1 terminates multipart inspection at `--boundary--` and ignores trailing epilogue data, but busboy also ignores that epilogue and does not surface the marker in `parsed_fields`
- TC-27 row to `references/tc_matrix.md` with goal, controls, prerequisites, minimum evidence, and Control Rules for fail-open and parsing-differential outcomes
- TC-27 coverage entry to `references/execution_coverage.md`
- dedicated `scripts/run_multipart_parser_probe.py` runner for multipart/form-data parser differential evidence, with HTTP/1.1 raw requests and optional HTTP/2 edge rows labeled as `MULTIPART-H2-DOWNGRADE`
- dedicated `scripts/docker_multipart_parser_lab.sh` and `assets/docker-multipart-parser-lab/` calibration lab for comparing WAF-view and backend-view multipart parsing
- `references/multipart_parser_differentials.md` documenting the Docker lab, probe cases, and conservative interpretation rules

### Changed

- added Step 0.5 (WAF Behavior Inference) to `SKILL.md` workflow between Step 0 and Step 1: run TC-27 first when multipart endpoint is in scope; read `waf/coraza.conf` before designing variants when white-box lab is available
- added TC-27 execution guidance and outcome taxonomy to `SKILL.md` Step 3
- added `run_tc27_multipart_probe.py`, `docker-coraza-waf-lab/`, `run_multipart_parser_probe.py`, and `docker_multipart_parser_lab.sh` to `SKILL.md` resource lists
- added `verdict_guardrail` to TC-27 runner output so raw WAF-path results remind reviewers that bypass verdicts require backend parsed-field or backend-log evidence
- updated `references/tc24_reference_notes.md` with bypass-to-TC-27-variant mapping table linking all 5 article bypass techniques to their corresponding probe cases
- linked multipart parser differential coverage into `SKILL.md`, `references/quick_start.md`, `references/execution_coverage.md`, and `references/tc_matrix.md`
- clarified that multipart parser rows are helper evidence for TC-09, TC-11, TC-23, and TC-16 when HTTP/2 downgrade behavior is involved
- strengthened parser-differential reporting rules so WAF/IPS logs alone cannot support a bypass verdict without backend parsed-field or backend-log evidence

## 2026-03-30

### Added

- dedicated `scripts/run_tc24_smuggling_probe.py` runner for `quoted_string_crlf` and escaped LF/CR evidence
- dedicated `scripts/run_tc24_multiip_probe.sh` and `scripts/tc24_multiip_client.py` helpers for isolated multi-client Docker-lab fan-out testing
- `references/tc24_reference_notes.md` documenting the external references used for TC-24 runner design and interpretation updates

### Changed

- expanded `SKILL.md` guidance for TC-24 so single-request anomaly, hidden request execution, response-queue poisoning, and fan-out pressure are reported as distinct outcomes
- added fresh-lab or cooldown rerun guidance before writing a stable TC-24 fan-out ceiling or DoS number
- strengthened `references/retest_process.md` and `references/evidence_model.md` so facts, premises, hypotheses, and conclusions are separated before impact escalation
- updated `references/service_situation_lab.md` and `references/tc_matrix.md` to require distinct client IPs or namespaces when concurrency, fan-out, or cross-user TC-24 claims are in scope
- updated `references/quick_start.md` with TC-24 smuggling and multi-client fan-out examples
- clarified the experiment workflow so repeated TC-24 reruns improve the lab or downgrade the claim instead of stretching a weak interpretation

### Fixed

- corrected the sample origin lab so app role selection, POST handling, upgrade flow, and front-port mapping align with the intended origin-shape calibration workflow
- refreshed the sample Docker origin lab assets so they can be reused for target-shaped parser and response-origin calibration without hand-editing the lab first
