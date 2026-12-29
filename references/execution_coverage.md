# Execution Coverage

Use this map to understand whether a TC has a direct runner, needs target-specific setup, or is intentionally conditional.

| TC | Coverage | Runner or method | Notes |
| :---- | :---- | :---- | :---- |
| TC-08 | automated | `scripts/run_tc08_contract_probe.py` | strongest for contract-aware segmentation |
| TC-09 | manual-only | `scripts/run_tc09_manual_stub.py` | raw relay build and parser contract are still target-specific |
| TC-10 | manual-only | `scripts/run_tc10_manual_stub.py` | requires a real app encryptor, accepted endpoint contract, and live key flow |
| TC-12 | automated | `scripts/run_tc12_oversize_probe.py` or `scripts/run_contract_json_mutation_probe.py --mode tc12` | use the contract-aware path for live app/auth JSON contracts |
| TC-15 | automated | `scripts/run_tc15_lax_json_probe.py` or `scripts/run_contract_json_mutation_probe.py --mode tc15` | use the contract-aware path for live app/auth JSON contracts |
| TC-17 | automated | `scripts/run_tc17_canonical_probe.py` | raw duplicate header probes |
| TC-18 | automated | `scripts/run_tc18_compressed_probe.py` | plain vs compressed body variants |
| TC-19 | automated | `scripts/run_tc19_authority_probe.py` | host or forwarded mismatch |
| TC-20 | automated | `scripts/run_tc20_cache_probe.py` | cache indicators still depend on target behavior |
| TC-21 | automated | `scripts/run_tc21_cookie_probe.py` or `scripts/run_contract_json_mutation_probe.py --mode tc21` | use the contract-aware path when the endpoint depends on accepted cookies or auth headers |
| TC-22 | automated | `scripts/run_tc22_json_duplicate_probe.py` or `scripts/run_contract_json_mutation_probe.py --mode tc22` | use the contract-aware path for live app/auth JSON contracts |
| TC-23 | automated | `scripts/run_tc23_charset_probe.py` or `scripts/run_contract_json_mutation_probe.py --mode tc23` | use the contract-aware path for live app/auth JSON contracts |
| TC-24 | automated | `scripts/run_tc24_chunk_probe.py` | chunk extension and trailer probes |
| TC-25 | conditional | no default runner | only if the target actually supports HTTP/3 |
| TC-26 | conditional | no default runner | only if the target actually uses websocket or SSE |
| TC-27 | automated | `scripts/run_tc27_multipart_probe.py` | requires POST endpoint accepting multipart/form-data; 9 cases (safe baseline, plain marker detection control, 7 differential) included by default; use benign `--probe-value` unless the Coraza white-box lab is active; bypass verdicts require backend parsed-field or backend-log evidence |
| TC-28 | automated with contract | `scripts/run_tc28_url_differential_probe.py` | inert URL query cases by default; path/method cases opt-in; handler consumption is recorded only from correlated handler evidence; rule/action require correlated device logs; absent evidence remains unknown |
| TC-29 | partial offline automation; synthetic K8s calibration | `scripts/analyze_tc29_enforcement.py`, `assets/k8s-tc29-lab/` | normalized event export plus isolated loopback HTTP model; actual path, policy, TTL, queue state and device configuration remain manual; no real-device active probe |

`manual-only` does not mean optional. It means the generic skill cannot safely automate the target-specific contract without more context.

`automated` also does not mean “safe to use generically on every captured app request.” When a real contract is available and the endpoint depends on accepted headers, cookies, or envelope shape, prefer the contract-aware path over the generic runner.

Cross-cutting helper runners:

- `scripts/run_scheme_parity_probe.py`: compare plaintext `http://` and `https://` for the same path. Use this before describing a timeout as affecting "HTTP and HTTPS" together.
- `scripts/run_multipart_parser_probe.py`: send HTTP/1.1 multipart parser differential probes, with optional `--transport h2` rows kept separate as `MULTIPART-H2-DOWNGRADE`.
- `scripts/docker_multipart_parser_lab.sh`: run the dedicated Docker calibration lab for WAF-view vs backend-view multipart parsing. Treat it as helper evidence for TC-09, TC-11, TC-23, and TC-16 when HTTP/2 is used. Compare backend-direct artifacts before writing bypass language.
- TC-17 covers duplicate headers, not repeated URL parameters. Use the TC-28 runner and `references/tc28_url_differentials.md` for query-key selection and decoding tests.

`MULTIPART-PARSER` is a helper evidence category alongside TC-27. Use TC-27 for the canonical multipart bypass matrix, and use `MULTIPART-PARSER` / `MULTIPART-H2-DOWNGRADE` when you need a smaller calibration lab or HTTP/2 edge comparison. WAF/IPS logs alone can show an inspection gap, but they cannot confirm backend-consumed bypass.
