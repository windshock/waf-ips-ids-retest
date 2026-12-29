# TC-28: URL interpretation differential

TC-28 tests whether an edge control, WAF/IPS, router, and backend interpret the same URL query, path, and method consistently. It is a reusable test family, not an incident label. Use it for an approved endpoint with a known query and routing contract. TC-17 remains the duplicate **header** test; TC-28 covers duplicate **query keys**.

## Minimum contract

- Protected origin and exact origin-form request target with one `{value}` placeholder in a query value, for example `/search?page=1&term={value}` and `--parameter term`.
- Method, Host, accepted headers, and any synthetic session context needed for the endpoint. Keep them the same across the control and variants.
- A harmless safe value and a harmless marker value. Confirm the plain marker is **blocked with device action evidence** before any bypass claim. A rule match alone is detection, not blocking. Never substitute a real injection or message-sending action just to make the control fire.
- Run each accepted query key under its own contract. If a numeric or enumerated field rejects the inert marker before inspection, record parser rejection or an inconclusive detection comparison; do not force an invalid value and call its 400/500 response a bypass.
- Visibility and location of the control, its rule match and **action**, and the backend-consumed values. A backend-direct lab path or instrumented application log is required for a parsing-differential verdict.

Use `scripts/run_tc28_url_differential_probe.py` for raw HTTP/1.1 request and response capture. It defaults to loopback origins and inert markers. A non-loopback approved test endpoint requires explicit `--allow-remote`; the flag is not authorization. Path and method variants are opt-in because they may select a different handler or cause a side effect. For a non-loopback origin they additionally require `--confirm-route-safety` after verifying the contract is side-effect-free.

```sh
python3 scripts/run_tc28_url_differential_probe.py \
  --url http://127.0.0.1:9091/ \
  --backend-url http://127.0.0.1:3009/ \
  --request-target '/search?page=1&term={value}' \
  --parameter term \
  --output-dir /tmp/tc28-local
```

The repository's Coraza model includes a separate TC-28 marker rule. Start its WAF and backend with `docker compose -f assets/docker-coraza-waf-lab/docker-compose.yml up -d --build backend waf`, run the command above, then stop them with `docker compose -f assets/docker-coraza-waf-lab/docker-compose.yml down`. This is a model calibration, not a verdict about any deployed control.

## Case families

| Family | Default cases | Question |
|---|---|---|
| Controls | `safe_baseline`, `plain_marker_control` | Does the endpoint accept the safe value, and does the visible control detect the unmodified marker? |
| Percent decoding | `percent_marker_upper`, `percent_marker_lower`, `double_percent_marker` | How many times is the value decoded, and do different hex spellings change inspection or backend consumption? |
| Query tokenization | `space_percent`, `space_plus`, `encoded_separator` | Does a separator or space become a new parameter or a different value at any hop? |
| Duplicate key | `duplicate_safe_first`, `duplicate_marker_first` | Which value does each component inspect and which value does the backend select? Preserve both values and order. |
| Malformed percent | `malformed_percent` | Is the input rejected, preserved literally, or normalized? A 200 or 500 alone does not identify the owner. |
| Path normalization (opt-in) | `path_dot`, `path_parent`, `path_encoded_slash` | Do edge, WAF/IPS, router, and authorization select the same route? These variants are not assumed equivalent. |
| Method parity (opt-in) | `method_switch` | Does GET versus POST select the same route or inspection rule? The default switched POST has an empty body. |

`summary.csv` uses `tc=TC-28` and preserves the original columns. It also includes the request ID, raw target, parsed query pairs, handler-selected parameter, consumed value, policy, handler ID, consumption state, and evidence source. The parsed pairs are **not** proof of application consumption. The test handler selects the first value of the requested parameter; `absent`, `empty`, `multiple`, and `not-consumed` remain distinct. Without correlated handler evidence, consumption is `unknown`. Raw requests, headers, and bodies remain separate artifacts. Control match and action default to `unknown` until a request-ID-correlated device record is joined with `--enrich-summary` and `--control-evidence`. HTTP status never supplies those fields.

The machine-readable control rule is defined once in `scripts/run_tc28_url_differential_probe.py` and copied into every `summary.json`:

> A bypass claim requires a blocked plain marker, a passing variant, correlated control evidence, and confirmed consumption of the same logical value.

## Verdict rules

1. `detected`: `rule_matched=true` for the same request ID. This says nothing about enforcement. `control_action=pass` and `control_action=block` are separate states. Unknown or absent logs cannot be called a miss.
2. `parser-rejected` or `route-changed`: the backend rejects the variant or uses a different route/value. Do not call this a bypass.
3. `inspection-difference`: the plain marker is matched, the variant has a different documented control action, and raw/normalized values explain the difference, but backend consumption is not yet proven.
4. `bypass confirmed` **only for the tested configuration**: the plain marker is blocked, the variant passes the same visible control, and the backend consumes the same prohibited logical value or operation. Keep the claim scoped to the lab or target actually tested.
5. `inconclusive` or `visibility-limited`: missing rule/action logs, no handler-consumed value, unknown TLS inspection, or request-to-event correlation based only on IP and nearby time. `enforcement_confirmed` and `backend_consumption_confirmed` are independent; `evidence_completeness` is not a bypass verdict.

Incident-specific case sets can be mapped to TC-28, but they do not change the generic default payloads or establish a bypass without a target-shaped retest.

## Reference basis

- [RFC 3986, Sections 2 and 6](https://www.rfc-editor.org/rfc/rfc3986.html): percent-encoding hex case is equivalent, but decoding reserved delimiters can change interpretation. Unreserved octets may be normalized; repeated decoding is not a valid assumption. This is why the runner saves raw spelling and backend-consumed values separately.
- [WHATWG URL Standard](https://url.spec.whatwg.org/): form-style query parsing maps `+` to space and represents repeated names as ordered tuples; `getAll()` returns matching values in list order. The Node echo backend follows this model, but another backend or WAF may select a different value.
- [OWASP WSTG, HTTP Parameter Pollution](https://wstg.owasp.org/latest/11-Injection/18-HTTP_Parameter_Pollution/): compare single safe, single marker, and duplicate-key requests. Duplicate parameters alone are not a vulnerability; the selected or combined application value matters.
- [RFC 9110, Section 9.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.1): method semantics distinguish safe methods, but an implementation can still have side effects. That is why method switching is opt-in and restricted to a lab or an approved, side-effect-free contract.

These references define syntax and test reasoning; none establishes how a particular deployed WAF or application handled an observed request. That must be measured at each hop.
