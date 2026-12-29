# Kubernetes lab runs

## All Compose labs

From the repository root:

```sh
python3 scripts/run_legacy_labs_k8s.py --output-dir /tmp/waf-retest-all-k8s
```

This creates one temporary **privileged Docker-in-Docker Pod** in namespace `waf-ips-ids-retest`, copies this repository's `assets/` and `scripts/` into it, and executes the existing Compose files and probe scripts there. Pass `--kubeconfig` or set `KUBECONFIG` for the approved lab. It runs the multipart parser lab (HTTP/1.1 and HTTP/2), sample-origin lab, response-origin lab, Suricata inline NFQUEUE lab, and Coraza TC-27 and TC-28 tests. The optional Coraza `executor` service is deliberately not started: it accepts arbitrary Python code and must not be exposed on a shared cluster. The WAF, backend, and probes are still exercised.

For a focused Coraza check, add `--only-coraza`. TC-27 includes a plain marker positive control: it must be blocked by model rule 1009 while backend-direct receives it. TC-28 has a separate inert URL marker rule 1010 and its own plain-marker control. These are findings about the **repository's white-box model only**, not about OCB or a deployed WAF.

The runner verifies the expected control responses, classifications, and Suricata `eve.json` drop events, copies evidence to the output directory (about 2 MB in the verified run), then deletes the Pod. If any step fails, it leaves the Pod for diagnosis; use `--collect-existing --output-dir <new-dir>` after resolving the issue. The Pod has a one-hour deadline. Choose a test node with sufficient ephemeral storage and dependency egress before running. Build and image downloads need network access. The Pod is **not** network-isolated; the probe scripts themselves use only their lab endpoints.

The Suricata sensor Dockerfile uses Debian trixie because the current bookworm repository no longer supplies the `suricata` package. The inline test must show two successful client requests, four client timeouts, and four matching blocked rule IDs plus drop events in `suricata/eve.json`. The other labs must pass their recorded baseline and response-origin controls. These results validate the **local models**, not an OCB device or production path.

The runner's readiness checks are important: without them, a just-started mock backend can yield an nginx 502 instead of the intended upstream 403. Do not treat that startup race as a response-origin finding. Failed runs leave `up.log`, `probe.log`, and Compose logs under the Pod's `/work/results/` for inspection until the Pod deadline.

The older Docker Compose wrappers remain available for local use, but running this command does not install Docker images on the Mac. The Pod's Docker images and writable layers are deleted with the Pod's `emptyDir`. The small evidence copy and repository source remain local.

## TC-28 safe parser-calibration Job

From the repository root:

```sh
python3 scripts/run_url_query_k8s.py --output-dir /tmp/ocb-url-query-k8s
```

The command creates namespace `waf-ips-ids-retest`, updates three source ConfigMaps, and starts one Job. The Job builds the existing Coraza proxy and installs the busboy backend in the cluster, then runs the same 16 safe URL-query/path/method cases over Pod loopback. No production host is contacted by the probe. The build does download Go and npm dependencies; the Pod is **not** network-isolated. Choose a test node with sufficient capacity.

This Job checks parser behavior only; it does not run the TC-28 plain-marker detection control. Use `assets/k8s-tc28-lab/README.md` for the direct Kubernetes TC-28 control and handler-consumption test.

The runner retrieves a compressed archive from the probe log, verifies 32 responses and WAF/backend parser parity, then removes the Job. The output directory contains `summary.csv`, `summary.json`, raw request/response files, and `waf.log`. An interrupted run leaves its Job for inspection; resume retrieval with `--collect-existing --output-dir <dir>`. If a failed Job exists, inspect it before deleting it with `kubectl -n waf-ips-ids-retest delete job url-query-lab`.

This is a **parser calibration only**. The Coraza rules and backend are the repository's TC-27 lab, not the OCB WAF/IPS policy or OCB application. A 200 or parser match here does not prove an OCB detection gap or bypass. The case contracts and required evidence for a target-shaped retest are in `references/ocb_tc6_url_retest.md`.
