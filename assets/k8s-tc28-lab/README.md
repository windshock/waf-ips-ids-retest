# TC-28 isolated Kubernetes evidence lab

Run only in an approved test namespace. This Job uses Kubernetes containers directly, not Docker Compose. The WAF, detection-only WAF, backend, and probe share a Pod loopback interface. No ingress, NodePort, public endpoint, or production target is used. The synthetic handler has no writes. Go and npm dependencies are downloaded inside the Job; allow image pulls and dependency egress only in the approved lab.

From the repository root, set `NS` to a dedicated namespace you own. Do not reuse a production or shared namespace:

```sh
export NS=tc28-synthetic-lab
kubectl create namespace "$NS"
kubectl -n "$NS" create configmap tc28-waf-source --from-file=main.go=assets/docker-coraza-waf-lab/waf/main.go --from-file=coraza.conf=assets/docker-coraza-waf-lab/waf/coraza.conf --from-file=go.mod=assets/docker-coraza-waf-lab/waf/go.mod --from-file=go.sum=assets/docker-coraza-waf-lab/waf/go.sum
kubectl -n "$NS" create configmap tc28-backend-source --from-file=server.js=assets/docker-coraza-waf-lab/backend/server.js --from-file=package.json=assets/docker-coraza-waf-lab/backend/package.json
kubectl -n "$NS" create configmap tc28-runner-source --from-file=scripts/run_tc28_url_differential_probe.py --from-file=scripts/run_tc27_multipart_probe.py --from-file=scripts/http_probe_common.py --from-file=scripts/verify_tc28_k8s.py --from-file=scripts/tc28_artifacts.py
kubectl -n "$NS" apply -f assets/k8s-tc28-lab/job.yaml
kubectl -n "$NS" wait --for=condition=complete job/tc28-evidence-lab --timeout=20m
python3 scripts/tc28_artifacts.py recover ./tc28-k8s-evidence --namespace "$NS"
kubectl -n "$NS" delete job tc28-evidence-lab
```

If the Job fails, inspect `kubectl -n "$NS" logs job/tc28-evidence-lab -c probe` and the init/sidecar logs before cleanup. Save evidence first. `validation.json` contains V01-V12 with PASS/FAIL and artifact paths; a missing file means that check did not run. `summary.json` and `summary.csv` retain the previous columns plus handler and device evidence. Raw `.request.txt`, `.hdr`, `.body`, and `waf.log` are part of the result. The model rule is synthetic and its outcome does not describe any deployed WAF.
