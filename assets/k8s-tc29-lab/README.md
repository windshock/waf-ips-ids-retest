# TC-29 synthetic Kubernetes evidence lab

This Job runs a two-device **model** and an origin server in one Pod. All HTTP requests use Pod loopback; there is no Service, Ingress, NodePort, external target, production device, or policy change. The model records its own T1-T8 events and passes those observed records to the offline analyzer. It validates event correlation and incomplete-evidence handling, **not** a TippingPoint deployment or real enforcement delay.

Use a dedicated, approved namespace. From the repository root:

```sh
NS=tc29-synthetic-lab
kubectl create namespace "$NS"
kubectl -n "$NS" create configmap tc29-lab-scripts \
  --from-file=run_tc29_k8s_lab.py=scripts/run_tc29_k8s_lab.py \
  --from-file=analyze_tc29_enforcement.py=scripts/analyze_tc29_enforcement.py \
  --from-file=tc29_artifacts.py=scripts/tc29_artifacts.py
kubectl -n "$NS" apply -f assets/k8s-tc29-lab/job.yaml
kubectl -n "$NS" wait --for=condition=complete job/tc29-synthetic-evidence-lab --timeout=5m
python3 scripts/tc29_artifacts.py recover ./tc29-k8s-evidence --namespace "$NS"
kubectl -n "$NS" delete job tc29-synthetic-evidence-lab
kubectl delete namespace "$NS"
```

Set `--kubeconfig` on the recovery command and `kubectl` commands if needed. If the Job fails, inspect its logs and Pod status **before** deleting it. A completed Pod cannot be copied with `kubectl cp`; the runner emits a compressed, base64-encoded archive in its log, which the recovery command validates and extracts. The test data contains only synthetic identifiers. The seven recovered files are `contract.json`, `events.jsonl`, `http_requests.json`, `validation.json`, and `result/{summary.csv,summary.json,timeline.json}`.

The run covers normal two-device enforcement (DB-01), one missing device (DB-07), a ten-subject batch job (DB-05), and an unaffected control (DB-10). `validation.json` checks HTTP response bodies/statuses and evidence interpretation. See [the measured lab result](../../references/tc29_k8s_validation.md). Other DB families, expiry and physical network path remain outside this synthetic Job.
