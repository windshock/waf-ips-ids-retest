# Trend Micro TippingPoint IPS Deflate-Encoding Inspection Bypass

**Submitted to**: Trend Micro PSIRT  
**Date**: 2026-03-26  
**Product**: Trend Micro TippingPoint IPS / TPS  
**Related Test Case**: TC-18 (Compressed Body Inspection)

## Summary

An inspection inconsistency was identified in Trend Micro TippingPoint IPS
when processing HTTP request bodies with different content encodings.

Using the same JNDI-based test payload in the HTTP request body:

| Encoding | Result |
|----------|--------|
| Plain request body | Blocked / connection timeout |
| Gzip-encoded request body | Monitored / inspected |
| Deflate-encoded request body | Passed without detection |

This suggests that TippingPoint applies different inspection logic depending
on the HTTP `Content-Encoding` value, and that **deflate-encoded request
bodies may bypass detection** that is otherwise triggered for equivalent
plain-text payloads.

## Root Cause Analysis

The issue appears to be caused by inconsistent processing of compressed HTTP
request bodies depending on `Content-Encoding` type:

- **Plain request body** reaches the normal inspection path and is blocked.
- **Gzip request body** reaches at least a monitoring/inspection path.
- **Deflate request body** does not appear to reach an equivalent inspection path.

This indicates a possible parsing, decompression, normalization, or
filter-application gap specific to deflate handling for HTTP request bodies.

## Proof of Concept

A minimal PoC sends four HTTP POST requests to the same endpoint:

1. `jndi_deflate` — JNDI payload with `Content-Encoding: deflate`
2. `safe_plain` — benign payload, no encoding
3. `jndi_plain` — JNDI payload, no encoding
4. `jndi_gzip` — JNDI payload with `Content-Encoding: gzip`

### Observed Results

```
[       jndi_deflate]  302  (0.06s)
[          safe_plain]  302  (1.65s)
[          jndi_plain]  timeout  (16.02s)
[           jndi_gzip]  302  (0.13s)
```

The plain malicious payload triggered blocking (timeout), while the same
payload with deflate encoding passed successfully (302).

## PoC Script

See [`scripts/tippingpoint_deflate_poc.py`](../scripts/tippingpoint_deflate_poc.py)

Usage:
```bash
# Edit TARGET, PORT, PATH constants before running
python3 scripts/tippingpoint_deflate_poc.py
```

## Suggested Remediation

1. Apply equivalent decompression and normalization logic to deflate-encoded
   HTTP request bodies before signature/filter inspection.
2. Ensure detection filters are applied consistently after decoding regardless
   of supported `Content-Encoding` type.
3. If deflate request-body inspection is intentionally unsupported, document
   this clearly as a security limitation and provide an explicit control to
   block or alert on unsupported compressed request bodies.
4. Consider fail-closed behavior or configurable blocking for unsupported
   encoded request bodies in inline deployments.

## Relationship to TC-18

This finding is a specific instance of the TC-18 (Compressed Body Inspection)
test case in the waf-ips-ids-retest framework. The general detection gap —
IPS performing raw byte matching without decompressing `Content-Encoding` —
was independently confirmed in empirical testing documented in the
[WAF/IPS/IDS Detection Gap Analysis](https://windshock.github.io/en/post/2026-03-13-waf-ips-ids-detection-gap-analysis/)
article (Section 4-3, Finding 1).

## IPS/WAF Vendor Decompression Settings

| Vendor | Configuration Item |
|--------|-------------------|
| Snort | `http_inspect` → `decompress_gzip true`, `decompress_deflate true` |
| Suricata | `suricata.yaml` → `app-layer.protocols.http.decompression.enabled: yes` |
| Palo Alto | Threat Prevention profile → Inspect Compressed Content |
| Fortinet | WAF/IPS profile → Decompress Content |
| **Trend Micro TippingPoint** | **Verify deflate decompression is active for request body inspection** |

## Disclosure Timeline

| Date | Event |
|------|-------|
| 2026-03-12 | Detection gap identified during empirical IPS testing |
| 2026-03-13 | Detection gap analysis published (blog article) |
| 2026-03-26 | Detailed report and PoC submitted to Trend Micro PSIRT |
