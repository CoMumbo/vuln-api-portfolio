# Finding 05 - Server-Side Request Forgery (SSRF)

**OWASP API Top 10:** API7:2023 Server Side Request Forgery
**Endpoint:** GET /fetch?url=
**Severity:** High
**CVSS 3.1:** 8.6 - AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N

## Summary
The fetch endpoint sends an HTTP request to any URL supplied by the caller,
including internal addresses and (on Linux) file:// URLs. The server body is
returned to the attacker.

## Steps to Reproduce
1. Login as any user.
2. GET /fetch?url=http://127.0.0.1:5000/health
3. Response body contains the internal endpoint response.
4. Try http://169.254.169.254/latest/meta-data/ (cloud metadata) in a real env.

## Evidence
Automated: tests/test_04_ssrf.py::test_ssrf_hits_internal_health

## Impact
Read access to internal services, cloud metadata endpoints (AWS/GCP/Azure),
and local files. Often a pivot into the internal network.

## Remediation
- Do not accept arbitrary URLs. Use an allow-list of scheme (https) and host.
- Block private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8,
  169.254.0.0/16) at the resolver level, not the URL string.
- Reject redirects to private IPs (disable follow-redirects).
- Run the fetcher from a sandboxed egress proxy.
