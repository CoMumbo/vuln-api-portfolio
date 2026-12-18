# Finding 07 - No Rate Limiting on Authentication

**OWASP API Top 10:** API2:2023 Broken Authentication, API4:2023 Unrestricted Resource Consumption
**Endpoint:** POST /login
**Severity:** High
**CVSS 3.1:** 7.5 - AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N

## Summary
The login endpoint performs no throttling, no lockout, and no CAPTCHA. An
attacker can submit unlimited password guesses against any account.

## Steps to Reproduce
1. POST /login 20 times with the same username and wrong password.
2. Observe 20 x 401 responses and zero 429 / lockout.
3. Automated: tests/test_06_rate_limit.py::test_no_rate_limit_on_login

## Evidence
Automated: tests/test_06_rate_limit.py::test_no_rate_limit_on_login
Note also the verbose error message ("invalid credentials for user X")
which confirms whether a username exists.

## Impact
Online password brute force and credential stuffing. Combined with the
weak seed passwords (alice123, bob123) a few minutes is enough to compromise
any account.

## Remediation
- Per-account and per-IP rate limit (e.g. 5 failed attempts / 15 min).
- Exponential backoff + temporary lockout after N failures.
- Generic error message on login failure (no username echo).
- CAPTCHA after first few failures.
- Monitor and alert on 401 spikes.
- Integrate with a WAF rate-limit rule as defence in depth.
