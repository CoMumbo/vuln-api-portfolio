# Findings Summary

| # | Vulnerability | OWASP API 2023 | Severity | Exploit test | Report | Fix |
|---|---|---|---|---|---|---|
| 01 | IDOR (BOLA) | API1 | High | tests/test_01_idor.py | findings/01-idor.md | ownership check in /users/<id> |
| 02 | Excessive data exposure | API3 | High | tests/test_01_idor.py | findings/02-data-exposure.md | projection helpers + hashed passwords |
| 03 | Mass assignment / privilege escalation | API6 | Critical | tests/test_02_mass_assignment.py | findings/03-mass-assignment.md | field allow-list in update_user |
| 04 | SQL injection | API8 (classic) | Critical | tests/test_03_sqli.py | findings/04-sqli.md | parameterised queries in /search |
| 05 | SSRF | API7 | High | tests/test_04_ssrf.py | findings/05-ssrf.md | scheme + host allow-list in /fetch |
| 06 | Broken function-level auth | API5 | Critical | tests/test_05_bfla.py | findings/06-bfla.md | @admin_required decorator |
| 07 | No rate limiting on login | API2 / API4 | High | tests/test_06_rate_limit.py | findings/07-rate-limit.md | per-(ip, user) limiter -> 429 |

## How to reproduce
Vulnerable version (port 5000):
    python api/app.py

Exploit suite:
    bash run_exploits.sh

Hardened version (port 5001):
    JWT_SECRET=dev-secret-please-change-32bytes-min python api/app_fixed.py

Fix verification:
    python tests/test_fixed.py

## Test results

- Vulnerable suite: 7 passed (via run_exploits.sh)
- Fixed verification: ALL 7 FIXES VERIFIED (tests/test_fixed.py)

## Scope and ethics

Intentionally vulnerable code, educational use only, localhost only.
Do not deploy. Do not reuse.
