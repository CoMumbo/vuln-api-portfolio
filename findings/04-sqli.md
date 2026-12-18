# Finding 04 - SQL Injection

**OWASP API Top 10:** API8:2023 Security Misconfiguration (classic injection)
**Endpoint:** GET /search?q=
**Severity:** Critical
**CVSS 3.1:** 9.8 - AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H

## Summary
The q parameter is interpolated directly into the SQL query string, so an
attacker can inject arbitrary SQL. Payload: single-quote OR 1=1 -- returns
every user.

## Steps to Reproduce
1. Login as any user.
2. GET /search?q=%27%20OR%201%3D1%20--
3. Response contains every user row.

## Evidence
Automated: tests/test_03_sqli.py::test_sqli_returns_all_users

## Impact
Read of every user record. Depending on DBMS features, could extend to
write, file access, and (on MySQL/SQLite) code execution.

## Remediation
- Use parameterised queries: conn.execute("... WHERE username LIKE ?", ("%"+q+"%",))
- Never concatenate user input into SQL.
- Enforce least-privilege DB accounts (no DDL from the API user).
- Add WAF rules for obvious injection patterns as defence in depth.
