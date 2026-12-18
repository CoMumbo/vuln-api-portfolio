# Vulnerable REST API - Security Portfolio Project

> **INTENTIONALLY VULNERABLE - EDUCATIONAL USE ONLY**
> Deliberately insecure code for security education and portfolio
> demonstration. Localhost only. Do not deploy. Do not reuse.

A small Flask REST API containing 7 distinct OWASP API Security Top 10
(2023) vulnerabilities, each with:

- a working exploit in tests/ (automated, reproducible)
- a written finding report in findings/ (CVSS, repro, impact, fix)
- a hardened fix in api/app_fixed.py plus a verification script

## TL;DR

    # 1. install
    python -m venv .venv && source .venv/Scripts/activate   # Windows Git Bash
    # or: source .venv/bin/activate                          # macOS / Linux
    pip install -r requirements.txt

    # 2. run the exploit suite (starts the vulnerable API itself)
    bash run_exploits.sh          # -> 7 passed

You should see 7 tests pass and 7 [!] ... confirmed lines - that is the
proof every vulnerability is present and reachable.

## Table of findings

See SUMMARY.md for the full index.

## Project layout

    api/
      app.py            the intentionally vulnerable API (port 5000)
      app_fixed.py      hardened version closing all 7 findings (port 5001)
    tests/
      conftest.py       pytest fixture: starts/stops the vulnerable API
      test_01_idor.py
      test_02_mass_assignment.py
      test_03_sqli.py
      test_04_ssrf.py
      test_05_bfla.py
      test_06_rate_limit.py
      test_fixed.py     verifies all 7 fixes against the hardened API
    findings/
      01-idor.md ... 07-rate-limit.md
    run_exploits.sh     one-command exploit suite runner
    pytest.ini

## How to run

### Vulnerable API (the one to attack)

    python api/app.py
    # -> http://127.0.0.1:5000

### Exploit suite

    bash run_exploits.sh
    # -> 7 passed

The fixture in tests/conftest.py starts its own copy of the vulnerable
API on port 5000 with a fresh database, so you do not need to run
python api/app.py first. If you do start it manually, stop it before
running pytest - otherwise the fixture cannot delete api/users.db on
Windows.

### Hardened API + verification

    # terminal 1
    JWT_SECRET=dev-secret-please-change-32bytes-min python api/app_fixed.py
    # -> http://127.0.0.1:5001

    # terminal 2
    python tests/test_fixed.py
    # -> ALL 7 FIXES VERIFIED

## The diff that matters

    git diff main..fixed -- api/

or after the merge:

    git log --graph --oneline

The merge commit shows the fork between the vulnerable and hardened
implementations side by side.

## Scope and ethics

- Runs only on 127.0.0.1
- No real user data (seed passwords and card numbers are fake)
- No testing against any third-party system
- All exploits are against code in this repo
