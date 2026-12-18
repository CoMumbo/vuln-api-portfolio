# Finding 03 - Mass Assignment / Privilege Escalation

**OWASP API Top 10:** API6:2023 Unrestricted Access to Sensitive Business Flows
**Endpoint:** PUT /users/{id}
**Severity:** Critical
**CVSS 3.1:** 9.8 - AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H

## Summary
The update endpoint accepts an arbitrary JSON object and writes every key
straight into the users table. A regular user can set role=admin on their
own record with a single request.

## Steps to Reproduce
1. Login as alice (role=user).
2. PUT /users/1 with body {"role":"admin"}.
3. GET /me returns role=admin.

## Evidence
Automated: tests/test_02_mass_assignment.py::test_role_escalation_via_mass_assignment

## Impact
Full privilege escalation. An attacker can become admin and access
/admin/users (Finding 05) to read every user record including credentials.

## Remediation
- Whitelist updatable fields (email, display_name). Reject role, id, password
  from this endpoint.
- Do not build SQL from user-controlled key names.
- Never allow a user to change their own role; require a separate admin flow.
- Add a test that PUT with role=admin does not change role.
