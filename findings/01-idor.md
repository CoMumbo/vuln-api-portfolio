# Finding 01 - Broken Object Level Authorization (IDOR)
**Severity:** High
**CVSS 3.1:** 8.1 - AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
## Summary
Any authenticated user can read any other user record by changing the ID in
the URL. There is no check that the JWT subject matches the requested user id.
## Steps to Reproduce
1. Login as alice: POST /login {"username":"alice","password":"alice123"}
3. GET /users/2 with header Authorization: Bearer <alice_token>

## Evidence
Automated: tests/test_01_idor.py::test_idor_alice_can_read_bob
  curl -s http://127.0.0.1:5000/users/2 -H "Authorization: Bearer $TOKEN"

## Impact
Full read access to every user record. Combined with Finding 02 (data

## Remediation
- Enforce ownership: require jwt.sub == requested_id or role == admin.
- Prefer a /me endpoint for self-service reads and /admin/users/{id} for admin reads.
- Add an authorization test to CI for every object endpoint.
