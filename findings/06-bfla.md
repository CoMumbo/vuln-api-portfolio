# Finding 06 - Broken Function Level Authorization (BFLA)

**OWASP API Top 10:** API5:2023 Broken Function Level Authorization
**Endpoint:** GET /admin/users
**Severity:** Critical
**CVSS 3.1:** 9.1 - AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N

## Summary
The /admin/users endpoint checks only that a valid JWT is present, not that
the caller is an admin. Any authenticated user gets the full list of every
user record, including passwords and credit cards.

## Steps to Reproduce
1. Register a brand new user (POST /register).
2. Login as that user, capture the token.
3. GET /admin/users with Authorization: Bearer <token>.
4. Response contains all users with password and credit_card.

## Evidence
Automated: tests/test_05_bfla.py::test_non_admin_can_list_all_users

## Impact
Full disclosure of every account, including credentials and card data.
Combined with Finding 02 (no password hashing) this is complete account
takeover for every user.

## Remediation
- Enforce role checks on every /admin/* route (decorator or middleware).
- Deny by default; only allow-list admin endpoints for admin role.
- Never return sensitive fields from admin listing endpoints either.
- Add an authorization test for every role-gated endpoint.
