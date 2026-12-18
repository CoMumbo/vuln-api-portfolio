# Finding 02 - Excessive Data Exposure

**OWASP API Top 10:** API3:2023 Broken Object Property Level Authorization
**Endpoint:** GET /users/{id}
**Severity:** High
**CVSS 3.1:** 7.5 - AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

## Summary
The user endpoint returns the full database row, including the plaintext
password and credit_card fields. Clients should only receive fields they need.

## Steps to Reproduce
1. Login as any user.
2. GET /users/1 with the token.
3. Observe "password" and "credit_card" in the JSON response.

## Evidence
Automated: tests/test_01_idor.py::test_excessive_data_exposure
Sample response:
  {"credit_card":"4222-2222-2222-2222","password":"bob123", ...}

## Impact
Disclosure of credentials and payment card data. Directly enables account
takeover and violates PCI-DSS.

## Remediation
- Never return password (store hashed, never serialise).
- Return an explicit projection: id, username, email, role.
- Use a response schema (marshmallow / pydantic) with allow-lists.
- Add a test asserting password and credit_card are absent from responses.
