"""
Exploit: No Rate Limiting on Login
Endpoint: POST /login
OWASP: API2:2023 Broken Authentication, API4:2023 Resource Consumption
"""
import requests


def test_no_rate_limit_on_login(api):
    codes = []
    for _ in range(20):
        r = requests.post(
            f"{api}/login",
            json={"username": "alice", "password": "wrong"},
            timeout=5,
        )
        codes.append(r.status_code)

    assert all(c == 401 for c in codes), codes
    assert 429 not in codes, "server unexpectedly rate-limited"
    print("\n[!] Rate-limit absence confirmed - 20 x 401, no 429")
