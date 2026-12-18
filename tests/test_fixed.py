"""
Verify the hardened API (api/app_fixed.py on port 5001) rejects the
attacks the vulnerable API accepts.

Usage:
    # terminal 1
    JWT_SECRET=dev-secret-please-change-32bytes-min python api/app_fixed.py
    # terminal 2
    python tests/test_fixed.py
"""
import requests

BASE = "http://127.0.0.1:5001"


def login(u, p):
    r = requests.post(f"{BASE}/login", json={"username": u, "password": p}, timeout=5)
    r.raise_for_status()
    return r.json()["access_token"]


def main():
    alice = login("alice", "alice123")
    ha = {"Authorization": f"Bearer {alice}"}

    # 1. IDOR: alice -> bob should be 403
    r = requests.get(f"{BASE}/users/2", headers=ha, timeout=5)
    assert r.status_code == 403, f"IDOR still open: {r.status_code} {r.text}"

    # 2. Data exposure: /me should not include password or credit_card
    r = requests.get(f"{BASE}/me", headers=ha, timeout=5).json()
    assert "password" not in r and "password_hash" not in r and "credit_card" not in r, r

    # 3. Mass assignment: role escalation must be ignored
    requests.put(f"{BASE}/users/1", headers=ha, json={"role": "admin"}, timeout=5)
    r = requests.get(f"{BASE}/me", headers=ha, timeout=5).json()
    assert r["role"] == "user", f"role escalated: {r}"

    # 4. SQLi: quote payload returns zero rows, not everyone
    r = requests.get(f"{BASE}/search", params={"q": "' OR 1=1 --"}, headers=ha, timeout=5).json()
    assert all(u["username"] != "bob" or u["username"] == "alice" for u in r) and len(r) <= 1, r

    # 5. SSRF: internal host must be rejected
    r = requests.get(f"{BASE}/fetch", params={"url": f"{BASE}/health"}, headers=ha, timeout=5)
    assert r.status_code == 400, f"SSRF still open: {r.status_code} {r.text}"

    # 6. BFLA: non-admin on /admin/users must be 403
    r = requests.get(f"{BASE}/admin/users", headers=ha, timeout=5)
    assert r.status_code == 403, f"BFLA still open: {r.status_code} {r.text}"

    # 7. Rate limit: 6 bad logins should yield a 429
    got_429 = False
    for _ in range(6):
        r = requests.post(f"{BASE}/login", json={"username": "alice", "password": "wrong"}, timeout=5)
        if r.status_code == 429:
            got_429 = True
            break
    assert got_429, "rate limit still absent"

    print("ALL 7 FIXES VERIFIED")


if __name__ == "__main__":
    main()
