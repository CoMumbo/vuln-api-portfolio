"""
pytest fixtures for the exploit suite.

Starts the vulnerable API in a subprocess on a *fresh* database, then
tears it down. Every test assumes a clean slate so the suite can be
re-run repeatedly.
"""
import os
import sys
import time
import subprocess
from pathlib import Path

import pytest
import requests

ROOT = Path(__file__).resolve().parent.parent
API_DIR = ROOT / "api"
BASE = "http://127.0.0.1:5000"


def _wait_for_health(timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = requests.get(f"{BASE}/health", timeout=1)
            if r.status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(0.2)
    return False


@pytest.fixture(scope="session", autouse=True)
def server():
    """Start the vulnerable API on a fresh DB for the whole test session."""
    db = API_DIR / "users.db"
    if db.exists():
        db.unlink()

    env = os.environ.copy()
    env["PYTHONPATH"] = str(API_DIR)

    proc = subprocess.Popen(
        [sys.executable, str(API_DIR / "app.py")],
        cwd=str(API_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    if not _wait_for_health():
        proc.terminate()
        raise RuntimeError("API did not start in time")

    yield proc

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


@pytest.fixture
def api():
    return BASE


def login(username, password):
    r = requests.post(
        f"{BASE}/login",
        json={"username": username, "password": password},
        timeout=5,
    )
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture
def alice_token():
    return login("alice", "alice123")


@pytest.fixture
def bob_token():
    return login("bob", "bob123")
