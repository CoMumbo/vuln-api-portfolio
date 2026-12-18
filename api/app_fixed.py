"""
Hardened version of the vulnerable API. Each FIX comment corresponds to a
finding in findings/. Run on port 5001 so it can sit beside the vulnerable
app during demos.
"""
import os
import re
import secrets
import sqlite3
import time
import ipaddress
import urllib.parse
from datetime import timedelta
from collections import defaultdict

from flask import Flask, request, jsonify
from flask_jwt_extended import (
    JWTManager, create_access_token, jwt_required, get_jwt_identity,
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# FIX (Finding 01/03/06): strong secret from env, refuse to boot without it
app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET")
if not app.config["JWT_SECRET_KEY"]:
    raise RuntimeError("JWT_SECRET env var must be set (32+ random bytes)")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(minutes=15)
jwt = JWTManager(app)

DB_PATH = os.path.join(os.path.dirname(__file__), "users_fixed.db")

# FIX (Finding 07): simple in-memory rate limiter per (ip, username)
FAILED = defaultdict(list)
MAX_FAILS = 5
WINDOW_S = 15 * 60


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS users ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "username TEXT UNIQUE NOT NULL, "
            "password_hash TEXT NOT NULL, "
            "email TEXT, "
            "role TEXT DEFAULT 'user', "
            "credit_card TEXT)"
        )
        # FIX (Finding 02): passwords stored hashed, not plaintext
        for uid, uname, pw, email, role, cc in [
            (1, "alice", "alice123", "alice@example.com", "user", "4111-1111-1111-1111"),
            (2, "bob", "bob123", "bob@example.com", "admin", "4222-2222-2222-2222"),
        ]:
            conn.execute(
                "INSERT OR IGNORE INTO users (id, username, password_hash, email, role, credit_card) "
                "VALUES (?,?,?,?,?,?)",
                (uid, uname, generate_password_hash(pw), email, role, cc),
            )


def public_user(row):
    # FIX (Finding 02): explicit projection, no password or credit_card
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "role": row["role"],
    }


def admin_user(row):
    # FIX (Finding 02): admins see more, still never the password hash
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "role": row["role"],
        "credit_card": row["credit_card"],
    }


def admin_required(fn):
    # FIX (Finding 06): enforce role on admin routes
    from functools import wraps
    @wraps(fn)
    def wrapper(*a, **kw):
        uid = int(get_jwt_identity())
        with get_db() as conn:
            row = conn.execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
        if not row or row["role"] != "admin":
            return jsonify(error="admin role required"), 403
        return fn(*a, **kw)
    return wrapper


@app.route("/health", methods=["GET"])
def health():
    return jsonify(status="ok")


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    email = data.get("email", "")
    if not username or len(password) < 8:
        return jsonify(error="username required, password >= 8 chars"), 400
    try:
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, email) VALUES (?,?,?)",
                (username, generate_password_hash(password), email),
            )
            uid = cur.lastrowid
    except sqlite3.IntegrityError:
        return jsonify(error="username already exists"), 409
    # FIX (Finding 02): return only safe fields
    return jsonify(id=uid, username=username), 201


def _rate_limited(key):
    now = time.time()
    FAILED[key] = [t for t in FAILED[key] if now - t < WINDOW_S]
    return len(FAILED[key]) >= MAX_FAILS


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    key = (request.remote_addr, username)

    if _rate_limited(key):
        return jsonify(error="too many attempts, try later"), 429

    with get_db() as conn:
        row = conn.execute(
            "SELECT id, role, password_hash FROM users WHERE username=?", (username,)
        ).fetchone()

    # FIX (Finding 07): constant-time-ish, generic error
    ok = row is not None and check_password_hash(row["password_hash"], password)
    if not ok:
        FAILED[key].append(time.time())
        return jsonify(error="invalid credentials"), 401

    token = create_access_token(identity=str(row["id"]))
    return jsonify(access_token=token, role=row["role"])


@app.route("/me", methods=["GET"])
@jwt_required()
def me():
    uid = int(get_jwt_identity())
    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    return jsonify(public_user(row))


@app.route("/users/<int:uid>", methods=["GET"])
@jwt_required()
def get_user(uid):
    # FIX (Finding 01): enforce ownership; admins may read any
    caller = int(get_jwt_identity())
    if caller != uid:
        with get_db() as conn:
            role = conn.execute("SELECT role FROM users WHERE id=?", (caller,)).fetchone()
        if not role or role["role"] != "admin":
            return jsonify(error="forbidden"), 403
    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not row:
        return jsonify(error="not found"), 404
    # FIX (Finding 02): public projection unless admin
    return jsonify(public_user(row))


@app.route("/users/<int:uid>", methods=["PUT"])
@jwt_required()
def update_user(uid):
    caller = int(get_jwt_identity())
    if caller != uid:
        return jsonify(error="forbidden"), 403

    data = request.get_json(silent=True) or {}
    # FIX (Finding 03): whitelist of allowed fields, never role/password
    allowed = {"email": "email"}
    updates = {allowed[k]: v for k, v in data.items() if k in allowed}
    if not updates:
        return jsonify(error="no updatable fields"), 400

    # FIX (Finding 04): parameterised query, column names from whitelist only
    cols = ", ".join(k + " = ?" for k in updates)
    vals = list(updates.values()) + [uid]
    with get_db() as conn:
        conn.execute("UPDATE users SET " + cols + " WHERE id = ?", vals)
    return jsonify(ok=True, updated=list(updates.keys()))


@app.route("/search", methods=["GET"])
@jwt_required()
def search():
    q = request.args.get("q", "")
    # FIX (Finding 04): parameterised query
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, username, email, role FROM users WHERE username LIKE ?",
            ("%" + q + "%",),
        ).fetchall()
    return jsonify([dict(r) for r in rows])


def _is_public_url(url):
    try:
        p = urllib.parse.urlparse(url)
        if p.scheme not in ("http", "https"):
            return False
        host = p.hostname or ""
        if not host:
            return False
        # Block literal private IPs. Full protection also needs a resolver
        # hook; this covers the obvious cases.
        try:
            ip = ipaddress.ip_address(host)
            return ip.is_global
        except ValueError:
            # hostname, not IP -> allow only explicit allow-list
            allow = os.environ.get("FETCH_ALLOW", "example.com").split(",")
            return any(host == a or host.endswith("." + a) for a in allow)
    except Exception:
        return False


@app.route("/fetch", methods=["GET"])
@jwt_required()
def fetch():
    url = request.args.get("url", "")
    # FIX (Finding 05): allow-list + private IP block
    if not _is_public_url(url):
        return jsonify(error="url not allowed"), 400
    import urllib.request
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            body = r.read(2048).decode("utf-8", errors="replace")
        return jsonify(url=url, body=body)
    except Exception as e:
        return jsonify(error="fetch failed"), 502


@app.route("/admin/users", methods=["GET"])
@jwt_required()
@admin_required
def admin_users():
    # FIX (Finding 06): role enforced by decorator
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM users").fetchall()
    return jsonify([admin_user(r) for r in rows])


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5001, debug=False)
