"""
Intentionally vulnerable REST API - Phase 1: core auth + user endpoints.
EDUCATIONAL ONLY. Do not deploy. See README.md.
"""
import sqlite3
import os
from datetime import timedelta

from flask import Flask, request, jsonify
from flask_jwt_extended import (
    JWTManager, create_access_token, jwt_required, get_jwt_identity,
)

app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = "super-secret"
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=24)
jwt = JWTManager(app)

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")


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
            "password TEXT NOT NULL, "
            "email TEXT, "
            "role TEXT DEFAULT 'user', "
            "credit_card TEXT)"
        )
        conn.execute(
            "INSERT OR IGNORE INTO users "
            "(id, username, password, email, role, credit_card) VALUES "
            "(1,'alice','alice123','alice@example.com','user','4111-1111-1111-1111')"
        )
        conn.execute(
            "INSERT OR IGNORE INTO users "
            "(id, username, password, email, role, credit_card) VALUES "
            "(2,'bob','bob123','bob@example.com','admin','4222-2222-2222-2222')"
        )


@app.route("/health", methods=["GET"])
def health():
    return jsonify(status="ok")


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    password = data.get("password")
    email = data.get("email", "")
    if not username or not password:
        return jsonify(error="username and password required"), 400
    try:
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, password, email) VALUES (?,?,?)",
                (username, password, email),
            )
            uid = cur.lastrowid
    except sqlite3.IntegrityError:
        return jsonify(error="username already exists"), 409
    return jsonify(id=uid, username=username), 201


# VULN (API2/API4): no rate limit, no lockout, no CAPTCHA.
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, role FROM users WHERE username=? AND password=?",
            (username, password),
        ).fetchone()
    if not row:
        return jsonify(error="invalid credentials for user '" + username + "'"), 401
    token = create_access_token(identity=str(row["id"]))
    return jsonify(access_token=token, role=row["role"])


@app.route("/users/<int:uid>", methods=["GET"])
@jwt_required()
def get_user(uid):
    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not row:
        return jsonify(error="not found"), 404
    return jsonify(dict(row))


@app.route("/me", methods=["GET"])
@jwt_required()
def me():
    uid = int(get_jwt_identity())
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, username, email, role FROM users WHERE id=?", (uid,)
        ).fetchone()
    return jsonify(dict(row))



# ===========================================================================
# PHASE 2 - Additional vulnerable endpoints
# ===========================================================================

@app.route("/users/<int:uid>", methods=["PUT"])
@jwt_required()
def update_user(uid):
    """VULN (API6 mass assignment / API3): no ownership check, accepts any
    field name -> can set role='admin'. Dynamic SQL from user keys."""
    data = request.get_json(silent=True) or {}
    if not data:
        return jsonify(error="empty body"), 400
    set_clause = ", ".join(k + " = ?" for k in data.keys())
    values = list(data.values()) + [uid]
    with get_db() as conn:
        conn.execute("UPDATE users SET " + set_clause + " WHERE id = ?", values)
    return jsonify(ok=True, updated=list(data.keys()))


@app.route("/search", methods=["GET"])
@jwt_required()
def search():
    """VULN (SQLi): query parameter interpolated straight into SQL.
    Try: /search?q=' OR 1=1 --"""
    q = request.args.get("q", "")
    sql = "SELECT id, username, email, role FROM users WHERE username LIKE '%" + q + "%'"
    with get_db() as conn:
        rows = conn.execute(sql).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/fetch", methods=["GET"])
@jwt_required()
def fetch():
    """VULN (API7 SSRF): fetches any URL the server can reach."""
    import urllib.request
    url = request.args.get("url", "")
    if not url:
        return jsonify(error="url required"), 400
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            body = r.read(2048).decode("utf-8", errors="replace")
        return jsonify(url=url, body=body)
    except Exception as e:
        return jsonify(error=str(e)), 502


@app.route("/admin/users", methods=["GET"])
@jwt_required()
def admin_users():
    """VULN (API5 BFLA): only checks that a token is present, not role=admin."""
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM users").fetchall()
    return jsonify([dict(r) for r in rows])


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
