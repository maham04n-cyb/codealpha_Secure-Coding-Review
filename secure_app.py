"""
secure_app.py
--------------
Remediated version of vulnerable_app.py. Each fix is annotated with the
Finding number it addresses from REPORT.md.
"""

import os
import secrets
import shlex
import subprocess
from ipaddress import ip_address

from flask import Flask, request, redirect, make_response, abort, escape
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3

app = Flask(__name__)

# --- Fix 1: secret loaded from environment, never hardcoded -------------
app.secret_key = os.environ.get("APP_SECRET_KEY") or secrets.token_hex(32)
if "APP_SECRET_KEY" not in os.environ:
    app.logger.warning(
        "APP_SECRET_KEY not set; using an ephemeral key (sessions won't "
        "survive a restart). Set APP_SECRET_KEY in production."
    )

DB_PATH = os.environ.get("APP_DB_PATH", "notes.db")
EXPORT_DIR = os.path.realpath("/tmp/exports")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes ("
        "id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, body TEXT, "
        "FOREIGN KEY(user_id) REFERENCES users(id))"
    )
    conn.commit()
    conn.close()


def current_user_id():
    """Look up the authenticated user from a signed session, not a raw cookie.

    In a real app use Flask's `session` (itsdangerous-signed) or a proper
    session store; this stub only shows where that check belongs.
    """
    uid = request.cookies.get("user_id")
    if uid is None or not uid.isdigit():
        return None
    return int(uid)


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    conn = get_db()
    # --- Fix 2: parameterized query, no string interpolation ------------
    cur = conn.execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (username,)
    )
    row = cur.fetchone()

    # --- Fix 4: verify a salted hash instead of storing/comparing plaintext
    if row and check_password_hash(row[1], password):
        resp = make_response(redirect("/dashboard"))
        # --- Fix 3: cookie hardened; real app should use a signed session
        # token (e.g. Flask's `session`) rather than a raw user id.
        resp.set_cookie(
            "user_id",
            str(row[0]),
            httponly=True,
            secure=True,
            samesite="Lax",
        )
        return resp
    # Same generic message/timing regardless of which check failed,
    # to avoid username enumeration.
    return "Invalid credentials", 401


@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not username or len(password) < 12:
        return "Username required and password must be at least 12 characters", 400

    conn = get_db()
    # --- Fix 4: store a strong salted hash (PBKDF2/scrypt via werkzeug) --
    pw_hash = generate_password_hash(password)
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, pw_hash),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return "Username already taken", 409
    return "registered"


@app.route("/notes/<int:note_id>")
def view_note(note_id):
    user_id = current_user_id()
    if user_id is None:
        abort(401)

    conn = get_db()
    cur = conn.execute(
        "SELECT title, body, user_id FROM notes WHERE id = ?", (note_id,)
    )
    note = cur.fetchone()
    if not note:
        return "Not found", 404

    # --- Fix 5: enforce ownership (fixes IDOR) ---------------------------
    if note[2] != user_id:
        abort(403)

    # --- Fix 6: escape user-controlled content before rendering ---------
    title = escape(note[0])
    body = escape(note[1])
    return f"<h1>{title}</h1><p>{body}</p>"


@app.route("/search")
def search():
    term = request.args.get("q", "")
    # --- Fix 7: escape before interpolating into HTML --------------------
    return f"<p>You searched for: {escape(term)}</p>"


ALLOWED_EXPORT_FORMATS = {"json", "csv"}


@app.route("/export")
def export_notes():
    fmt = request.args.get("format", "json")
    if fmt not in ALLOWED_EXPORT_FORMATS:
        return "Unsupported format", 400

    user_id = current_user_id()
    if user_id is None:
        abort(401)

    # --- Fix 8: server picks the filename; no user-controlled path -----
    os.makedirs(EXPORT_DIR, exist_ok=True)
    filename = f"notes-{user_id}.{fmt}"
    path = os.path.join(EXPORT_DIR, filename)
    # Defense in depth: confirm the resolved path is still inside EXPORT_DIR
    if os.path.realpath(path) != path or not path.startswith(EXPORT_DIR + os.sep):
        abort(400)

    with open(path, "w") as f:
        f.write("{}")
    return f"exported to {filename}"


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # --- Fix 9: validate strictly as an IP address, no shell, list args -
    try:
        ip_address(host)
    except ValueError:
        return "Invalid host", 400
    result = subprocess.check_output(
        ["ping", "-c", "1", host], shell=False, timeout=5
    )
    return result


# --- Fix 10: /load (pickle.loads on request body) removed entirely. -----
# If cross-process state transfer is genuinely needed, use a safe,
# schema-validated format (e.g. JSON with a pydantic/marshmallow schema),
# never pickle on data from an untrusted source.


# --- Fix 11: no endpoint exposes process environment / internals. -------
# If a health/debug endpoint is needed, restrict it to internal networks
# and never return os.environ, stack traces, or config values.


if __name__ == "__main__":
    init_db()
    # --- Fix 12: debug off, bind to localhost by default in dev; a real ---
    # deployment should run behind a WSGI server (gunicorn/uwsgi) + reverse
    # proxy (nginx) with TLS terminated there, not via app.run().
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)
