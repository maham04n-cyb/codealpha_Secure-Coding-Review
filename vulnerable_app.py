"""
vulnerable_app.py
------------------
Sample Flask application: a small "notes" service with user accounts.
This version is written the way a rushed developer might write it —
it contains a representative set of common web-app vulnerabilities
for the purpose of a secure code review.

DO NOT deploy this file. It is a teaching/audit sample only.
"""

import sqlite3
import subprocess
import pickle
import os

from flask import Flask, request, render_template_string, redirect, make_response

app = Flask(__name__)

# --- Finding 1: hardcoded secret key -----------------------------------
app.secret_key = "s3cr3t_key_12345"

DB_PATH = "notes.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, body TEXT)"
    )
    conn.commit()
    conn.close()


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]

    conn = get_db()
    # --- Finding 2: SQL Injection (string-built query) ------------------
    query = "SELECT id FROM users WHERE username = '%s' AND password = '%s'" % (
        username,
        password,
    )
    cur = conn.execute(query)
    row = cur.fetchone()

    if row:
        resp = make_response(redirect("/dashboard"))
        # --- Finding 3: session/auth cookie without security flags ------
        resp.set_cookie("user_id", str(row[0]))
        return resp
    return "Invalid credentials", 401


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]
    conn = get_db()
    # --- Finding 4: plaintext password storage --------------------------
    conn.execute(
        "INSERT INTO users (username, password) VALUES (?, ?)", (username, password)
    )
    conn.commit()
    return "registered"


@app.route("/notes/<int:note_id>")
def view_note(note_id):
    user_id = request.cookies.get("user_id")
    conn = get_db()
    cur = conn.execute("SELECT title, body, user_id FROM notes WHERE id = ?", (note_id,))
    note = cur.fetchone()
    if not note:
        return "Not found", 404
    # --- Finding 5: broken access control (IDOR) -------------------------
    # No check that note.user_id == current user_id, so any authenticated
    # (or unauthenticated) user can view any note by guessing the ID.

    # --- Finding 6: reflected/stored XSS (unescaped template render) ----
    template = "<h1>%s</h1><p>%s</p>" % (note[0], note[1])
    return render_template_string(template)


@app.route("/search")
def search():
    term = request.args.get("q", "")
    # --- Finding 7: reflected XSS via render_template_string on user input
    return render_template_string("<p>You searched for: " + term + "</p>")


@app.route("/export")
def export_notes():
    fmt = request.args.get("format", "json")
    filename = request.args.get("file", "notes.json")
    # --- Finding 8: path traversal (unvalidated filename join) ---------
    path = os.path.join("/tmp/exports", filename)
    with open(path, "w") as f:
        f.write("{}")
    return f"exported to {path}"


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # --- Finding 9: OS command injection (shell=True with user input) ---
    result = subprocess.check_output("ping -c 1 " + host, shell=True)
    return result


@app.route("/load", methods=["POST"])
def load_state():
    data = request.data
    # --- Finding 10: insecure deserialization (pickle on untrusted data)
    obj = pickle.loads(data)
    return str(obj)


@app.route("/debug")
def debug_info():
    # --- Finding 11: debug mode / verbose error info in production ------
    return {"env": dict(os.environ)}


if __name__ == "__main__":
    init_db()
    # --- Finding 12: debug=True and bind to all interfaces --------------
    app.run(host="0.0.0.0", port=5000, debug=True)
