@'
import pickle
import sqlite3
import subprocess

# Fake demonstration secret. This is NOT a real credential.
APP_SECRET = "demo-only-not-a-real-secret"


def find_user(conn: sqlite3.Connection, user_id: str):
    # VULNERABILITY 1: SQL injection
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return conn.execute(query).fetchone()


def lookup_host(host: str):
    # VULNERABILITY 2: Command injection
    return subprocess.run(
        "nslookup " + host,
        shell=True,
        capture_output=True,
        text=True
    )


def load_user_data(serialized_data: bytes):
    # VULNERABILITY 3: Unsafe deserialization
    return pickle.loads(serialized_data)
'@ | Set-Content -Encoding utf8 review_target.py
