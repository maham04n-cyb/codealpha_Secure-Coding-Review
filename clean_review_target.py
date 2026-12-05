import json
import os
import sqlite3
import subprocess
from pathlib import Path


def find_user(conn: sqlite3.Connection, user_id: int):
    """Retrieve a user using a parameterized SQL query."""
    query = "SELECT * FROM users WHERE id = ?"
    return conn.execute(query, (user_id,)).fetchone()


def lookup_host(host: str):
    """Run a command without invoking the shell."""
    return subprocess.run(
        ["nslookup", host],
        shell=False,
        capture_output=True,
        text=True,
        check=True,
    )


def load_user_data(serialized_data: str):
    """Load ordinary JSON data."""
    return json.loads(serialized_data)


def get_application_secret():
    """Read a secret from the environment."""
    return os.environ.get("APP_SECRET")


def read_configuration(path: str):
    """Read a local configuration file."""
    config_path = Path(path)

    if not config_path.exists():
        return None

    return config_path.read_text(encoding="utf-8")


def calculate_average(numbers: list[float]) -> float:
    """Calculate the average of a list of numbers."""
    if not numbers:
        return 0.0

    return sum(numbers) / len(numbers)


def main():
    sample_data = '{"name": "Alice", "role": "student"}'
    user = load_user_data(sample_data)

    print("Loaded user:", user)
    print("Application secret configured:", bool(get_application_secret()))


if __name__ == "__main__":
    main()
