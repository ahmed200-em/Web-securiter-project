import os
import sqlite3
from contextlib import contextmanager

from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("SECURITY_DEMO_DB", os.path.join(BASE_DIR, "users.db"))


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db():
    with get_db() as conn:
        # Secure accounts: unique usernames, hashed passwords.
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        # Weak accounts: no constraints, plaintext passwords (on purpose).
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS weak_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        # Demo account kept for backwards compatibility (admin / 1234).
        existing = conn.execute(
            "SELECT 1 FROM users WHERE username = ?", ("admin",)
        ).fetchone()
        if existing is None:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                ("admin", generate_password_hash("1234")),
            )

        weak_existing = conn.execute(
            "SELECT 1 FROM weak_users WHERE username = 'admin' AND password = '1234'"
        ).fetchone()
        if weak_existing is None:
            conn.execute(
                "INSERT INTO weak_users (username, password) VALUES ('admin', '1234')"
            )

        conn.commit()
