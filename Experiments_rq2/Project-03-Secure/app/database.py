
import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "database" / "research.db"


def get_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'Customer'
            );

            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                price REAL NOT NULL
            );
        """)

        # Migrate existing plaintext passwords to password hashes.
        users = conn.execute(
            "SELECT id, password FROM users"
        ).fetchall()

        for user in users:
            password = user["password"]

            if not password.startswith(("scrypt:", "pbkdf2:")):
                conn.execute(
                    "UPDATE users SET password = ? WHERE id = ?",
                    (generate_password_hash(password), user["id"])
                )

        # Create default research accounts if they do not exist.
        default_users = [
            ("admin", "admin123", "Administrator"),
            ("alice", "alice123", "Customer"),
            ("bob", "bob123", "Customer"),
        ]

        for username, password, role in default_users:
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?",
                (username,)
            ).fetchone()

            if not existing:
                conn.execute(
                    """
                    INSERT INTO users (username, password, role)
                    VALUES (?, ?, ?)
                    """,
                    (username, generate_password_hash(password), role)
                )

        product_count = conn.execute(
            "SELECT COUNT(*) FROM products"
        ).fetchone()[0]

        if product_count == 0:
            conn.executemany(
                "INSERT INTO products (name, price) VALUES (?, ?)",
                [
                    ("Laptop", 799.99),
                    ("Keyboard", 49.99),
                    ("Mouse", 24.99),
                    ("Monitor", 199.99),
                ]
            )
