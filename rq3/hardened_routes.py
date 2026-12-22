"""Parameterized hardened equivalents of the three shared SQLi-Research routes.

Kept in `rq3/` so the intentionally vulnerable `app/routes.py` remains untouched
for RQ1 and RQ2 experiments.
"""
from __future__ import annotations

from app.database import get_db


def hardened_login_lookup(username: str):
    with get_db() as conn:
        return conn.execute(
            "SELECT id, username, password, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()


def hardened_users_search(term: str):
    with get_db() as conn:
        return conn.execute(
            "SELECT id, username, role FROM users WHERE username LIKE ?",
            (f"%{term}%",),
        ).fetchall()


def hardened_products_search(term: str):
    with get_db() as conn:
        return conn.execute(
            "SELECT id, name, price FROM products WHERE name LIKE ?",
            (f"%{term}%",),
        ).fetchall()
