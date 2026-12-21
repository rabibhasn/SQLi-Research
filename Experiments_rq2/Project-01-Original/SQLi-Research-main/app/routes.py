
from flask import (
    Blueprint, render_template, request,
    redirect, url_for, session, flash
)
from werkzeug.security import generate_password_hash, check_password_hash
from .database import get_db

bp = Blueprint("main", __name__)


@bp.route("/")
def index():
    with get_db() as conn:
        products = conn.execute(
            "SELECT id, name, price FROM products"
        ).fetchall()

    return render_template("index.html", products=products)


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please enter a username and password.", "error")
            return redirect(url_for("main.register"))

        if len(username) > 50 or len(password) < 8:
            flash(
                "Username must be at most 50 characters and password at least 8 characters.",
                "error"
            )
            return redirect(url_for("main.register"))

        with get_db() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?",
                (username,)
            ).fetchone()

            if existing:
                flash("Username already exists.", "error")
                return redirect(url_for("main.register"))

            conn.execute(
                """
                INSERT INTO users (username, password, role)
                VALUES (?, ?, 'Customer')
                """,
                (username, generate_password_hash(password))
            )

        flash("Account created. You can now log in.", "success")
        return redirect(url_for("main.login"))

    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # Intentionally vulnerable username query for controlled SQLi research.
        with get_db() as conn:
            query = (
                "SELECT id, username, password, role FROM users "
                f"WHERE username = '{username}'"
            )
            user = conn.execute(query).fetchone()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            return redirect(url_for("main.index"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


@bp.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("main.index"))


@bp.route("/users/search", methods=["GET", "POST"])
def users():
    results = []
    term = ""

    if request.method == "POST":
        term = request.form.get("term", "")

        # Intentionally vulnerable query for controlled SQLi research.
        with get_db() as conn:
            query = (
                "SELECT id, username, role FROM users "
                f"WHERE username LIKE '%{term}%'"
            )
            results = conn.execute(query).fetchall()

    return render_template("users.html", results=results, term=term)


@bp.route("/products/search", methods=["GET", "POST"])
def products():
    term = ""

    with get_db() as conn:
        if request.method == "POST":
            term = request.form.get("term", "")

            # Intentionally vulnerable query for controlled SQLi research.
            query = (
                "SELECT id, name, price FROM products "
                f"WHERE name LIKE '%{term}%'"
            )
            results = conn.execute(query).fetchall()
        else:
            results = conn.execute(
                "SELECT id, name, price FROM products"
            ).fetchall()

    return render_template(
        "products.html",
        results=results,
        term=term
    )
