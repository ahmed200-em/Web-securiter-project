import os
import re
import sqlite3
import traceback

from flask import Flask, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_db, init_db
from exceptions import (
    AppSecurityError,
    ConflictError,
    ForbiddenError,
    InvalidInputError,
    UnauthorizedError,
)
from logger_config import logger

app = Flask(__name__)
app.config["DEBUG"] = False
# Demo secret key. Override with the SECRET_KEY environment variable in real apps.
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-secret-key-change-me")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

init_db()

FORBIDDEN_CHARS = ["'", '"', ";", "--", "<", ">"]
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,20}$")
# Used to equalize response timing when the username does not exist.
DUMMY_PASSWORD_HASH = generate_password_hash("timing-equalization-dummy")


# --- GLOBAL ERROR HANDLERS (SECURE) ---
@app.errorhandler(AppSecurityError)
def handle_security_error(error):
    logger.warning(f"Code {error.status_code} | {error.message}")
    return render_template("login.html", error=error.message), error.status_code


@app.errorhandler(404)
def handle_not_found(error):
    logger.warning(f"Code 404 | Attempted access to {request.path}")
    return render_template("login.html", error="Page not found."), 404


@app.errorhandler(Exception)
def handle_unexpected_error(error):
    logger.error(f"Code 500 | Unhandled exception: {repr(error)}", exc_info=True)
    return (
        render_template(
            "login.html",
            error="An internal error occurred. Please try again later.",
        ),
        500,
    )


def _has_forbidden_chars(value):
    return any(char in value for char in FORBIDDEN_CHARS)


# --- SECURE ROUTES ---
@app.route("/", methods=["GET"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        success = None
        if request.args.get("registered") == "1":
            success = "Account created! You can sign in now."
        elif request.args.get("logged_out") == "1":
            success = "You have been signed out."
        return render_template("login.html", success=success)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    if not username or not password:
        raise InvalidInputError("Username and password are required.")

    if len(username) > 64 or len(password) > 128:
        raise InvalidInputError("Input is too long.")

    if _has_forbidden_chars(username) or _has_forbidden_chars(password):
        raise InvalidInputError("Suspicious characters detected in input.")

    if username.lower() == "banned_user":
        raise ForbiddenError("This account is disabled.")

    with get_db() as conn:
        # Parameterized query: SQL injection is not possible here.
        user = conn.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    stored_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
    password_matches = check_password_hash(stored_hash, password)

    if user is None or not password_matches:
        raise UnauthorizedError()

    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    return redirect(url_for("dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    try:
        if not username or not password or not confirm_password:
            raise InvalidInputError("All fields are required.")

        if not USERNAME_PATTERN.match(username):
            raise InvalidInputError(
                "Username must be 3-20 characters and contain only letters, numbers or underscores."
            )

        if len(password) < 8:
            raise InvalidInputError("Password must be at least 8 characters long.")

        if len(password) > 128:
            raise InvalidInputError("Password is too long.")

        if _has_forbidden_chars(username) or _has_forbidden_chars(password):
            raise InvalidInputError("Suspicious characters detected in input.")

        if password != confirm_password:
            raise InvalidInputError("Passwords do not match.")

        password_hash = generate_password_hash(password)

        with get_db() as conn:
            existing = conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone()
            if existing is not None:
                raise ConflictError("That username is already taken.")

            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash),
            )
            conn.commit()

        logger.warning(f"Code 201 | New secure account created: {username}")
        return redirect(url_for("login", registered=1))

    except AppSecurityError as error:
        logger.warning(f"Code {error.status_code} | {error.message}")
        return (
            render_template(
                "register.html", error=error.message, username=username
            ),
            error.status_code,
        )


@app.route("/dashboard", methods=["GET"])
def dashboard():
    if "user_id" not in session:
        raise UnauthorizedError("Please sign in to access the dashboard.")
    return render_template("dashboard.html", username=session["username"])


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login", logged_out=1))


# --- WEAK / INSECURE ROUTES (FOR COMPARISON) ---
def _get_weak_users():
    try:
        with get_db() as conn:
            return conn.execute(
                "SELECT username, password FROM weak_users ORDER BY id"
            ).fetchall()
    except sqlite3.Error:
        return []


@app.route("/weak-login", methods=["GET", "POST"])
def weak_login():
    users = _get_weak_users()

    if request.method == "GET":
        success = None
        if request.args.get("registered") == "1":
            success = "Account created. You can sign in now."
        return render_template("weak_login.html", users=users, success=success)

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # DELIBERATELY VULNERABLE: raw string interpolation -> real SQL injection.
    query = (
        "SELECT id, username FROM weak_users "
        f"WHERE username = '{username}' AND password = '{password}'"
    )

    try:
        with get_db() as conn:
            row = conn.execute(query).fetchone()
    except sqlite3.Error:
        # DELIBERATELY VULNERABLE: leaks traceback + raw query, rendered with
        # |safe in the template -> SQL error disclosure and reflected XSS.
        raw_traceback = traceback.format_exc()
        return (
            render_template(
                "weak_login.html",
                error=f"{raw_traceback}\nFailed query: {query}",
                users=users,
            ),
            500,
        )

    if row is not None:
        session.clear()
        session["user_id"] = row["id"]
        session["username"] = row["username"]
        return redirect(url_for("dashboard"))

    # DELIBERATELY VULNERABLE: reflects username/password/query with |safe.
    return render_template(
        "weak_login.html",
        error=(
            f"Login failed for user: {username} (password: {password})\n"
            f"Executed query: {query}"
        ),
        users=users,
    )


@app.route("/weak-register", methods=["GET", "POST"])
def weak_register():
    if request.method == "GET":
        return render_template("weak_register.html")

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    if not username or not password:
        return (
            render_template(
                "weak_register.html",
                error="Username and password are required.",
                username=username,
            ),
            400,
        )

    # DELIBERATELY VULNERABLE: raw string interpolation -> SQL injection,
    # plaintext password storage, no validation, no duplicate checks.
    query = (
        "INSERT INTO weak_users (username, password) "
        f"VALUES ('{username}', '{password}')"
    )

    try:
        with get_db() as conn:
            conn.execute(query)
            conn.commit()
    except sqlite3.Error:
        raw_traceback = traceback.format_exc()
        return (
            render_template(
                "weak_register.html",
                error=f"{raw_traceback}\nFailed query: {query}",
                username=username,
            ),
            500,
        )

    return redirect(url_for("weak_login", registered=1))


if __name__ == "__main__":
    app.run(debug=False)