import traceback
from flask import Flask, request, render_template
from exceptions import (
    AppSecurityError,
    InvalidInputError,
    UnauthorizedError,
    ForbiddenError,
)
from logger_config import logger

app = Flask(__name__)
app.config["DEBUG"] = False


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


# --- SECURE ROUTE ---
@app.route("/", methods=["GET"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    try:
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        if not username or not password:
            raise InvalidInputError("Username and password are required.")

        forbidden_chars = ["'", '"', ";", "--", "<", ">"]
        if any(c in username for c in forbidden_chars) or any(
            c in password for c in forbidden_chars
        ):
            raise InvalidInputError("Suspicious characters detected in input.")

        if username.lower() == "banned_user":
            raise ForbiddenError("This account is disabled.")

        if username == "admin" and password == "1234":
            return render_template("login.html", success="Login successful!"), 200

        raise UnauthorizedError()

    except AppSecurityError:
        raise
    except Exception:
        raise


# --- WEAK / INSECURE ROUTE (FOR COMPARISON) ---
@app.route("/weak-login", methods=["GET", "POST"])
def weak_login():
    if request.method == "GET":
        return render_template("weak_login.html")

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    try:
        if username == "" or password == "":
            raise ValueError(
                f"DatabaseQueryError: SELECT * FROM users WHERE user='{username}' AND pass='{password}' failed!"
            )

        if username == "admin" and password == "1234":
            return render_template(
                "weak_login.html",
                error="Logged in as admin (no session security!)",
            )

        return (
            render_template(
                "weak_login.html",
                error=f"Login failed for user: {username} (wrong password: {password})",
            ),
            200,
        )

    except Exception:
        raw_traceback = traceback.format_exc()
        return render_template("weak_login.html", error=raw_traceback), 500


if __name__ == "__main__":
    app.run(debug=False)