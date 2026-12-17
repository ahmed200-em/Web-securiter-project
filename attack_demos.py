"""Local-only proof-of-concept for the intentionally vulnerable /weak-* routes.

Run it with:
    .\\venv\\Scripts\\python.exe attack_demos.py

It uses Flask's test client against this project's own app and a temporary
database, so it does not touch users.db and does not send traffic anywhere else.
"""

import os
import tempfile

DB_FILE = os.path.join(tempfile.gettempdir(), "securiter_attack_demo.db")
if os.path.exists(DB_FILE):
    os.remove(DB_FILE)
os.environ["SECURITY_DEMO_DB"] = DB_FILE

from app import app  # noqa: E402

app.config.update(TESTING=True)
client = app.test_client()

results = []


def check(name, passed, detail=""):
    results.append(passed)
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name}")
    if detail:
        print(f"       {detail}")


print("=" * 68)
print(" Security demo: real SQL injection & XSS against /weak-* (local only)")
print("=" * 68)

# 0. Baseline: seeded account still works on the secure side.
response = client.post(
    "/login",
    data={"username": "admin", "password": "1234"},
    follow_redirects=True,
)
check(
    "Secure login works with the seeded admin account",
    response.status_code == 200 and b"Welcome, admin." in response.data,
    f"status={response.status_code}",
)

# 1. SQL injection: comment out the password check -> log in as admin.
payload = "admin' --"
response = client.post(
    "/weak-login", data={"username": payload, "password": "wrong-password"}
)
check(
    "SQLi auth bypass on /weak-login (admin' --)",
    b"Login successful!" in response.data and b"admin" in response.data,
    "username=admin' --  password=wrong-password",
)

# 2. SQL injection: always-true condition -> log in as the first user.
tautology = "' OR '1'='1' --"
response = client.post(
    "/weak-login", data={"username": tautology, "password": "anything"}
)
check(
    "SQLi tautology on /weak-login (' OR '1'='1' --)",
    b"Login successful!" in response.data,
    "first row returned regardless of credentials",
)

# 3. The secure endpoint rejects the same SQLi payloads.
response = client.post("/login", data={"username": payload, "password": "x"})
check(
    "Secure /login blocks the SQLi payload",
    response.status_code == 400 and b"Suspicious characters detected" in response.data,
    f"status={response.status_code}",
)

# 4. Reflected XSS: raw script is echoed back by /weak-login.
xss = '<script>alert("XSS")</script>'
response = client.post("/weak-login", data={"username": xss, "password": "x"})
check(
    "Reflected XSS on /weak-login",
    xss.encode() in response.data,
    f"raw payload found in response: {xss}",
)

# 5. Secure endpoint escapes/rejects the same payload.
response = client.post("/login", data={"username": xss, "password": "x"})
check(
    "Secure /login blocks the XSS payload",
    response.status_code == 400 and xss.encode() not in response.data,
    f"status={response.status_code}, raw script absent",
)

# 6. Stored XSS: register a malicious username, then view the weak user list.
stored = '<script>alert("stored")</script>'
register_response = client.post(
    "/weak-register", data={"username": stored, "password": "pw"}
)
listing = client.get("/weak-login")
check(
    "Stored XSS on /weak-register -> /weak-login",
    register_response.status_code == 302 and stored.encode() in listing.data,
    f"register status={register_response.status_code}, raw script persisted",
)

# 7. Secure registration refuses the same username.
secure_register = client.post(
    "/register",
    data={
        "username": stored,
        "password": "Password123",
        "confirm_password": "Password123",
    },
)
check(
    "Secure /register rejects the XSS username",
    secure_register.status_code == 400,
    f"status={secure_register.status_code}",
)

# Clean up the temporary database.
try:
    os.remove(DB_FILE)
except OSError:
    pass

print("-" * 68)
passed_count = sum(1 for r in results if r)
print(f"{passed_count}/{len(results)} checks passed.")
if not all(results):
    raise SystemExit(1)
