# Securiter Web Python — Secure vs. Weak Login Demo

Educational Flask app comparing a **secure** authentication flow with a
**deliberately vulnerable** one. For local classroom/demo use only.

## Run

```powershell
.\venv\Scripts\python.exe app.py
```

Then open http://127.0.0.1:5000/.

The SQLite database (`users.db`) is created automatically on first start with a
seeded demo account: **admin / 1234**.

## Routes

| Route | Description |
| --- | --- |
| `/login` | Secure sign-in (parameterized SQL, hashed passwords, session, escaped output) |
| `/register` | Secure sign-up (validation, duplicate check, `generate_password_hash`) |
| `/dashboard` | Secure page requiring a logged-in session |
| `/weak-login` | **Vulnerable** sign-in (raw SQL interpolation, `\| safe` output) |
| `/weak-register` | **Vulnerable** sign-up (raw SQL interpolation, plaintext passwords, stored XSS) |

## Vulnerabilities in the weak routes (intentional)

- **SQL injection** — `app.py` builds queries with f-strings:
  - username `admin' --` with any password logs in as admin
  - username `' OR '1'='1' --` logs in as the first user
- **Reflected XSS** — the error and "failed query" messages are rendered with
  `| safe`, e.g. username `<script>alert("XSS")</script>`.
- **Stored XSS** — register a username like `<script>alert("XSS")</script>` on
  `/weak-register`, then open `/weak-login`; the user list renders it unescaped.
- **Information disclosure** — raw Python tracebacks and SQL errors are shown.
- **Plaintext passwords** — `weak_users` stores passwords unhashed.

## Automated local demo

```powershell
.\venv\Scripts\python.exe attack_demos.py
```

This uses Flask's test client and a temporary database to prove each
vulnerability locally and confirms the secure endpoints block the same payloads.
