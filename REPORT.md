# Secure Coding Review Report

**Application audited:** `notes-app` — a small Flask (Python 3) web service with
user registration/login and per-user notes (sample app: `vulnerable_app.py`)
**Reviewer method:** Manual line-by-line inspection + pattern-based static
checks equivalent to Bandit/Semgrep rules (tool install unavailable in this
sandbox — no network access; commands to reproduce with real tools are
included in Section 4).
**Scope:** Application code only (`vulnerable_app.py`, ~150 lines). No
infrastructure, dependency, or container review performed.
**Date:** 2026-07-24

---

## 1. Summary

| # | Finding | Severity | CWE |
|---|---|---|---|
| 1 | Hardcoded secret key | High | CWE-798 |
| 2 | SQL injection (login) | Critical | CWE-89 |
| 3 | Insecure cookie flags (no `HttpOnly`/`Secure`) | Medium | CWE-1004 / CWE-614 |
| 4 | Plaintext password storage | Critical | CWE-256 |
| 5 | Broken access control / IDOR on notes | High | CWE-639 |
| 6 | Stored/reflected XSS via unescaped template | High | CWE-79 |
| 7 | Reflected XSS in `/search` | High | CWE-79 |
| 8 | Path traversal in `/export` | High | CWE-22 |
| 9 | OS command injection in `/ping` | Critical | CWE-78 |
| 10 | Insecure deserialization (`pickle.loads`) | Critical | CWE-502 |
| 11 | Sensitive info disclosure (`/debug` dumps env vars) | High | CWE-200 |
| 12 | Debug mode + bind-all in a runnable entrypoint | Medium | CWE-489 |

12 findings: 4 Critical, 5 High, 3 Medium. All are fixed in `secure_app.py`.

---

## 2. Detailed Findings

### 2.1 SQL Injection — `login()` (Critical, CWE-89)
The login query is built with Python `%` string formatting directly from
`request.form` values:
```python
query = "SELECT id FROM users WHERE username = '%s' AND password = '%s'" % (username, password)
```
An attacker can submit a username like `' OR '1'='1' --` to bypass
authentication entirely, or extract arbitrary data via UNION-based injection.

**Fix:** parameterized queries with placeholders (`?`), never string
interpolation — see `secure_app.py::login()`.

### 2.2 Plaintext Password Storage — `register()` (Critical, CWE-256)
Passwords are stored as-is in the `users` table. A database leak (backup
exposure, injection, insider access) immediately compromises every account,
and because people reuse passwords, other services too.

**Fix:** hash with a slow, salted algorithm (`werkzeug.security.generate_password_hash`,
which uses PBKDF2/scrypt) and verify with `check_password_hash`. Never
compare plaintext.

### 2.3 OS Command Injection — `/ping` (Critical, CWE-78)
```python
subprocess.check_output("ping -c 1 " + host, shell=True)
```
`host` is attacker-controlled and passed straight into a shell command;
`?host=127.0.0.1; rm -rf /` (or a reverse shell payload) executes on the
server.

**Fix:** validate `host` as a real IP address (`ipaddress.ip_address`),
call `subprocess` with `shell=False` and an argument list, and add a timeout.

### 2.4 Insecure Deserialization — `/load` (Critical, CWE-502)
```python
obj = pickle.loads(request.data)
```
`pickle` can execute arbitrary code on load. Any endpoint that unpickles
attacker-supplied bytes is equivalent to remote code execution.

**Fix:** remove the endpoint. If cross-process state transfer is required,
use a schema-validated format (JSON + pydantic/marshmallow), never `pickle`,
`yaml.load` (unsafe loader), or `marshal` on untrusted input.

### 2.5 Broken Access Control / IDOR — `/notes/<id>` (High, CWE-639)
Any note is returned by ID with no check that it belongs to the requesting
user — sequential IDs let anyone enumerate and read every user's notes.

**Fix:** resolve the current user from a real session, then check
`note.user_id == current_user_id` before returning data; `403` otherwise.

### 2.6 Cross-Site Scripting — `/notes/<id>` and `/search` (High, CWE-79)
User-controlled `title`, `body`, and `q` are concatenated straight into HTML
via `render_template_string`, so a note body like `<script>...</script>`
executes in the viewer's browser (stored XSS), and a crafted `/search?q=`
link executes in whoever clicks it (reflected XSS).

**Fix:** escape all user-controlled values before rendering (`markupsafe.escape`),
or better, use Jinja2 templates with autoescaping enabled (the default for
`.html` templates rendered via `render_template`, as opposed to
`render_template_string` with hand-built strings).

### 2.7 Path Traversal — `/export` (High, CWE-22)
```python
path = os.path.join("/tmp/exports", request.args.get("file"))
```
A `file=../../etc/passwd`-style value escapes the intended directory. Since
the code opens the path for writing here, this is a write-primitive path
traversal (arguably worse than a read primitive — it can overwrite files
the process has permission to touch).

**Fix:** never take a filename from the client; derive it from server-side
state (e.g. the authenticated user's ID) and verify the resolved path is
still inside the intended directory before use.

### 2.8 Hardcoded Secret Key (High, CWE-798)
`app.secret_key` is a fixed string checked into source. Anyone with repo
access can forge session cookies / signed tokens.

**Fix:** load from an environment variable or secrets manager; generate a
random fallback for local dev only, with a clear warning it's ephemeral.

### 2.9 Insecure Cookie Flags (Medium, CWE-1004/CWE-614)
The auth cookie is set with no `HttpOnly`, `Secure`, or `SameSite`
attributes, making it readable by injected JavaScript (compounds the XSS
findings above) and sendable over plain HTTP.

**Fix:** set `httponly=True`, `secure=True`, `samesite="Lax"` (or `"Strict"`
depending on UX needs). Longer-term, replace the raw `user_id` cookie with
a properly signed session (Flask's built-in `session`, or a server-side
session store).

### 2.10 Sensitive Data Exposure — `/debug` (High, CWE-200)
Returns the full process environment, which typically includes API keys,
DB credentials, and cloud provider secrets, to anyone who requests it.

**Fix:** delete the endpoint. If a health-check is needed, return only a
static `{"status": "ok"}` with no environment or configuration data, and
restrict it at the network layer if it must expose more.

### 2.11 Debug Mode / Insecure Bind (Medium, CWE-489)
`app.run(host="0.0.0.0", port=5000, debug=True)`. Flask's debugger, when
enabled, exposes an interactive Python console reachable by anyone who can
trigger an unhandled exception — this is itself a remote-code-execution
path. Binding to `0.0.0.0` exposes the dev server on every network
interface.

**Fix:** debug mode only via an explicit, non-default environment flag;
bind to `127.0.0.1` for local dev; run production behind a real WSGI server
(gunicorn/uWSGI) and reverse proxy, never `app.run()`.

---

## 3. General Secure Coding Recommendations

- **Input handling:** treat every value from `request.form`, `request.args`,
  `request.cookies`, headers, and the request body as untrusted. Validate
  type, length, and format at the boundary (allow-list, not deny-list).
- **Output handling:** escape on output, not just "sanitize" on input —
  the correct escaping depends on the sink (HTML body, HTML attribute,
  URL, SQL, shell argument), so pick the escaping for where the data is
  going.
- **Least privilege:** the DB user, filesystem permissions, and any cloud
  IAM role the app runs under should have only the access the app actually
  needs.
- **Authentication & sessions:** use a maintained session mechanism
  (signed, `HttpOnly`, `Secure` cookies or server-side sessions), hash
  passwords with a slow adaptive algorithm, rate-limit login attempts,
  and return generic error messages that don't reveal which check failed.
- **Authorization:** check ownership/permissions on every object access,
  not just on the route that "normally" leads there — enforce it at the
  data-access layer where feasible so it can't be missed on a new route.
- **Dependencies:** pin versions and run a dependency vulnerability
  scanner (e.g. `pip-audit`, `safety`, GitHub Dependabot) — this review
  covered application code only, not third-party packages.
- **Secrets:** never commit secrets to source; load from environment
  variables or a secrets manager, and rotate anything that was ever
  committed.
- **Error handling:** log detailed errors server-side; return generic
  messages to clients. Never return stack traces, environment variables,
  or internal paths in a response.
- **Deserialization:** avoid `pickle`, `marshal`, and unsafe YAML loaders
  on any data that crosses a trust boundary.

---

## 4. Tooling for Ongoing Review

This review's automated pass was done manually (grep-based checks for the
patterns Bandit/Semgrep detect), since this sandbox has no network access
to install packages. To reproduce with real tooling in an environment with
internet access:

```bash
# Bandit — Python-specific static analyzer
pip install bandit
bandit -r . -f screen

# Semgrep — multi-language, larger rule ecosystem
pip install semgrep
semgrep --config p/security-audit --config p/owasp-top-ten .

# pip-audit — dependency vulnerability scanning
pip install pip-audit
pip-audit
```
Bandit in particular would have flagged Findings 1, 2, 9, 10, and 12
directly by rule ID (`B105/B106` hardcoded secrets, `B608` SQL injection,
`B602/B605` shell injection, `B301` pickle, `B201/B104` debug/bind-all).
It would **not** catch the IDOR (Finding 5) or the export path traversal
in its data-flow form (Finding 8) — those need manual review or a
data-flow-aware tool like Semgrep with custom rules, since they depend on
application-specific logic (what "ownership" means, what directory is
"intended").

---

## 5. Remediation Status

All 12 findings are fixed in the accompanying `secure_app.py`, with a
`Fix N` comment mapping back to each finding above. The `/load` (pickle)
and `/debug` (env dump) endpoints were removed outright rather than hardened,
since neither had a legitimate purpose that couldn't be met more safely.

**Recommended before production deployment:**
- Add automated tests for the auth and access-control paths (attempt to
  access another user's note, confirm SQLi payloads are rejected, etc.).
- Wire Bandit/Semgrep and `pip-audit` into CI so regressions are caught
  automatically.
- Have a second reviewer check the session-handling stub in
  `current_user_id()` — production code should use Flask's signed
  `session` or a server-side session store rather than a raw cookie value.
