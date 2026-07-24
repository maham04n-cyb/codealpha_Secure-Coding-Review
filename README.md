# Secure Coding Review

A sample secure code review package built around a small Python (Flask)
web application. Demonstrates the review process end to end: an
intentionally vulnerable app, a manual + static-analysis-style review of
it, and a remediated version with fixes mapped back to each finding.

## Contents

- **`vulnerable_app.py`** — a sample "notes" web app containing 12
  representative vulnerabilities: SQL injection, plaintext password
  storage, OS command injection, insecure deserialization (`pickle`),
  broken access control (IDOR), stored/reflected XSS, path traversal,
  hardcoded secrets, weak cookie flags, sensitive data exposure, and
  unsafe debug configuration.
  ⚠️ **For demonstration only — do not deploy.** Only run it in an
  isolated environment with no network exposure.
- **`secure_app.py`** — the remediated version of the same app, with a
  `Fix N` comment on each change mapping it back to the corresponding
  finding in the report.
- **`REPORT.md`** — the full review write-up: a severity/CWE summary
  table, a detailed section per finding (code snippet, exploit scenario,
  fix), general secure-coding recommendations, and the commands to run
  real static analysis tooling (Bandit, Semgrep, pip-audit) in an
  environment with internet access.
- **`README.md`** — this file.

## How to use it

- **As a training example:** walk through `vulnerable_app.py` alongside
  `REPORT.md` to see how each vulnerability class looks in real code and
  why it's exploitable, then compare against `secure_app.py` to see the
  fix.
- **As a template for your own reviews:** reuse the report's structure
  (summary table → per-finding detail with CWE + severity → general
  recommendations → tooling commands → remediation status) for auditing
  your own codebase.
- **To run the code yourself:** see the run instructions already covered
  earlier in this conversation — `pip install flask`, set `APP_SECRET_KEY`,
  then `python3 secure_app.py`. Only run `vulnerable_app.py` in an isolated
  sandbox.

## Customizing

Swap in your own application's code in place of the sample, then work
through the same categories (injection, authN/authZ, deserialization,
XSS, path handling, secrets management, error handling) to structure your
findings. If you have network access, wire Bandit and Semgrep into CI so
these issue classes are caught automatically on every commit going
forward.
