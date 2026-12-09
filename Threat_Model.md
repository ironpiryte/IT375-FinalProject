# SecureNotes Threat Model & CIA Classification

## 1. CIA Triad Classification

* **Most Sensitive Assets:** User Social Security Numbers (`users.ssn`), user credentials (`users.password`), and private notes (e.g., Admin's backup code).
* **Primary Property — Confidentiality:** Unauthorized disclosure of SSNs or private notes causes irreversible privacy and identity-theft harm, and leaked credentials compromise the entire account.
* **Secondary Property — Integrity:** Preventing unauthorized modification of user roles (e.g., escalating to `admin`), note contents, and audit logs is essential to keep access control trustworthy.
* **Tertiary Property — Availability:** As a small local/personal notes application, brief downtime is inconvenient but far less damaging than a breach of SSNs or private notes.

## 2. Trust Boundaries

1. **Browser / Client ↔ Flask Application:** All form fields (`username`, `password`, `role`, `title`, `body`), query parameters (`q`), URL paths (`note_id`), and cookies cross from untrusted client space into server code.
2. **Flask Application ↔ SQLite Database (`securenotes.db`):** Queries and stored sensitive fields cross into persistent storage.
3. **Flask Application ↔ Server Logs & Environment:** Runtime secrets (`SECRET_KEY`, encryption keys) enter from environment config; security events exit to logs.

## 3. Condensed STRIDE Threat Model

| STRIDE Category | Threat in SecureNotes | Affected Endpoint / Component | Planned Mitigation |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Attackers bypass login via SQLi (`' OR '1'='1`), crack unsalted MD5 hashes, or forge session cookies using the hardcoded `secret123` key. | `/login`, `session`, `users.password` | Parameterized SQL queries, Argon2id password hashing, high-entropy `SECRET_KEY` from env vars, session regeneration on login, and `HttpOnly`/`SameSite` cookies. |
| **Tampering** | Attackers inject SQL into `/register` or `/search`, inject scripts via stored/reflected XSS (`\|safe`), or forge cross-site state changes (CSRF). | `/register`, `/notes`, `/search`, `/logout` | Parameterized queries, Jinja2 auto-escaping (`render_template`), server-side allowlist validation, CSRF tokens on all POST forms, and `POST`-only `/logout`. |
| **Repudiation** | Users or attackers perform failed logins, unauthorized access attempts, or admin views with no audit trail (while baseline `print()` leaks plaintext passwords). | `/login`, `/admin`, `/note/<id>` | Remove plaintext password printing; implement structured server-side security logging for authN, authZ denials, and validation failures without logging secrets. |
| **Information Disclosure** | Anyone can read all users/hashes/SSNs at `/admin`; logged-in users can read others' notes via IDOR (`/note/1`) or `/search`; SSNs are plaintext in SQLite; `debug=True` and `/login` errors leak stack traces and raw SQL. | `/admin`, `/note/<id>`, `/search`, `/login`, `securenotes.db` | Enforce RBAC (`@admin_required`) and ownership scoping (`WHERE id = ? AND owner_id = ?`, returning `404`), encrypt SSNs at rest with AES-GCM, mask SSNs in UI, disable `debug=True`, and add generic error handlers. |
| **Denial of Service** | Unbounded input lengths or unhandled exceptions (e.g., requesting a nonexistent `/note/999`) crash routes or bloat storage. | `/register`, `/notes`, `/note/<id>` | Enforce server-side length limits on all inputs and handle missing records/exceptions gracefully with safe `404`/`500` responses. |
| **Elevation of Privilege** | Any user can register as `admin` by modifying the hidden `role` form field on `/register`, or access `/admin` without holding the `admin` role. | `/register`, `/admin` | Ignore client-supplied `role` completely (hardcode `"user"` server-side on registration) and enforce `@admin_required` server-side on `/admin`. |