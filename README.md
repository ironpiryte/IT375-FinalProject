# IT375 Track B: Insecure Baseline (SecureNotes) -- Hardened and Secured by Ryan Reynolds

Hardened Flask/SQLite note-taking application remediated from an intentionally vulnerable 
baseline through incremental security milestones, threat modeling (`THREAT_MODEL.md`), 
and Static Application Security Testing (Semgrep).

## Setup & Running Locally

### 1. Clone and Create a Virtual Environment
git clone https://github.com/ironpiryte/IT375-FinalProject.git
cd IT375-FinalProject
python3 -m venv .venv

# Activate the virtual environment 
   # > Windows (Powershell): 
.\.venv\Scripts\Activate.ps1
   # > Linux / macOS / WSL: 
source .venv/bin/activate

### 2. Install Pinned Dependencies
pip install -r requirements.txt

### 3. Configure Environment Variables
   # copy .env.example to .env (.env is gitignored and never committed):
cp .env.example .env

  # Generate strong random keys and paste them into .env:
  # The FLASK_SECRET_KEY 
python -c "import secrets; print(secrets.token_hex(32))"

   # The DATA_ENCRYPTION_KEY
python -c "import os, base64; print(base64.b64encode(os.urandom(32)).decode())"

   # The FLASK_COOKIE_SECURE key set to true manually
FLASK_COOKIE_SECURE=true

### 4. Run the Application
python app.py (or the debug - play button in VS Code)

# If you run this in WSL2 with a .venv going, you may need to run:
flask run --host=0.0.0.0 --port=5000
# This will give you a 'localhost' site and an IP address, use the IP address to visit the site
# Example: * Running on http://172.28.45.134:5000 -> use this IP address in your browser to see the app

# The server initializes securenotes.db on first run and binds to http://127.0.0.1:5000 with debug=False.
## Database Seeded with these test accounts (all data is made up, SSNs would normally not be presented,
## but in an effort to be transparent about the seeded data, it is conveyed here.)

| Username | Password   | Role  |     SSN     |
|----------|------------|-------|-------------|
| admin    | admin123   | admin | 000-00-0001 |
| alice    | password1  | user  | 000-00-0002 |

## What the app does

- Register and log in
- Add and view your own notes
- Search note titles
- Admin page listing all users

# SAST Progression (Semgrep)
# All scans were executed using: 
semgrep scan --config p/default --config p/python --config p/flask app.py:

## NOTES FROM RYAN REYNOLDS:
## Viewing Semgrep Scan Reports

# The saved SAST report files (e.g., `baseline_semgrep.txt`, `milestone2_semgrep.txt`, `final_semgrep.txt`) preserve 
# Semgrep's ANSI color formatting. Viewing them directly in GitHub's web interface or a plain text editor will display
# raw escape sequences (such as `[31m` or `ESC[1m`).

# To view these files with proper formatting and colors:

* **Terminal (Linux / macOS / WSL):**
  ```bash
  cat baseline_semgrep.txt

  ALTERNATIVELY: If you are in VS Code - 
   * Install ANSI Colors extention
   * Open one of the semgrep .txt files and activate it. (Mouse click any where inside, to place a cursor in the file.)
   * Open Command Pallette - Ctrl+Shift+P
   * In the search bar, after the > type ANSI and select ANSI Text: Open Preview
   * The a new preview tab opens deisplaying Semgrep output with colored text and no `ESC[` characters.

### Security Controls Implemented
# Authentication & Session Management: Replaced MD5 with Argon2id (argon2-cffi), moved FLASK_SECRET_KEY to .env, 
# enforced HttpOnly, SameSite=Lax, configurable Secure flags, 30-minute session lifetime, session rotation on 
# login, and removed plaintext password console logging.

 # Access Control (RBAC & Ownership): Enforced @login_required and @admin_required decorators, hardcoded role = "user" 
 # server-side on /register (removing the client-controlled hidden role field), scoped /note/<id> and /search queries 
 # to owner_id, and returned 404 on unauthorized note lookups to prevent IDOR enumeration.

# Injection & XSS Prevention: Replaced all string-interpolated SQL with parameterized ? queries; migrated all HTML 
# from f-strings and render_template_string into auto-escaped Jinja2 templates (templates/).

# Input Validation & CSRF Protection: Applied server-side allowlist regex and length bounds across all routes, enforced
# NIST SP 800-63B password length and common-password checks on /register, implemented per-session synchronizer CSRF 
# tokens validated with hmac.compare_digest, and converted /logout to POST-only.

# Cryptography at Rest: Encrypted users.ssn using AES-256-GCM with a unique 12-byte nonce per record and a key loaded
# from .env; masked SSNs (***-**-XXXX) on /admin.

# Logging, Error Handling & Hardening: Added structured JSON security logging (mitigating CWE-117 log injection) for
# auth, authZ denials, CSRF failures, and admin access without logging secrets; added generic 400/403/404/405/500 error
# pages with reference IDs; disabled Flask debug mode and restricted binding to 127.0.0.1.

# Security Headers & Supply Chain: Added Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options: DENY,
# Referrer-Policy: no-referrer, and Cache-Control: no-store headers; pinned exact package versions in requirements.txt.
