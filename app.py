"""
IT375 Final Project - Track B: INTENTIONALLY INSECURE BASELINE
SecureNotes: a tiny notes app with users and an admin.

WARNING: This application contains deliberate security flaws for teaching.
Run it only on your own computer (localhost). Never deploy it or put real data in it.
Your job in Track B: find the problems, fix them, and document what you did.
"""
# 2.1 Add imports to start using hash and salt for password storage.
# 2.2 Paramaterize SQL queries to prevent SQL injection. add UNIQUE constraint to username column in users table.
# 2.3 Add Session hardening and env Secret Key
# 2.4 Add RBAC, Ownership scopeing and checks, prevent privilege escalation.
# 2.5 Added labels to input fields, clarified input types, and removed hidden types inputs. 
# 3.1 Jinja2 templates for HTML files, Fixed XSS protection, Fixed Auto-Escaping issues
# 3.2 Server-side Input Validation and Added CSRF protection. 
# 3.3 AES-GCM Encryption at Rest for SSNs
# 3.4 Error handling, structured logging, and server hardening.
# 3.5 Fixed Security Misconfiguration and software Supply Chain Vulnerabilities.
import os
import base64
import hmac
import json
import logging
import re
import secrets
import sqlite3
import uuid
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from datetime import timedelta
from dotenv import load_dotenv
from functools import wraps
from flask import Flask, abort, request, session, redirect, render_template, g # milestone 3 starts using templates of html files.

app = Flask(__name__)
load_dotenv()
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_COOKIE_SECURE", "false").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

# Structured JSON security logger (Prevents CWE-117 log injection)
logging.basicConfig(level=logging.INFO, format="%(message)s")
sec_logger = logging.getLogger("securenotes.security")

def log_event(event: str, level: str = "INFO", **fields):
    """Emit a structured JSON log entry; never pass passwords, tokens, or SSNs."""
    payload = {
        "event": event,
        "level": level,
        "remote_addr": request.remote_addr if request else None,
        "path": request.path if request else None,
        **fields,
    }
    msg = json.dumps(payload, default=str)
    if level == "WARNING":
        sec_logger.warning(msg)
    elif level == "ERROR":
        sec_logger.error(msg)
    else:
        sec_logger.info(msg)


DB = "securenotes.db"
ph = PasswordHasher(memory_cost=65536, time_cost=3, parallelism=4)


def _load_aes_key() -> bytes:
    """Load 256-bit AES key from DATA_ENCRYPTION_KEY env var."""
    raw = os.environ.get("DATA_ENCRYPTION_KEY")
    if raw:
        key = base64.b64decode(raw)
        if len(key) != 32:
            raise ValueError("DATA_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits).")
        return key
    return AESGCM.generate_key(bit_length=256)


AES_KEY = _load_aes_key()
aesgcm = AESGCM(AES_KEY)


def encrypt_ssn(plaintext: str) -> str:
    """Encrypt an SSN with AES-256-GCM using a fresh 12-byte nonce per record."""
    if not plaintext:
        return ""
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    # Store nonce + ciphertext (which includes the GCM auth tag) as Base64 text
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_ssn(token: str) -> str:
    """Decrypt a Base64-encoded nonce+ciphertext SSN token."""
    if not token:
        return ""
    raw = base64.b64decode(token)
    nonce, ciphertext = raw[:12], raw[12:]
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")


def mask_ssn(ssn: str) -> str:
    """Return only the last 4 digits of an SSN for display on the admin page."""
    if not ssn:
        return "—"
    digits = ssn.replace("-", "")
    return f"***-**-{digits[-4:]}" if len(digits) >= 4 else "***-**-****"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()

# updated so that seeded test accounts store encrypted SSNs.
def init_db():
    db = sqlite3.connect(DB)
    db.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS notes;
        CREATE TABLE users (
            id INTEGER PRIMARY KEY, 
            username TEXT UNIQUE NOT NULL, 
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user', 
            ssn TEXT
        );
        CREATE TABLE notes (
            id INTEGER PRIMARY KEY, 
            owner_id INTEGER, 
            title TEXT, 
            body TEXT
        );
        """
    )
    db.execute(
        "INSERT INTO users (username, password, role, ssn) VALUES (?,?,?,?)",
        ("admin", ph.hash("admin123"), "admin", encrypt_ssn("000-00-0001")),
    )
    db.execute(
        "INSERT INTO users (username, password, role, ssn) VALUES (?,?,?,?)",
        ("alice", ph.hash("password1"), "user", encrypt_ssn("000-00-0002")),
    )
    db.execute("INSERT INTO notes (owner_id, title, body) VALUES (2, 'Welcome', 'My first note')")
    db.execute("INSERT INTO notes (owner_id, title, body) VALUES (1, 'Admin only', 'Backup code: 7731')")
    db.commit()
    db.close()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "uid" not in session:
            return redirect("/login")
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "uid" not in session:
            return redirect("/login")
        if session.get("role") != "admin":
            log_event("authz_denied", level="WARNING", user=session.get("user"), required_role="admin")
            abort(403)
        return f(*args, **kwargs)
    return decorated


# Allowlist validation rules (Week 3) & NIST SP 800-63B password policy (Week 4)
# Allowlist regex for usernames: must be 3 to 32 characters long and contain
# only ASCII letters (A-Z, a-z), digits (0-9), underscores (_), dots (.), or hyphens (-).
# Rejects spaces, quotes, HTML/script tags, and other special characters.
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD_LEN = 15
MAX_PASSWORD_LEN = 128
MAX_TITLE_LEN = 120
MAX_BODY_LEN = 5000
MAX_SEARCH_LEN = 100

COMMON_PASSWORDS = {
    "password", "password1", "password123", "password1234567",
    "123456789012345", "qwertyuiopasdfg", "letmein12345678",
    "admin123", "welcome12345678", "iloveyou1234567",
}


def get_csrf_token():
    """Return the current session's CSRF token, creating one if needed."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


@app.context_processor
def inject_csrf_token():
    """Make csrf_token() available in every Jinja2 template automatically."""
    return {"csrf_token": get_csrf_token}


@app.before_request
def enforce_csrf():
    """Validate the CSRF token on all state-changing POST requests."""
    if request.method == "POST":
        session_token = session.get("csrf_token", "")
        form_token = request.form.get("csrf_token", "")
        if not session_token or not form_token or not hmac.compare_digest(session_token, form_token):
            log_event("csrf_validation_failed", level="WARNING", user=session.get("user"))
            abort(400)


@app.after_request
def set_security_headers(response):
    """Attach baseline browser security headers to every HTTP response."""
    # Restrict scripts/resources to same-origin (blocks inline <script> as XSS backup layer)
    # Allows inline style only for the logout form's display:inline layout
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    # Prevent browsers from MIME-sniffing responses away from declared Content-Type
    response.headers["X-Content-Type-Options"] = "nosniff"
    # Prevent clickjacking by blocking the app from being embedded in iframes
    response.headers["X-Frame-Options"] = "DENY"
    # Prevent leaking internal URLs/query strings (like /search?q=...) in Referer headers
    response.headers["Referrer-Policy"] = "no-referrer"
    # Prevent caching sensitive pages (notes, admin) in browser history/proxies
    response.headers["Cache-Control"] = "no-store"
    return response

@app.route("/")
def index():
    return render_template("index.html")

# Prevent vertical privilege escalation by ensuring that users can only access their own notes 
# and not those of other users. Implement role-based access control (RBAC) to restrict access 
# to certain routes based on user roles (e.g., admin vs. regular user).
# Admins should be able to create other admin users with in the app (Development of this feature 
# will be implemented later), but regular users should not be able to escalate their privileges to admin.
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")

        # Server-side allowlist validation
        if not USERNAME_RE.match(u):
            return (
                render_template(
                    "register.html",
                    error="Username must be 3–32 characters (letters, numbers, _, ., - only).",
                ),
                400,
            )
        if len(p) < MIN_PASSWORD_LEN or len(p) > MAX_PASSWORD_LEN:
            return (
                render_template(
                    "register.html",
                    error=f"Password must be between {MIN_PASSWORD_LEN} and {MAX_PASSWORD_LEN} characters.",
                ),
                400,
            )
        if p.lower() in COMMON_PASSWORDS:
            return (
                render_template(
                    "register.html",
                    error="That password is too common. Please choose a stronger passphrase.",
                ),
                400,
            )

        role = "user"  # Enforced server-side; ignores any client-supplied role
        h = ph.hash(p)
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password, role, ssn) VALUES (?, ?, ?, ?)",
                (u, h, role, ""),
            )
            db.commit()
        except sqlite3.IntegrityError:
            return (
                render_template(
                    "register.html",
                    error="Unable to complete registration. Please try again with different details.",
                ),
                400,
            )
        return redirect("/login")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")

        # Reject empty or oversized inputs before touching DB/Argon2
        if not u or not p or len(u) > 32 or len(p) > MAX_PASSWORD_LEN:
            return render_template("login.html", error="Invalid username or password."), 401

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (u,)).fetchone()
        if user:
            try:
                if ph.verify(user["password"], p):
                    session.clear()
                    session.permanent = True
                    session["user"] = user["username"]
                    session["uid"] = user["id"]
                    session["role"] = user["role"]
                    session["csrf_token"] = secrets.token_hex(32)  # Rotate CSRF token on login
                    log_event("login_success", user=user["username"], role=user["role"])
                    return redirect("/notes")
            except VerifyMismatchError:
                pass
        log_event("login_failed", level="WARNING", attempted_user=u)
        return render_template("login.html", error="Invalid username or password."), 401
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect("/")


@app.route("/notes", methods=["GET", "POST"])
@login_required
def notes():
    db = get_db()
    error = None
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        body = request.form.get("body", "").strip()
        if not title or len(title) > MAX_TITLE_LEN:
            error = f"Title is required and must be {MAX_TITLE_LEN} characters or fewer."
        elif not body or len(body) > MAX_BODY_LEN:
            error = f"Body is required and must be {MAX_BODY_LEN} characters or fewer."
        else:
            db.execute(
                "INSERT INTO notes (owner_id, title, body) VALUES (?,?,?)",
                (session["uid"], title, body),
            )
            db.commit()
            return redirect("/notes")

    rows = db.execute(
        "SELECT id, title FROM notes WHERE owner_id = ?", (session["uid"],)
    ).fetchall()
    return render_template("notes.html", notes=rows, error=error), (400 if error else 200)


@app.route("/note/<int:note_id>")
@login_required
def note(note_id):
    if "uid" not in session:
        return redirect("/login")
    # Scope query to owner_id; return 404 (not 403) so existence of other notes isn't leaked
    r = get_db().execute(
        "SELECT * FROM notes WHERE id = ? AND owner_id = ?",
        (note_id, session["uid"]),
    ).fetchone()
    if r is None:
        log_event("note_not_found_or_unauthorized", level="WARNING", user=session.get("user"), note_id=note_id)
        abort(404)
    return render_template("note.html", note=r)


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()
    if len(q) > MAX_SEARCH_LEN:
        return (
            render_template(
                "search.html",
                q="",
                rows=[],
                error=f"Search query must be {MAX_SEARCH_LEN} characters or fewer.",
            ),
            400,
        )
    rows = []
    if q:
        rows = get_db().execute(
            "SELECT id, title FROM notes WHERE owner_id = ? AND title LIKE ?",
            (session["uid"], f"%{q}%"),
        ).fetchall()
    return render_template("search.html", q=q, rows=rows)


# require admin page to decrypt and mask SSNs for display. 
@app.route("/admin")
@admin_required
def admin():
    # Never select or display password hashes
    rows = get_db().execute("SELECT id, username, role, ssn FROM users").fetchall()
    users = [
        {
            "id": u["id"],
            "username": u["username"],
            "role": u["role"],
            "ssn": mask_ssn(decrypt_ssn(u["ssn"])),
        }
        for u in rows
    ]
    log_event("admin_users_viewed", user=session.get("user"))
    return render_template("admin.html", users=users)


@app.errorhandler(400)
def handle_400(exc):
    return render_template("error.html", title="400 Bad Request",
                           message="The request could not be processed."), 400


@app.errorhandler(403)
def handle_403(exc):
    return render_template("error.html", title="403 Forbidden",
                           message="You do not have permission to access this resource."), 403


@app.errorhandler(404)
def handle_404(exc):
    return render_template("error.html", title="404 Not Found",
                           message="The requested resource could not be found."), 404


@app.errorhandler(405)
def handle_405(exc):
    return render_template("error.html", title="405 Method Not Allowed",
                           message="That request method is not allowed for this page."), 405


@app.errorhandler(Exception)
def handle_unexpected_error(exc):
    """Fail securely: log full traceback server-side, return generic message + ref ID."""
    req_id = uuid.uuid4().hex[:12]
    sec_logger.exception(json.dumps({
        "event": "unhandled_exception",
        "level": "ERROR",
        "req_id": req_id,
        "path": request.path,
    }))
    return render_template(
        "error.html",
        title="500 Internal Server Error",
        message="Something went wrong. Please try again later.",
        req_id=req_id,
    ), 500


if __name__ == "__main__":
    # If the database doesn't exist, create it and add some sample data
    if not os.path.exists(DB):
        init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)  # Never run with debug=True in production; it exposes secrets and code
