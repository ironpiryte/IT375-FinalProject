"""
IT375 Final Project - Track B: INTENTIONALLY INSECURE BASELINE
SecureNotes: a tiny notes app with users and an admin.

WARNING: This application contains deliberate security flaws for teaching.
Run it only on your own computer (localhost). Never deploy it or put real data in it.
Your job in Track B: find the problems, fix them, and document what you did.
(Milestone 2: Auth, Argon2id & RBAC)
"""
# 2.1 Add imports to start using hash and salt for password storage.
# 2.2 Paramaterize SQL queries to prevent SQL injection. add UNIQUE constraint to username column in users table.
# 2.3 Add Session hardening and env Secret Key
# 2.4 Add RBAC, Ownership scopeing and checks, prevent privilege escalation.
# 2.5 Added labels to input fields, clarified input types, and removed hidden types inputs. 
import os
import secrets
import sqlite3
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from datetime import timedelta
from dotenv import load_dotenv
from functools import wraps
from flask import Flask, abort, request, session, redirect, render_template_string, g

app = Flask(__name__)
load_dotenv()
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_COOKIE_SECURE", "false").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)
DB = "securenotes.db"
ph = PasswordHasher(memory_cost=65536, time_cost=3, parallelism=4)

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
    db.execute("INSERT INTO users (username, password, role, ssn) VALUES (?,?,?,?)",
               ("admin", ph.hash("admin123"), "admin", "000-00-0001"))
    db.execute("INSERT INTO users (username, password, role, ssn) VALUES (?,?,?,?)",
               ("alice", ph.hash("password1"), "user", "000-00-0002"))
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
            abort(403)
        return f(*args, **kwargs)
    return decorated


# Hide Admin link from non-admin users and prevent access to /admin route for non-admin users.
PAGE = """
<!doctype html><title>SecureNotes</title>
<h1>SecureNotes</h1>
<p>{% if session.get('user') %}Logged in as {{ session['user'] }} ({{ session['role'] }}) |
<a href="/notes">My notes</a> | <a href="/search">Search</a> |
{% if session.get('role') == 'admin' %}<a href="/admin">Admin</a> | {% endif %}
<a href="/logout">Logout</a>
{% else %}<a href="/login">Login</a> | <a href="/register">Register</a>{% endif %}</p><hr>
{{ body|safe }}
"""


def page(body):
    return render_template_string(PAGE, body=body)


@app.route("/")
def index():
    return page("<p>Welcome to SecureNotes.</p>")

# Prevent vertical privilege escalation by ensuring that users can only access their own notes 
# and not those of other users. Implement role-based access control (RBAC) to restrict access 
# to certain routes based on user roles (e.g., admin vs. regular user).
# admins should be able to create other admin users with in the app, but regular users should 
# not be able to escalate their privileges to admin.
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form["username"]
        p = request.form["password"]
        role = "user"  # Enforced server-side; ignores any client-supplied role
        h = ph.hash(p)
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password, role, ssn) VALUES (?,?,?,?)",
                (u, h, role, ""),
            )
            db.commit()

        except sqlite3.IntegrityError:
            return page("<p>Unable to complete registration. Please try again with different details.</p>"), 401

        return redirect("/login")
    
    return page('<form method="post"> <label for="username">Username</label> <input id="username" name="username"> '
                '<label for="password">Password</label> <input id="password" type="password" name="password">'
                '<button>Register</button></form>')


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form["username"]
        p = request.form["password"]
        db = get_db()
        user = db.execute(
                "SELECT * FROM users WHERE username = ?", (u,)
            ).fetchone()
        if user:
            try:
                # Remove print("LOGIN ATTEMPT:", u, p) to avoid logging sensitive information / clear and rotate session
                if ph.verify(user["password"], p):
                    session.clear()  # Clear the session to prevent session fixation attacks
                    session.permanent = True  # Make the session permanent to respect the configured lifetime
                    session["user"] = user["username"]
                    session["uid"] = user["id"]
                    session["role"] = user["role"]
                    return redirect("/notes")
            except VerifyMismatchError:
                pass
         # Return 401 Unauthorized for failed login attempts, without confirming whether the username exists or not, to prevent user enumeration.
        return page("<p>Invalid username or password.</p>"), 401
    return page('<form method="post"> <label for="username">Username</label> <input id="username" name="username"> '
                '<label for="password">Password</label> <input id="password" type="password" name="password"> <button>Login</button></form>')


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

# Enforce ownership checks to ensure that users can only view and manage their own notes.
@app.route("/notes", methods=["GET", "POST"])
@login_required
def notes():
    if "uid" not in session:
        return redirect("/login")
    db = get_db()
    if request.method == "POST":
        db.execute("INSERT INTO notes (owner_id, title, body) VALUES (?,?,?)",
                   (session["uid"], request.form["title"], request.form["body"]))
        db.commit()
    rows = db.execute("SELECT * FROM notes WHERE owner_id = ?", (session["uid"],)).fetchall()
    items = "".join(f"<li><a href='/note/{r['id']}'>{r['title']}</a></li>" for r in rows)
    form = ('<form method="post"> <label for="title">Title</label> <input id="title" name="title"> <label for="body">Body</label> <input id="body" name="body">'
            '<button>Add note</button></form>')
    return page(f"<h2>My notes</h2><ul>{items}</ul>{form}")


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
        abort(404)
    return page(f"<h2>{r['title']}</h2><p>{r['body']}</p>")


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "")
    results = ""
    if q:
        # Scope query to owner_id; return 404 (not 403) so existence of other notes isn't leaked
        rows = get_db().execute(
                "SELECT id, title FROM notes WHERE title LIKE ? AND owner_id = ?",
                (f"%{q}%", session["uid"]),
            ).fetchall()
        if rows:
            items = "".join(
                f"<li><a href='/note/{r['id']}'>{r['title']}</a></li>" for r in rows
            )
            results = f"<p>Results for {q}:</p><ul>{items}</ul>"
        else:
            results = f"<p>No notes found matching {q}.</p>"

    return page('<form>Search <label for="q">Query</label> <input id="q" name="q"><button>Go</button></form>' + results)


@app.route("/admin")
@admin_required
def admin():
    # Never select or display password hashes
    users = get_db().execute("SELECT id, username, role, ssn FROM users").fetchall()
    rows = "".join(f"<tr>\
                        <td>{u['id']}</td>\
                        <td>{u['username']}</td>\
                        <td>{u['role']}</td>\
                        <td>{u['ssn']}</td>\
                    </tr>" for u in users)
    return page(f"<h2>Admin: all users</h2><table border=1>{rows}</table>")

if __name__ == "__main__":
    # If the database doesn't exist, create it and add some sample data
    if not os.path.exists(DB):
        init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)
