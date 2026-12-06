"""
Secure Login System (Flask)
Features: Argon2id hashing, password policy, account lockout, rate limiting,
CSRF protection, TOTP MFA, secure sessions + timeout, security headers,
parameterised SQL, audit logging.
"""
import base64
import io
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

import pyotp
import qrcode
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from dotenv import load_dotenv
from flask import (Flask, flash, g, redirect, render_template, request,
                   session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

load_dotenv()
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "users.db")

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
SESSION_MINUTES = 15
APP_NAME = "SecureAuth"

COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789012", "qwertyuiop12",
    "iloveyou1234", "admin1234567", "welcome12345", "letmein12345",
    "passw0rd1234", "changeme1234", "abc123456789",
}


def get_secret_key():
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    path = os.path.join(BASE_DIR, ".secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=get_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=SESSION_MINUTES),
    WTF_CSRF_TIME_LIMIT=3600,
)

csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")
ph = PasswordHasher()  # Argon2id with safe defaults
DUMMY_HASH = ph.hash("dummy-password-for-timing")


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            mfa_secret TEXT,
            mfa_enabled INTEGER NOT NULL DEFAULT 0,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            event TEXT NOT NULL,
            ip TEXT,
            ts TEXT NOT NULL
        );
        """
    )
    db.commit()
    db.close()


def now():
    return datetime.now(timezone.utc)


def audit(event, user_id=None, username=None):
    get_db().execute(
        "INSERT INTO audit_log (user_id, username, event, ip, ts) VALUES (?,?,?,?,?)",
        (user_id, username, event, request.remote_addr, now().isoformat(timespec="seconds")),
    )
    get_db().commit()


# --------------------------------------------------------------- validation
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def password_problems(password, username=""):
    problems = []
    if len(password) < 12:
        problems.append("at least 12 characters")
    if not re.search(r"[a-z]", password):
        problems.append("a lowercase letter")
    if not re.search(r"[A-Z]", password):
        problems.append("an uppercase letter")
    if not re.search(r"\d", password):
        problems.append("a digit")
    if not re.search(r"[^A-Za-z0-9]", password):
        problems.append("a special character")
    if password.lower() in COMMON_PASSWORDS:
        problems.append("to not be a commonly used password")
    if username and username.lower() in password.lower():
        problems.append("to not contain your username")
    return problems


# ------------------------------------------------------------------ helpers
def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not current_user():
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


@app.before_request
def enforce_session_timeout():
    if "user_id" in session:
        last = session.get("last_active")
        if last and now() - datetime.fromisoformat(last) > timedelta(minutes=SESSION_MINUTES):
            session.clear()
            flash("Session expired. Please log in again.", "warning")
            return redirect(url_for("login"))
        session["last_active"] = now().isoformat()
        session.permanent = True


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; script-src 'self'; "
        "style-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def start_session(user):
    session.clear()
    session["user_id"] = user["id"]
    session["last_active"] = now().isoformat()
    session.permanent = True


# ------------------------------------------------------------------- routes
@app.route("/")
def index():
    return redirect(url_for("dashboard") if current_user() else url_for("login"))


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        errors = []
        if not USERNAME_RE.match(username):
            errors.append("Username must be 3-30 characters: letters, digits, underscore.")
        if not EMAIL_RE.match(email) or len(email) > 254:
            errors.append("Enter a valid email address.")
        if password != confirm:
            errors.append("Passwords do not match.")
        probs = password_problems(password, username)
        if probs:
            errors.append("Password needs: " + ", ".join(probs) + ".")

        if not errors:
            db = get_db()
            exists = db.execute(
                "SELECT 1 FROM users WHERE username = ? OR email = ?", (username, email)
            ).fetchone()
            if exists:
                errors.append("Username or email already in use.")
            else:
                db.execute(
                    "INSERT INTO users (username, email, password_hash, created_at) VALUES (?,?,?,?)",
                    (username, email, ph.hash(password), now().isoformat(timespec="seconds")),
                )
                db.commit()
                audit("REGISTER", username=username)
                flash("Account created. Please log in.", "success")
                return redirect(url_for("login"))
        for e in errors:
            flash(e, "danger")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        generic = "Invalid credentials, or account temporarily locked."

        if user is None:
            try:  # equalise timing so usernames can't be enumerated
                ph.verify(DUMMY_HASH, password)
            except Exception:
                pass
            audit("LOGIN_FAIL_UNKNOWN_USER", username=username[:30])
            flash(generic, "danger")
            return render_template("login.html"), 401

        if user["locked_until"] and datetime.fromisoformat(user["locked_until"]) > now():
            audit("LOGIN_BLOCKED_LOCKED", user["id"], username)
            flash(generic, "danger")
            return render_template("login.html"), 401

        try:
            ph.verify(user["password_hash"], password)
        except (VerifyMismatchError, InvalidHashError):
            attempts = user["failed_attempts"] + 1
            locked = None
            if attempts >= MAX_FAILED_ATTEMPTS:
                locked = (now() + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
                attempts = 0
                audit("ACCOUNT_LOCKED", user["id"], username)
            db.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                       (attempts, locked, user["id"]))
            db.commit()
            audit("LOGIN_FAIL", user["id"], username)
            flash(generic, "danger")
            return render_template("login.html"), 401

        if ph.check_needs_rehash(user["password_hash"]):
            db.execute("UPDATE users SET password_hash=? WHERE id=?",
                       (ph.hash(password), user["id"]))
        db.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (user["id"],))
        db.commit()

        if user["mfa_enabled"]:
            session.clear()
            session["pre_mfa_user"] = user["id"]
            session["pre_mfa_time"] = now().isoformat()
            return redirect(url_for("mfa_verify"))

        start_session(user)
        audit("LOGIN_SUCCESS", user["id"], username)
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/mfa/verify", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def mfa_verify():
    uid = session.get("pre_mfa_user")
    started = session.get("pre_mfa_time")
    if not uid or not started or now() - datetime.fromisoformat(started) > timedelta(minutes=5):
        session.clear()
        return redirect(url_for("login"))
    user = get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if request.method == "POST":
        code = request.form.get("code", "").strip().replace(" ", "")
        if user and pyotp.TOTP(user["mfa_secret"]).verify(code, valid_window=1):
            start_session(user)
            audit("LOGIN_SUCCESS_MFA", user["id"], user["username"])
            return redirect(url_for("dashboard"))
        audit("MFA_FAIL", uid, user["username"] if user else None)
        flash("Invalid authentication code.", "danger")
    return render_template("mfa_verify.html")


@app.route("/mfa/setup", methods=["GET", "POST"])
@login_required
def mfa_setup():
    user = current_user()
    if user["mfa_enabled"]:
        flash("MFA is already enabled.", "info")
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        secret = session.get("pending_mfa_secret")
        code = request.form.get("code", "").strip().replace(" ", "")
        if secret and pyotp.TOTP(secret).verify(code, valid_window=1):
            db = get_db()
            db.execute("UPDATE users SET mfa_secret=?, mfa_enabled=1 WHERE id=?", (secret, user["id"]))
            db.commit()
            session.pop("pending_mfa_secret", None)
            audit("MFA_ENABLED", user["id"], user["username"])
            flash("MFA enabled successfully.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid code. Try again.", "danger")
    secret = session.setdefault("pending_mfa_secret", pyotp.random_base32())
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["email"], issuer_name=APP_NAME)
    buf = io.BytesIO()
    qrcode.make(uri).save(buf, format="PNG")
    qr = base64.b64encode(buf.getvalue()).decode()
    return render_template("mfa_setup.html", qr=qr, secret=secret)


@app.route("/mfa/disable", methods=["POST"])
@login_required
def mfa_disable():
    user = current_user()
    try:
        ph.verify(user["password_hash"], request.form.get("password", ""))
    except (VerifyMismatchError, InvalidHashError):
        flash("Incorrect password.", "danger")
        return redirect(url_for("dashboard"))
    db = get_db()
    db.execute("UPDATE users SET mfa_secret=NULL, mfa_enabled=0 WHERE id=?", (user["id"],))
    db.commit()
    audit("MFA_DISABLED", user["id"], user["username"])
    flash("MFA disabled.", "info")
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    logs = get_db().execute(
        "SELECT event, ip, ts FROM audit_log WHERE user_id=? ORDER BY id DESC LIMIT 10",
        (user["id"],),
    ).fetchall()
    return render_template("dashboard.html", user=user, logs=logs)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    user = current_user()
    audit("LOGOUT", user["id"], user["username"])
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("login"))


@app.errorhandler(429)
def too_many(_e):
    return render_template("error.html", title="Too many requests",
                           msg="Slow down and try again in a minute."), 429


@app.errorhandler(400)
def bad_request(_e):
    return render_template("error.html", title="Bad request",
                           msg="Invalid or expired form. Go back and retry."), 400


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", title="Not found", msg="Page not found."), 404


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
